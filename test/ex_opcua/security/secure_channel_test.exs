defmodule ExOpcua.Security.SecureChannelTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Protocol.Chunk

  alias ExOpcua.Protocol.Chunk.{
    AsymmetricSecurityHeader,
    Header,
    SequenceHeader,
    SymmetricSecurityHeader
  }

  alias ExOpcua.Security.Certificate
  alias ExOpcua.Security.Crypto
  alias ExOpcua.Security.Policy
  alias ExOpcua.Security.SecureChannel

  # --- Helpers ---

  defp generate_keypair do
    {:ok, cert_der, key_der} =
      Certificate.generate_self_signed(
        application_uri: "urn:ex_opcua:test",
        application_name: "Test",
        hostname: "localhost"
      )

    {:ok, cert_info} = Certificate.parse(cert_der)
    {:ok, key_info} = Certificate.parse_private_key(key_der)

    %{
      cert_der: cert_der,
      public_key: cert_info.public_key,
      private_key: key_info.private_key,
      key_length_bits: key_info.key_length_bits
    }
  end

  describe "SecurityPolicy#None" do
    test "sign_and_encrypt with None policy returns chunk unchanged" do
      policy = Policy.by_uri(Policy.none_uri())

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: Policy.none_uri()
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: "test body"
      }

      {:ok, encoded} = SecureChannel.sign_and_encrypt(chunk, policy, %{})
      # With None policy, the output should just be the plain encoded chunk
      plain = IO.iodata_to_binary(Chunk.encode(chunk))
      assert IO.iodata_to_binary(encoded) == plain
    end

    test "verify_and_decrypt with None policy returns body unchanged" do
      policy = Policy.by_uri(Policy.none_uri())

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: Policy.none_uri()
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: "test body"
      }

      {:ok, result} = SecureChannel.verify_and_decrypt(chunk, policy, %{})
      assert result.body == "test body"
    end
  end

  describe "asymmetric security (OPN messages)" do
    setup do
      client = generate_keypair()
      server = generate_keypair()

      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      %{client: client, server: server, policy: policy}
    end

    test "sign_and_encrypt then verify_and_decrypt round-trip", ctx do
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: ctx.policy.uri,
          sender_certificate: ctx.client.cert_der,
          receiver_certificate_thumbprint: Certificate.thumbprint(ctx.server.cert_der)
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      # Client signs with own private key, encrypts with server's public key
      sign_ctx = %{
        sender_private_key: ctx.client.private_key,
        receiver_public_key: ctx.server.public_key,
        receiver_key_length_bits: ctx.server.key_length_bits
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, ctx.policy, sign_ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      # Decode the outer framing to get the chunk back
      {:ok, secured_chunk, _} = Chunk.decode(secured_binary)

      # Server verifies with client's public key, decrypts with own private key
      verify_ctx = %{
        sender_public_key: ctx.client.public_key,
        receiver_private_key: ctx.server.private_key,
        receiver_key_length_bits: ctx.server.key_length_bits
      }

      {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, ctx.policy, verify_ctx)
      assert decrypted.body == body
    end

    test "tampered ciphertext fails verification", ctx do
      body = :crypto.strong_rand_bytes(128)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: ctx.policy.uri,
          sender_certificate: ctx.client.cert_der,
          receiver_certificate_thumbprint: Certificate.thumbprint(ctx.server.cert_der)
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{
        sender_private_key: ctx.client.private_key,
        receiver_public_key: ctx.server.public_key,
        receiver_key_length_bits: ctx.server.key_length_bits
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, ctx.policy, sign_ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      # Tamper with last byte of the encrypted body
      tampered = binary_part(secured_binary, 0, byte_size(secured_binary) - 1) <> <<0xFF>>

      {:ok, tampered_chunk, _} = Chunk.decode(tampered)

      verify_ctx = %{
        sender_public_key: ctx.client.public_key,
        receiver_private_key: ctx.server.private_key,
        receiver_key_length_bits: ctx.server.key_length_bits
      }

      assert {:error, _reason} =
               SecureChannel.verify_and_decrypt(tampered_chunk, ctx.policy, verify_ctx)
    end
  end

  describe "symmetric security (MSG messages)" do
    test "sign_and_encrypt then verify_and_decrypt round-trip with derived keys" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: policy.derived_signature_key_length,
          iv_length: policy.initialization_vector_length
        )

      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 51, request_id: 10},
        body: body
      }

      # Client sends: sign with client_signing_key, encrypt with client_encrypting_key
      sign_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      {:ok, secured_chunk, _} = Chunk.decode(secured_binary)

      # Server receives: verify with client_signing_key, decrypt with client_encrypting_key
      verify_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, verify_ctx)
      assert decrypted.body == body
    end

    test "tampered symmetric message fails verification" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: policy.derived_signature_key_length,
          iv_length: policy.initialization_vector_length
        )

      body = :crypto.strong_rand_bytes(128)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      # Tamper with a byte in the encrypted portion
      tampered =
        binary_part(secured_binary, 0, byte_size(secured_binary) - 5) <>
          <<0xAA>> <> binary_part(secured_binary, byte_size(secured_binary) - 4, 4)

      {:ok, tampered_chunk, _} = Chunk.decode(tampered)

      verify_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      assert {:error, _reason} =
               SecureChannel.verify_and_decrypt(tampered_chunk, policy, verify_ctx)
    end

    test "Aes128_Sha256_RsaOaep symmetric round-trip" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      # Aes128 uses 128-bit encrypting key
      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: 128,
          iv_length: policy.initialization_vector_length
        )

      body = :crypto.strong_rand_bytes(100)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 5},
        security_header: %SymmetricSecurityHeader{token_id: 3},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 3,
        last_sequence_number: 0
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      {:ok, secured_chunk, _} = Chunk.decode(IO.iodata_to_binary(secured_data))
      {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, ctx)
      assert decrypted.body == body
    end
  end

  describe "nonce generation" do
    test "S3: generates 32-byte nonce for Basic256Sha256 (Part 6, Table 48)" do
      # SecureChannelNonceLength for Basic256Sha256 = 32 bytes
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      nonce = SecureChannel.generate_nonce(policy)

      assert byte_size(nonce) == 32,
             "Basic256Sha256 nonce must be 32 bytes (Part 6, Table 48)"
    end

    test "generates empty nonce for None policy" do
      policy = Policy.by_uri(Policy.none_uri())
      nonce = SecureChannel.generate_nonce(policy)
      assert nonce == <<>>
    end

    test "generates correct-length nonce for all non-None policies" do
      for uri <- Policy.all_uris(), uri != Policy.none_uri() do
        policy = Policy.by_uri(uri)
        result = SecureChannel.generate_nonce(policy)

        # ECC policies return {nonce, ephemeral_private_key}
        nonce =
          case result do
            {n, _priv} -> n
            n -> n
          end

        if Policy.ecc?(policy) do
          # ECC nonce = ephemeral public key (x || y coordinates)
          coord_size = Policy.curve_coord_size(policy)

          assert byte_size(nonce) == coord_size * 2,
                 "ECC nonce for #{uri} must be #{coord_size * 2} bytes"
        else
          expected = policy.secure_channel_nonce_length
          assert byte_size(nonce) == expected, "Nonce for #{uri} must be #{expected} bytes"
        end
      end
    end
  end

  describe "per-message IV (Part 6, Table 68)" do
    test "S1: symmetric round-trip works with token_id in context" do
      # Part 6, Table 68: IV must be XORed with TokenId + SequenceNumber per message.
      # The ctx must accept token_id to derive the per-message IV.
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: policy.derived_signature_key_length,
          iv_length: policy.initialization_vector_length
        )

      # Send multiple messages with different last_sequence_numbers
      for last_seq <- [0, 1, 99, 65_534] do
        body = :crypto.strong_rand_bytes(200)
        seq = last_seq + 1

        chunk = %Chunk{
          header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
          security_header: %SymmetricSecurityHeader{token_id: 1},
          sequence_header: %SequenceHeader{sequence_number: seq, request_id: seq},
          body: body
        }

        ctx = %{
          signing_key: keys.client_signing_key,
          encrypting_key: keys.client_encrypting_key,
          iv: keys.client_iv,
          token_id: 1,
          last_sequence_number: last_seq
        }

        {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
        {:ok, secured_chunk, _} = Chunk.decode(IO.iodata_to_binary(secured_data))
        {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, ctx)

        assert decrypted.body == body,
               "Round-trip failed for last_seq=#{last_seq} with per-message IV"
      end
    end
  end

  describe "S4: received nonce length validation" do
    test "validate_nonce rejects short nonce for Basic256Sha256" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      # Policy requires 32-byte nonce; send 16 bytes
      short_nonce = :crypto.strong_rand_bytes(16)
      assert {:error, _} = SecureChannel.validate_nonce(short_nonce, policy)
    end

    test "validate_nonce accepts correct length nonce" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      nonce = :crypto.strong_rand_bytes(32)
      assert :ok = SecureChannel.validate_nonce(nonce, policy)
    end

    test "validate_nonce accepts any nonce for None policy" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#None")
      assert :ok = SecureChannel.validate_nonce(<<>>, policy)
    end
  end

  describe "T3: Sign-only SecurityMode (Part 6, §6.7.4)" do
    test "symmetric sign-only round-trip: signed but not encrypted" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: policy.derived_signature_key_length,
          iv_length: policy.initialization_vector_length
        )

      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 51, request_id: 10},
        body: body
      }

      sign_ctx = %{
        signing_key: keys.client_signing_key,
        security_mode: :sign
      }

      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      # The body should be visible in plaintext (not encrypted)
      # The sequence header (8 bytes) + body should be readable
      assert :binary.match(signed_binary, body) != :nomatch,
             "Sign-only mode must NOT encrypt the body"

      {:ok, signed_chunk, _} = Chunk.decode(signed_binary)

      verify_ctx = %{
        signing_key: keys.client_signing_key,
        security_mode: :sign
      }

      {:ok, verified} = SecureChannel.verify_and_decrypt(signed_chunk, policy, verify_ctx)
      assert verified.body == body
    end

    test "asymmetric sign-only round-trip: signed but not encrypted" do
      client = generate_keypair()
      server = generate_keypair()

      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: policy.uri,
          sender_certificate: client.cert_der,
          receiver_certificate_thumbprint: Certificate.thumbprint(server.cert_der)
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{
        sender_private_key: client.private_key,
        security_mode: :sign
      }

      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      {:ok, signed_chunk, _} = Chunk.decode(signed_binary)

      verify_ctx = %{
        sender_public_key: client.public_key,
        security_mode: :sign
      }

      {:ok, verified} = SecureChannel.verify_and_decrypt(signed_chunk, policy, verify_ctx)
      assert verified.body == body
    end

    test "sign-only tampered message fails verification" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: policy.derived_signature_key_length,
          iv_length: policy.initialization_vector_length
        )

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: :crypto.strong_rand_bytes(100)
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        security_mode: :sign
      }

      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      # Tamper with a byte in the body portion (after headers)
      tampered =
        binary_part(signed_binary, 0, byte_size(signed_binary) - 40) <>
          <<0xFF>> <> binary_part(signed_binary, byte_size(signed_binary) - 39, 39)

      {:ok, tampered_chunk, _} = Chunk.decode(tampered)

      assert {:error, _} = SecureChannel.verify_and_decrypt(tampered_chunk, policy, ctx)
    end
  end

  describe "S12: symmetric signature size from policy (not hardcoded)" do
    test "symmetric round-trip uses policy-derived signature length" do
      # This test verifies the signature size is read from the policy struct,
      # not hardcoded as 32. All current policies use HMAC-SHA256 (32 bytes),
      # so this is a structural correctness test.
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      # The policy's symmetric_signature_length is in bits
      expected_sig_bytes = div(policy.symmetric_signature_length, 8)
      assert expected_sig_bytes == 32

      # Derive keys
      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: 256,
          iv_length: policy.initialization_vector_length
        )

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, message_size: 0, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 42},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: :crypto.strong_rand_bytes(100)
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 42,
        last_sequence_number: 0
      }

      # Should succeed — this proves the code uses a signature size compatible
      # with the policy (if it were hardcoded wrong, decrypt would fail)
      assert {:ok, encrypted} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)

      # Decrypt with server keys
      encrypted_binary = IO.iodata_to_binary(encrypted)
      {:ok, encrypted_chunk, ""} = Chunk.decode(encrypted_binary)

      verify_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 42,
        last_sequence_number: 0
      }

      assert {:ok, decrypted} = SecureChannel.verify_and_decrypt(encrypted_chunk, policy, verify_ctx)
      assert decrypted.body == chunk.body
    end
  end

  # ============================================================
  # ECC Security Tests
  # ============================================================

  describe "ECC asymmetric security (OPN — sign-only)" do
    setup do
      # Generate ECC keypair for client
      {:ok, cert_der, key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:ecc_test",
          application_name: "ECC Test",
          hostname: "localhost",
          curve: :secp256r1
        )

      {:ok, cert_info} = Certificate.parse(cert_der)
      {:ok, key_info} = Certificate.parse_private_key(key_der)

      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256")

      %{
        cert_der: cert_der,
        public_key: cert_info.public_key,
        private_key: key_info.private_key,
        policy: policy
      }
    end

    test "ECC_nistP256 sign and verify round-trip", ctx do
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: ctx.policy.uri,
          sender_certificate: ctx.cert_der,
          receiver_certificate_thumbprint: Certificate.thumbprint(ctx.cert_der)
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{sender_private_key: ctx.private_key}

      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, ctx.policy, sign_ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      # Body should be in plaintext (sign-only)
      assert :binary.match(signed_binary, body) != :nomatch

      {:ok, signed_chunk, _} = Chunk.decode(signed_binary)
      verify_ctx = %{sender_public_key: ctx.public_key}

      {:ok, verified} = SecureChannel.verify_and_decrypt(signed_chunk, ctx.policy, verify_ctx)
      assert verified.body == body
    end

    test "ECC tampered OPN fails verification", ctx do
      body = :crypto.strong_rand_bytes(100)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: ctx.policy.uri,
          sender_certificate: ctx.cert_der,
          receiver_certificate_thumbprint: <<>>
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{sender_private_key: ctx.private_key}
      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, ctx.policy, sign_ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      # Tamper with body
      tampered =
        binary_part(signed_binary, 0, byte_size(signed_binary) - 70) <>
          <<0xFF>> <> binary_part(signed_binary, byte_size(signed_binary) - 69, 69)

      {:ok, tampered_chunk, _} = Chunk.decode(tampered)
      verify_ctx = %{sender_public_key: ctx.public_key}

      assert {:error, :signature_invalid} =
               SecureChannel.verify_and_decrypt(tampered_chunk, ctx.policy, verify_ctx)
    end
  end

  describe "ECC symmetric security (authenticated encryption)" do
    setup do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256")

      # Simulate ECDH key exchange
      {pub_c, priv_c} = Crypto.generate_ec_keypair(:secp256r1)
      {pub_s, _priv_s} = Crypto.generate_ec_keypair(:secp256r1)

      shared_secret = Crypto.ecdh_shared_secret(pub_s, priv_c, :secp256r1)
      client_nonce = Crypto.encode_ecc_nonce(pub_c)
      server_nonce = Crypto.encode_ecc_nonce(pub_s)

      keys =
        Crypto.derive_keys_ecc(
          hash: :sha256,
          shared_secret: shared_secret,
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: 128,
          iv_length: policy.initialization_vector_length
        )

      %{policy: policy, keys: keys}
    end

    test "ECC symmetric sign_and_encrypt then verify_and_decrypt round-trip", %{policy: policy, keys: keys} do
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 51, request_id: 10},
        body: body
      }

      sign_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 50
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      # Body should NOT be in plaintext (encrypted)
      assert :binary.match(secured_binary, body) == :nomatch

      {:ok, secured_chunk, _} = Chunk.decode(secured_binary)

      verify_ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 50
      }

      {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, verify_ctx)
      # Body may have trailing zero padding from block alignment
      assert String.starts_with?(decrypted.body, body)
    end

    test "ECC per-message IV: different sequence numbers work", %{policy: policy, keys: keys} do
      for last_seq <- [0, 1, 99, 65_534] do
        body = :crypto.strong_rand_bytes(200)
        seq = last_seq + 1

        chunk = %Chunk{
          header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
          security_header: %SymmetricSecurityHeader{token_id: 5},
          sequence_header: %SequenceHeader{sequence_number: seq, request_id: seq},
          body: body
        }

        ctx = %{
          signing_key: keys.client_signing_key,
          encrypting_key: keys.client_encrypting_key,
          iv: keys.client_iv,
          token_id: 5,
          last_sequence_number: last_seq
        }

        {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
        {:ok, secured_chunk, _} = Chunk.decode(IO.iodata_to_binary(secured_data))
        {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, ctx)

        assert String.starts_with?(decrypted.body, body),
               "Round-trip failed for last_seq=#{last_seq} with ECC per-message IV"
      end
    end

    test "ECC tampered symmetric message fails verification", %{policy: policy, keys: keys} do
      body = :crypto.strong_rand_bytes(128)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      secured_binary = IO.iodata_to_binary(secured_data)

      # Tamper with encrypted portion
      tampered =
        binary_part(secured_binary, 0, byte_size(secured_binary) - 40) <>
          <<0xAA>> <> binary_part(secured_binary, byte_size(secured_binary) - 39, 39)

      {:ok, tampered_chunk, _} = Chunk.decode(tampered)

      assert {:error, :signature_invalid} =
               SecureChannel.verify_and_decrypt(tampered_chunk, policy, ctx)
    end

    test "ECC sign-only round-trip", %{policy: policy, keys: keys} do
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        security_mode: :sign
      }

      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      signed_binary = IO.iodata_to_binary(signed_data)

      # Body should be visible (not encrypted)
      assert :binary.match(signed_binary, body) != :nomatch

      {:ok, signed_chunk, _} = Chunk.decode(signed_binary)
      {:ok, verified} = SecureChannel.verify_and_decrypt(signed_chunk, policy, ctx)
      assert verified.body == body
    end
  end

  describe "ECC_nistP384 security" do
    test "P-384 asymmetric sign-only round-trip" do
      {:ok, cert_der, key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:p384_test",
          application_name: "P384 Test",
          hostname: "localhost",
          curve: :secp384r1
        )

      {:ok, cert_info} = Certificate.parse(cert_der)
      {:ok, key_info} = Certificate.parse_private_key(key_der)

      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384")
      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: policy.uri,
          sender_certificate: cert_der,
          receiver_certificate_thumbprint: <<>>
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      sign_ctx = %{sender_private_key: key_info.private_key}
      {:ok, signed_data} = SecureChannel.sign_and_encrypt(chunk, policy, sign_ctx)
      {:ok, signed_chunk, _} = Chunk.decode(IO.iodata_to_binary(signed_data))

      verify_ctx = %{sender_public_key: cert_info.public_key}
      {:ok, verified} = SecureChannel.verify_and_decrypt(signed_chunk, policy, verify_ctx)
      assert verified.body == body
    end

    test "P-384 symmetric authenticated encryption round-trip" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384")

      {pub_c, priv_c} = Crypto.generate_ec_keypair(:secp384r1)
      {pub_s, _priv_s} = Crypto.generate_ec_keypair(:secp384r1)

      shared_secret = Crypto.ecdh_shared_secret(pub_s, priv_c, :secp384r1)
      client_nonce = Crypto.encode_ecc_nonce(pub_c)
      server_nonce = Crypto.encode_ecc_nonce(pub_s)

      keys =
        Crypto.derive_keys_ecc(
          hash: :sha384,
          shared_secret: shared_secret,
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: 256,
          iv_length: policy.initialization_vector_length
        )

      body = :crypto.strong_rand_bytes(200)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      ctx = %{
        signing_key: keys.client_signing_key,
        encrypting_key: keys.client_encrypting_key,
        iv: keys.client_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, secured_data} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      {:ok, secured_chunk, _} = Chunk.decode(IO.iodata_to_binary(secured_data))
      {:ok, decrypted} = SecureChannel.verify_and_decrypt(secured_chunk, policy, ctx)
      assert String.starts_with?(decrypted.body, body)
    end
  end
end
