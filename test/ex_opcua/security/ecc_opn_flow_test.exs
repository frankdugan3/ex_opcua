defmodule ExOpcua.Security.EccOpnFlowTest do
  @moduledoc "Test the full ECC OPN sign/verify flow for all ECC curves."
  use ExUnit.Case

  alias ExOpcua.Protocol.Chunk
  alias ExOpcua.Protocol.Chunk.{AsymmetricSecurityHeader, Header, SequenceHeader}
  alias ExOpcua.Security.{Certificate, Crypto, Policy, SecureChannel}
  alias ExOpcua.Services.{Helpers, Service}
  alias ExOpcua.Types.Generated, as: G

  @curves [
    {:secp256r1, "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256"},
    {:secp384r1, "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384"},
    {:brainpoolP256r1, "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1"},
    {:brainpoolP384r1, "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1"}
  ]

  for {curve, uri} <- @curves do
    test "ECC OPN sign/verify round-trip: #{curve}" do
      curve = unquote(curve)
      policy = Policy.by_uri(unquote(uri))

      {:ok, c_cert, c_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:client",
          application_name: "Client",
          hostname: "localhost",
          curve: curve
        )

      {:ok, s_cert, s_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:server",
          application_name: "Server",
          hostname: "localhost",
          curve: curve
        )

      {:ok, c_key_info} = Certificate.parse_private_key(c_key)
      {:ok, s_key_info} = Certificate.parse_private_key(s_key)

      # --- CLIENT: sign OPN request ---
      {client_nonce, _client_ephemeral_priv} = SecureChannel.generate_nonce(policy)

      request = %G.OpenSecureChannelRequest{
        request_header: Helpers.request_header(),
        client_protocol_version: 0,
        request_type: 0,
        security_mode: 3,
        client_nonce: client_nonce,
        requested_lifetime: 600_000
      }

      {:ok, body} = Service.encode_request(request)

      chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: policy.uri,
          sender_certificate: c_cert,
          receiver_certificate_thumbprint: nil
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: IO.iodata_to_binary(body)
      }

      ctx = %{security_mode: :sign_and_encrypt, sender_private_key: c_key_info.private_key}
      {:ok, encoded} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      wire = IO.iodata_to_binary(encoded)

      # --- SERVER: verify OPN request ---
      {:ok, decoded_chunk, _rest} = Chunk.decode(wire)
      {:ok, c_info} = Certificate.parse(decoded_chunk.security_header.sender_certificate)
      verify_ctx = %{security_mode: :sign_and_encrypt, sender_public_key: c_info.public_key}
      {:ok, verified_chunk} = SecureChannel.verify_and_decrypt(decoded_chunk, policy, verify_ctx)

      <<_enc::binary-4, req_body::binary>> = verified_chunk.body
      {:ok, _decoded_req, _} = G.OpenSecureChannelRequest.decode(req_body)

      # --- SERVER: sign OPN response ---
      {server_nonce, _server_ephemeral_priv} = SecureChannel.generate_nonce(policy)

      response = %G.OpenSecureChannelResponse{
        response_header: %G.ResponseHeader{
          timestamp: DateTime.utc_now(),
          request_handle: 0,
          service_result: 0,
          service_diagnostics: nil,
          string_table: nil,
          additional_header: nil
        },
        server_protocol_version: 0,
        security_token: %G.ChannelSecurityToken{
          channel_id: 12_345,
          token_id: 1,
          created_at: DateTime.utc_now(),
          revised_lifetime: 600_000
        },
        server_nonce: server_nonce
      }

      resp_body =
        IO.iodata_to_binary([
          <<0x01, 0x00, 449::little-16>>,
          G.OpenSecureChannelResponse.encode(response)
        ])

      resp_chunk = %Chunk{
        header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 12_345},
        security_header: %AsymmetricSecurityHeader{
          security_policy_uri: policy.uri,
          sender_certificate: s_cert
        },
        sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
        body: resp_body
      }

      s_ctx = %{security_mode: :sign_and_encrypt, sender_private_key: s_key_info.private_key}
      {:ok, resp_encoded} = SecureChannel.sign_and_encrypt(resp_chunk, policy, s_ctx)
      resp_wire = IO.iodata_to_binary(resp_encoded)

      # --- CLIENT: verify OPN response ---
      {:ok, resp_decoded, _} = Chunk.decode(resp_wire)
      {:ok, s_info} = Certificate.parse(resp_decoded.security_header.sender_certificate)
      client_verify_ctx = %{security_mode: :sign_and_encrypt, sender_public_key: s_info.public_key}
      {:ok, resp_verified} = SecureChannel.verify_and_decrypt(resp_decoded, policy, client_verify_ctx)

      {:ok, %G.OpenSecureChannelResponse{}, _} = Service.decode_response(resp_verified.body)
    end

    test "ECC symmetric encrypt-then-MAC round-trip: #{curve}" do
      curve = unquote(curve)
      policy = Policy.by_uri(unquote(uri))

      # Generate ephemeral key pairs (simulating OPN nonce exchange)
      {client_pub, client_priv} = Crypto.generate_ec_keypair(curve)
      {server_pub, server_priv} = Crypto.generate_ec_keypair(curve)

      client_nonce = Crypto.encode_ecc_nonce(client_pub)
      server_nonce = Crypto.encode_ecc_nonce(server_pub)

      # Both sides compute ECDH shared secret
      client_shared = Crypto.ecdh_shared_secret(server_pub, client_priv, curve)
      server_shared = Crypto.ecdh_shared_secret(client_pub, server_priv, curve)
      assert client_shared == server_shared

      hash = Policy.kdf_hash(policy)

      enc_key_len =
        case policy.symmetric_encryption_algorithm do
          :aes_128_cbc -> 128
          :aes_256_cbc -> 256
        end

      keys =
        Crypto.derive_keys_ecc(
          hash: hash,
          shared_secret: client_shared,
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: enc_key_len,
          iv_length: policy.initialization_vector_length
        )

      # Server encrypts a MSG chunk
      body = :crypto.strong_rand_bytes(500)

      chunk = %Chunk{
        header: %Header{message_type: :msg, is_final: :final, secure_channel_id: 42},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %SequenceHeader{sequence_number: 5, request_id: 3},
        body: body
      }

      server_ctx = %{
        security_mode: :sign_and_encrypt,
        signing_key: keys.server_signing_key,
        encrypting_key: keys.server_encrypting_key,
        iv: keys.server_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, encrypted} = SecureChannel.sign_and_encrypt(chunk, policy, server_ctx)
      wire = IO.iodata_to_binary(encrypted)

      # Client decrypts
      {:ok, received_chunk, _} = Chunk.decode(wire)

      client_ctx = %{
        security_mode: :sign_and_encrypt,
        signing_key: keys.server_signing_key,
        encrypting_key: keys.server_encrypting_key,
        iv: keys.server_iv,
        token_id: 1,
        last_sequence_number: 0
      }

      {:ok, decrypted} = SecureChannel.verify_and_decrypt(received_chunk, policy, client_ctx)
      assert decrypted.sequence_header.sequence_number == 5
      assert decrypted.sequence_header.request_id == 3
      # Body may have zero padding at the end
      assert binary_part(decrypted.body, 0, byte_size(body)) == body
    end

    test "ECC per-message IV changes with sequence number: #{curve}" do
      _policy = Policy.by_uri(unquote(uri))

      iv = :crypto.strong_rand_bytes(16)
      iv0 = Crypto.derive_message_iv(iv, 1, 0)
      iv1 = Crypto.derive_message_iv(iv, 1, 1)
      iv2 = Crypto.derive_message_iv(iv, 1, 2)

      # All IVs should be different
      assert iv0 != iv1
      assert iv1 != iv2
      assert iv0 != iv2

      # Same inputs produce same IV (deterministic)
      assert iv1 == Crypto.derive_message_iv(iv, 1, 1)
    end
  end

  test "HKDF key derivation produces identical keys for same inputs" do
    {pub_c, priv_c} = Crypto.generate_ec_keypair(:secp256r1)
    {pub_s, priv_s} = Crypto.generate_ec_keypair(:secp256r1)

    shared_1 = Crypto.ecdh_shared_secret(pub_s, priv_c, :secp256r1)
    shared_2 = Crypto.ecdh_shared_secret(pub_c, priv_s, :secp256r1)
    assert shared_1 == shared_2

    nonce_c = Crypto.encode_ecc_nonce(pub_c)
    nonce_s = Crypto.encode_ecc_nonce(pub_s)

    keys_1 =
      Crypto.derive_keys_ecc(
        hash: :sha256,
        shared_secret: shared_1,
        client_nonce: nonce_c,
        server_nonce: nonce_s,
        signing_key_length: 256,
        encrypting_key_length: 128,
        iv_length: 128
      )

    keys_2 =
      Crypto.derive_keys_ecc(
        hash: :sha256,
        shared_secret: shared_2,
        client_nonce: nonce_c,
        server_nonce: nonce_s,
        signing_key_length: 256,
        encrypting_key_length: 128,
        iv_length: 128
      )

    assert keys_1 == keys_2
  end
end
