defmodule ExOpcua.Security.CryptoTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias ExOpcua.Security.Certificate
  alias ExOpcua.Security.Crypto

  describe "P_SHA256 key derivation" do
    test "produces deterministic output for given secret and seed" do
      secret = :crypto.strong_rand_bytes(32)
      seed = :crypto.strong_rand_bytes(32)

      result1 = Crypto.p_sha256(secret, seed, 32)
      result2 = Crypto.p_sha256(secret, seed, 32)

      assert result1 == result2
      assert byte_size(result1) == 32
    end

    test "produces different output for different secrets" do
      seed = :crypto.strong_rand_bytes(32)
      result1 = Crypto.p_sha256(:crypto.strong_rand_bytes(32), seed, 32)
      result2 = Crypto.p_sha256(:crypto.strong_rand_bytes(32), seed, 32)

      assert result1 != result2
    end

    test "can produce output of various lengths" do
      secret = :crypto.strong_rand_bytes(32)
      seed = :crypto.strong_rand_bytes(32)

      for len <- [16, 32, 48, 64, 96, 128] do
        result = Crypto.p_sha256(secret, seed, len)
        assert byte_size(result) == len
      end
    end

    test "with offset skips initial bytes" do
      secret = :crypto.strong_rand_bytes(32)
      seed = :crypto.strong_rand_bytes(32)

      full = Crypto.p_sha256(secret, seed, 64)
      second_half = Crypto.p_sha256(secret, seed, 32, 32)

      assert second_half == binary_part(full, 32, 32)
    end
  end

  describe "symmetric key derivation" do
    test "derives client and server keys from nonces" do
      client_nonce = :crypto.strong_rand_bytes(32)
      server_nonce = :crypto.strong_rand_bytes(32)

      keys =
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: 256,
          encrypting_key_length: 256,
          iv_length: 128
        )

      # Lengths are in bits, so 256 bits = 32 bytes, 128 bits = 16 bytes
      assert byte_size(keys.client_signing_key) == 32
      assert byte_size(keys.client_encrypting_key) == 32
      assert byte_size(keys.client_iv) == 16
      assert byte_size(keys.server_signing_key) == 32
      assert byte_size(keys.server_encrypting_key) == 32
      assert byte_size(keys.server_iv) == 16

      # Client and server keys should differ
      assert keys.client_signing_key != keys.server_signing_key
    end
  end

  describe "HMAC-SHA256 signing" do
    test "sign and verify" do
      key = :crypto.strong_rand_bytes(32)
      data = "Hello OPC UA"

      signature = Crypto.hmac_sha256(key, data)
      assert byte_size(signature) == 32
      assert Crypto.verify_hmac_sha256(key, data, signature) == true
      assert Crypto.verify_hmac_sha256(key, "tampered", signature) == false
    end
  end

  describe "AES-256-CBC encryption" do
    test "encrypt and decrypt round-trip" do
      key = :crypto.strong_rand_bytes(32)
      iv = :crypto.strong_rand_bytes(16)
      # Must be multiple of 16 (block size)
      plaintext = :crypto.strong_rand_bytes(64)

      ciphertext = Crypto.aes_256_cbc_encrypt(key, iv, plaintext)
      assert ciphertext != plaintext
      assert byte_size(ciphertext) == byte_size(plaintext)

      decrypted = Crypto.aes_256_cbc_decrypt(key, iv, ciphertext)
      assert decrypted == plaintext
    end

    property "encrypt/decrypt round-trip for block-aligned data" do
      check all(
              key <- binary(length: 32),
              iv <- binary(length: 16),
              blocks <- integer(1..32),
              plaintext = :crypto.strong_rand_bytes(blocks * 16)
            ) do
        ciphertext = Crypto.aes_256_cbc_encrypt(key, iv, plaintext)
        assert Crypto.aes_256_cbc_decrypt(key, iv, ciphertext) == plaintext
      end
    end
  end

  describe "AES-128-CBC encryption" do
    test "encrypt and decrypt round-trip" do
      key = :crypto.strong_rand_bytes(16)
      iv = :crypto.strong_rand_bytes(16)
      plaintext = :crypto.strong_rand_bytes(48)

      ciphertext = Crypto.aes_128_cbc_encrypt(key, iv, plaintext)
      decrypted = Crypto.aes_128_cbc_decrypt(key, iv, ciphertext)
      assert decrypted == plaintext
    end
  end

  describe "RSA operations" do
    setup do
      {:ok, cert_der, key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "Test",
          hostname: "localhost"
        )

      {:ok, cert_info} = Certificate.parse(cert_der)
      {:ok, key_info} = Certificate.parse_private_key(key_der)

      %{public_key: cert_info.public_key, private_key: key_info.private_key}
    end

    test "RSA-PKCS1.5-SHA256 sign and verify", %{public_key: pub, private_key: priv} do
      data = "test message for signing"

      signature = Crypto.rsa_sign(:rsa_pkcs15_sha256, priv, data)
      assert is_binary(signature)

      assert Crypto.rsa_verify(:rsa_pkcs15_sha256, pub, data, signature) == true
      assert Crypto.rsa_verify(:rsa_pkcs15_sha256, pub, "tampered", signature) == false
    end

    test "RSA-OAEP-SHA1 encrypt and decrypt", %{public_key: pub, private_key: priv} do
      # RSA-OAEP with SHA1: max plaintext = key_bytes - 42
      plaintext = :crypto.strong_rand_bytes(100)

      ciphertext = Crypto.rsa_encrypt(:rsa_oaep_sha1, pub, plaintext)
      assert is_binary(ciphertext)
      assert ciphertext != plaintext

      decrypted = Crypto.rsa_decrypt(:rsa_oaep_sha1, priv, ciphertext)
      assert decrypted == plaintext
    end
  end

  describe "padding" do
    test "calculate padding size" do
      # For a message where the encrypted part needs to be block-aligned
      # plaintext_block_size = 16 (AES block), signature = 32 bytes
      assert Crypto.padding_size(100, 16, 32) >= 0

      # The result should make (data + padding_size_byte + padding + signature) % block_size == 0
      data_size = 100
      sig_size = 32
      block_size = 16
      pad = Crypto.padding_size(data_size, block_size, sig_size)
      total = data_size + 1 + pad + sig_size
      assert rem(total, block_size) == 0
    end
  end

  describe "HMAC-SHA384" do
    test "sign and verify" do
      key = :crypto.strong_rand_bytes(48)
      data = "Hello OPC UA SHA384"

      signature = Crypto.hmac_sha384(key, data)
      assert byte_size(signature) == 48
      assert Crypto.verify_hmac_sha384(key, data, signature) == true
      assert Crypto.verify_hmac_sha384(key, "tampered", signature) == false
    end
  end

  describe "ECDSA signing" do
    for {curve, algo, coord_size} <- [
          {:secp256r1, :ecdsa_sha256, 32},
          {:secp384r1, :ecdsa_sha384, 48}
        ] do
      test "#{algo} sign and verify with #{curve}" do
        curve = unquote(curve)
        algo = unquote(algo)
        coord_size = unquote(coord_size)

        private_key = :public_key.generate_key({:namedCurve, curve})
        pub_point = elem(private_key, 4)
        public_key = {{:ECPoint, pub_point}, {:namedCurve, :pubkey_cert_records.namedCurves(curve)}}

        data = "test message for ECDSA"
        signature = Crypto.ecdsa_sign(algo, private_key, data)

        # Signature should be 2 * coord_size bytes (r || s)
        assert byte_size(signature) == coord_size * 2

        assert Crypto.ecdsa_verify(algo, public_key, data, signature) == true
        assert Crypto.ecdsa_verify(algo, public_key, "tampered", signature) == false
      end
    end

    test "ECDSA DER round-trip preserves signature validity" do
      private_key = :public_key.generate_key({:namedCurve, :secp256r1})
      pub_point = elem(private_key, 4)
      public_key = {{:ECPoint, pub_point}, {:namedCurve, :pubkey_cert_records.namedCurves(:secp256r1)}}

      # Sign 100 different messages to exercise DER encoding edge cases
      for _ <- 1..100 do
        data = :crypto.strong_rand_bytes(64)
        sig = Crypto.ecdsa_sign(:ecdsa_sha256, private_key, data)
        assert Crypto.ecdsa_verify(:ecdsa_sha256, public_key, data, sig)
      end
    end
  end

  describe "ECC key generation" do
    for curve <- [:secp256r1, :secp384r1, :brainpoolP256r1, :brainpoolP384r1] do
      test "generate_ec_keypair for #{curve}" do
        {pub, priv} = Crypto.generate_ec_keypair(unquote(curve))
        assert is_binary(pub)
        assert is_binary(priv)
        # Public key is uncompressed point: 0x04 || x || y
        assert :binary.at(pub, 0) == 0x04
      end
    end
  end

  describe "ECC nonce encoding/decoding" do
    test "encode removes 0x04 prefix, decode adds it back" do
      {pub, _priv} = Crypto.generate_ec_keypair(:secp256r1)
      nonce = Crypto.encode_ecc_nonce(pub)
      # 32 + 32 for P-256
      assert byte_size(nonce) == 64

      {:ok, decoded} = Crypto.decode_ecc_nonce(nonce, 32)
      assert decoded == pub
    end

    test "decode rejects wrong-length nonce" do
      assert {:error, :invalid_ecc_nonce_length} = Crypto.decode_ecc_nonce(<<1, 2, 3>>, 32)
    end
  end

  describe "ECDH shared secret" do
    test "both parties compute the same shared secret" do
      {pub_a, priv_a} = Crypto.generate_ec_keypair(:secp256r1)
      {pub_b, priv_b} = Crypto.generate_ec_keypair(:secp256r1)

      secret_a = Crypto.ecdh_shared_secret(pub_b, priv_a, :secp256r1)
      secret_b = Crypto.ecdh_shared_secret(pub_a, priv_b, :secp256r1)

      assert secret_a == secret_b
      # P-256 x-coordinate
      assert byte_size(secret_a) == 32
    end
  end

  describe "HKDF (RFC 5869)" do
    test "extract produces PRK of hash length" do
      salt = :crypto.strong_rand_bytes(32)
      ikm = :crypto.strong_rand_bytes(32)

      prk = Crypto.hkdf_extract(:sha256, salt, ikm)
      assert byte_size(prk) == 32

      prk384 = Crypto.hkdf_extract(:sha384, salt, ikm)
      assert byte_size(prk384) == 48
    end

    test "expand produces OKM of requested length" do
      prk = :crypto.strong_rand_bytes(32)
      info = "test info"

      for len <- [16, 32, 48, 64, 80] do
        okm = Crypto.hkdf_expand(:sha256, prk, info, len)
        assert byte_size(okm) == len
      end
    end

    test "HKDF is deterministic" do
      salt = :crypto.strong_rand_bytes(32)
      ikm = :crypto.strong_rand_bytes(32)
      info = "test"

      prk = Crypto.hkdf_extract(:sha256, salt, ikm)
      okm1 = Crypto.hkdf_expand(:sha256, prk, info, 64)
      okm2 = Crypto.hkdf_expand(:sha256, prk, info, 64)
      assert okm1 == okm2
    end
  end

  describe "ECC key derivation (HKDF-based)" do
    test "derive_keys_ecc produces all 6 keys" do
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
          signing_key_length: 256,
          encrypting_key_length: 128,
          iv_length: 128
        )

      assert byte_size(keys.client_signing_key) == 32
      assert byte_size(keys.client_encrypting_key) == 16
      assert byte_size(keys.client_iv) == 16
      assert byte_size(keys.server_signing_key) == 32
      assert byte_size(keys.server_encrypting_key) == 16
      assert byte_size(keys.server_iv) == 16
      # Client and server keys should differ
      assert keys.client_signing_key != keys.server_signing_key
    end

    test "both sides derive the same keys" do
      {pub_c, priv_c} = Crypto.generate_ec_keypair(:secp256r1)
      {pub_s, priv_s} = Crypto.generate_ec_keypair(:secp256r1)

      # Both compute the same shared secret
      secret_c = Crypto.ecdh_shared_secret(pub_s, priv_c, :secp256r1)
      secret_s = Crypto.ecdh_shared_secret(pub_c, priv_s, :secp256r1)
      assert secret_c == secret_s

      client_nonce = Crypto.encode_ecc_nonce(pub_c)
      server_nonce = Crypto.encode_ecc_nonce(pub_s)

      opts = [
        hash: :sha256,
        shared_secret: secret_c,
        client_nonce: client_nonce,
        server_nonce: server_nonce,
        signing_key_length: 256,
        encrypting_key_length: 128,
        iv_length: 128
      ]

      keys_c = Crypto.derive_keys_ecc(opts)
      keys_s = Crypto.derive_keys_ecc(Keyword.put(opts, :shared_secret, secret_s))

      assert keys_c == keys_s
    end
  end

  describe "per-message IV derivation" do
    test "XOR first 8 bytes with token_id and last_sequence_number" do
      base_iv = :crypto.strong_rand_bytes(16)
      token_id = 42
      last_seq = 100

      iv = Crypto.derive_message_iv(base_iv, token_id, last_seq)
      assert byte_size(iv) == 16

      # Last 8 bytes unchanged
      assert binary_part(iv, 8, 8) == binary_part(base_iv, 8, 8)

      # First 8 bytes XORed
      mask = <<42::little-32, 100::little-32>>
      expected_head = :crypto.exor(binary_part(base_iv, 0, 8), mask)
      assert binary_part(iv, 0, 8) == expected_head
    end

    test "different sequence numbers produce different IVs" do
      base_iv = :crypto.strong_rand_bytes(16)
      iv1 = Crypto.derive_message_iv(base_iv, 1, 0)
      iv2 = Crypto.derive_message_iv(base_iv, 1, 1)
      assert iv1 != iv2
    end
  end
end
