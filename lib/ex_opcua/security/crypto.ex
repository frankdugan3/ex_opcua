defmodule ExOpcua.Security.Crypto do
  @moduledoc """
  Cryptographic operations for OPC UA Secure Conversation.
  Per Part 6, Sections 6.1, 6.7.5.

  Implements:
  - P_SHA256 key derivation (PRF from TLS spec)
  - Symmetric key derivation from nonces (Table 64-65)
  - HMAC-SHA256 signing/verification
  - AES-CBC encryption/decryption (128 and 256 bit)
  - RSA signing/verification (PKCS1.5 and PSS)
  - RSA encryption/decryption (OAEP SHA1 and SHA256)
  - Padding calculation
  """

  # --- P_SHA256 Key Derivation (Part 6, Section 6.7.5) ---
  # P_HASH(secret, seed) = HMAC_HASH(secret, A(1) + seed) +
  #                         HMAC_HASH(secret, A(2) + seed) + ...
  # Where A(0) = seed, A(n) = HMAC_HASH(secret, A(n-1))

  def p_sha256(secret, seed, length, offset \\ 0) do
    total = offset + length

    generate_prf_bytes(secret, seed, total)
    |> binary_part(offset, length)
  end

  defp generate_prf_bytes(secret, seed, needed) do
    generate_prf_bytes(secret, seed, seed, needed, <<>>)
  end

  defp generate_prf_bytes(_secret, _seed, _a, needed, acc) when byte_size(acc) >= needed do
    acc
  end

  defp generate_prf_bytes(secret, seed, a_prev, needed, acc) do
    a = :crypto.mac(:hmac, :sha256, secret, a_prev)
    chunk = :crypto.mac(:hmac, :sha256, secret, a <> seed)
    generate_prf_bytes(secret, seed, a, needed, acc <> chunk)
  end

  # --- Symmetric Key Derivation (Table 64-65) ---

  def derive_keys(opts) do
    client_nonce = Keyword.fetch!(opts, :client_nonce)
    server_nonce = Keyword.fetch!(opts, :server_nonce)
    sig_len = Keyword.fetch!(opts, :signing_key_length)
    enc_len = Keyword.fetch!(opts, :encrypting_key_length)
    iv_len = Keyword.fetch!(opts, :iv_length)

    # Lengths in bits, convert to bytes
    sig_bytes = div(sig_len, 8)
    enc_bytes = div(enc_len, 8)
    iv_bytes = div(iv_len, 8)

    total = sig_bytes + enc_bytes + iv_bytes

    # Client keys: secret=ServerNonce, seed=ClientNonce
    client_material = p_sha256(server_nonce, client_nonce, total)

    <<c_sig::binary-size(^sig_bytes), c_enc::binary-size(^enc_bytes), c_iv::binary-size(^iv_bytes)>> =
      client_material

    # Server keys: secret=ClientNonce, seed=ServerNonce
    server_material = p_sha256(client_nonce, server_nonce, total)

    <<s_sig::binary-size(^sig_bytes), s_enc::binary-size(^enc_bytes), s_iv::binary-size(^iv_bytes)>> =
      server_material

    %{
      client_signing_key: c_sig,
      client_encrypting_key: c_enc,
      client_iv: c_iv,
      server_signing_key: s_sig,
      server_encrypting_key: s_enc,
      server_iv: s_iv
    }
  end

  # --- HMAC-SHA256 ---

  def hmac_sha256(key, data) do
    :crypto.mac(:hmac, :sha256, key, data)
  end

  def verify_hmac_sha256(key, data, expected_mac) do
    computed = :crypto.mac(:hmac, :sha256, key, data)
    secure_compare(computed, expected_mac)
  end

  # --- AES-CBC ---

  def aes_256_cbc_encrypt(key, iv, plaintext) do
    :crypto.crypto_one_time(:aes_256_cbc, key, iv, plaintext, encrypt: true)
  end

  def aes_256_cbc_decrypt(key, iv, ciphertext) do
    :crypto.crypto_one_time(:aes_256_cbc, key, iv, ciphertext, encrypt: false)
  end

  def aes_128_cbc_encrypt(key, iv, plaintext) do
    :crypto.crypto_one_time(:aes_128_cbc, key, iv, plaintext, encrypt: true)
  end

  def aes_128_cbc_decrypt(key, iv, ciphertext) do
    :crypto.crypto_one_time(:aes_128_cbc, key, iv, ciphertext, encrypt: false)
  end

  # --- RSA Signing ---

  def rsa_sign(:rsa_pkcs15_sha256, private_key, data) do
    :public_key.sign(data, :sha256, private_key, rsa_padding: :rsa_pkcs1_padding)
  end

  def rsa_sign(:rsa_pss_sha256, private_key, data) do
    :public_key.sign(data, :sha256, private_key,
      rsa_padding: :rsa_pkcs1_pss_padding,
      rsa_pss_saltlen: 32,
      rsa_mgf1_md: :sha256
    )
  end

  def rsa_verify(:rsa_pkcs15_sha256, public_key, data, signature) do
    :public_key.verify(data, :sha256, signature, public_key, rsa_padding: :rsa_pkcs1_padding)
  end

  def rsa_verify(:rsa_pss_sha256, public_key, data, signature) do
    :public_key.verify(data, :sha256, signature, public_key,
      rsa_padding: :rsa_pkcs1_pss_padding,
      rsa_pss_saltlen: 32,
      rsa_mgf1_md: :sha256
    )
  end

  # --- RSA Encryption ---

  def rsa_encrypt(:rsa_oaep_sha1, public_key, plaintext) do
    :public_key.encrypt_public(plaintext, public_key,
      rsa_padding: :rsa_pkcs1_oaep_padding,
      rsa_oaep_md: :sha
    )
  end

  def rsa_encrypt(:rsa_oaep_sha256, public_key, plaintext) do
    :public_key.encrypt_public(plaintext, public_key,
      rsa_padding: :rsa_pkcs1_oaep_padding,
      rsa_oaep_md: :sha256
    )
  end

  def rsa_decrypt(:rsa_oaep_sha1, private_key, ciphertext) do
    :public_key.decrypt_private(ciphertext, private_key,
      rsa_padding: :rsa_pkcs1_oaep_padding,
      rsa_oaep_md: :sha
    )
  end

  def rsa_decrypt(:rsa_oaep_sha256, private_key, ciphertext) do
    :public_key.decrypt_private(ciphertext, private_key,
      rsa_padding: :rsa_pkcs1_oaep_padding,
      rsa_oaep_md: :sha256
    )
  end

  # --- Padding (Part 6, Section 6.7.2.5.1) ---
  # PaddingSize = PlainTextBlockSize -
  #   ((BytesToWrite + SignatureSize + 1) % PlainTextBlockSize)

  def padding_size(data_size, block_size, signature_size) do
    remainder = rem(data_size + 1 + signature_size, block_size)

    if remainder == 0 do
      0
    else
      block_size - remainder
    end
  end

  # --- HMAC-SHA384 ---

  def hmac_sha384(key, data) do
    :crypto.mac(:hmac, :sha384, key, data)
  end

  def verify_hmac_sha384(key, data, expected_mac) do
    computed = :crypto.mac(:hmac, :sha384, key, data)
    secure_compare(computed, expected_mac)
  end

  # --- HMAC dispatch by hash algorithm ---

  def hmac(:sha256, key, data), do: hmac_sha256(key, data)
  def hmac(:sha384, key, data), do: hmac_sha384(key, data)

  def verify_hmac(:sha256, key, data, mac), do: verify_hmac_sha256(key, data, mac)
  def verify_hmac(:sha384, key, data, mac), do: verify_hmac_sha384(key, data, mac)

  # --- ECDSA Signing / Verification ---

  def ecdsa_sign(:ecdsa_sha256, private_key, data) do
    der_sig = :public_key.sign(data, :sha256, private_key)
    ecdsa_der_to_raw(der_sig, 32)
  end

  def ecdsa_sign(:ecdsa_sha384, private_key, data) do
    der_sig = :public_key.sign(data, :sha384, private_key)
    ecdsa_der_to_raw(der_sig, 48)
  end

  def ecdsa_verify(:ecdsa_sha256, public_key, data, raw_signature) do
    der_sig = ecdsa_raw_to_der(raw_signature, 32)
    :public_key.verify(data, :sha256, der_sig, public_key)
  rescue
    _ -> false
  end

  def ecdsa_verify(:ecdsa_sha384, public_key, data, raw_signature) do
    der_sig = ecdsa_raw_to_der(raw_signature, 48)
    :public_key.verify(data, :sha384, der_sig, public_key)
  rescue
    _ -> false
  end

  # Convert DER-encoded ECDSA signature to raw r || s (each coord_size bytes, zero-padded)
  defp ecdsa_der_to_raw(<<0x30, _len, rest::binary>>, coord_size) do
    {r, rest2} = parse_der_integer(rest)
    {s, _} = parse_der_integer(rest2)
    pad_unsigned(r, coord_size) <> pad_unsigned(s, coord_size)
  end

  defp parse_der_integer(<<0x02, len, data::binary>>) do
    <<int_bytes::binary-size(^len), rest::binary>> = data
    # Strip leading zero byte if present (DER sign padding)
    int = :binary.decode_unsigned(int_bytes)
    {int, rest}
  end

  # Convert raw r || s to DER-encoded ECDSA signature
  defp ecdsa_raw_to_der(raw_sig, coord_size) do
    <<r_bytes::binary-size(^coord_size), s_bytes::binary-size(^coord_size)>> = raw_sig
    r = :binary.decode_unsigned(r_bytes)
    s = :binary.decode_unsigned(s_bytes)
    r_der = der_encode_integer(r)
    s_der = der_encode_integer(s)
    seq_content = r_der <> s_der
    <<0x30, byte_size(seq_content), seq_content::binary>>
  end

  defp der_encode_integer(n) when n >= 0 do
    bytes = :binary.encode_unsigned(n)
    # Add leading zero if high bit set (DER sign convention)
    bytes = if :binary.at(bytes, 0) >= 128, do: <<0>> <> bytes, else: bytes
    <<0x02, byte_size(bytes), bytes::binary>>
  end

  defp pad_unsigned(n, size) when is_integer(n) do
    bytes = :binary.encode_unsigned(n)
    pad_len = max(0, size - byte_size(bytes))
    :binary.copy(<<0>>, pad_len) <> bytes
  end

  # --- ECC Key Generation ---

  def generate_ec_keypair(curve) do
    {pub, priv} = :crypto.generate_key(:ecdh, curve)
    {pub, priv}
  end

  # --- ECDH Shared Secret ---

  def ecdh_shared_secret(peer_public_key, my_private_key, curve) do
    :crypto.compute_key(:ecdh, peer_public_key, my_private_key, curve)
  end

  # --- ECC Nonce Encoding/Decoding ---
  # For NIST and Brainpool: nonce = x || y (each zero-padded to coord_size)
  # Erlang public key format: <<0x04, x::binary-coord_size, y::binary-coord_size>>

  def encode_ecc_nonce(<<0x04, coords::binary>>) do
    coords
  end

  def decode_ecc_nonce(nonce, coord_size) do
    expected = coord_size * 2

    if byte_size(nonce) == expected do
      {:ok, <<0x04, nonce::binary>>}
    else
      {:error, :invalid_ecc_nonce_length}
    end
  end

  # --- HKDF (RFC 5869) ---

  @doc """
  HKDF Extract: PRK = HMAC-Hash(salt, ikm)
  """
  def hkdf_extract(hash, salt, ikm) do
    :crypto.mac(:hmac, hash, salt, ikm)
  end

  @doc """
  HKDF Expand: OKM = T(1) || T(2) || ... || T(N), truncated to length bytes.
  T(0) = empty, T(i) = HMAC-Hash(PRK, T(i-1) || info || i)
  """
  def hkdf_expand(hash, prk, info, length) do
    hash_len = hash_length(hash)
    n = ceil(length / hash_len)

    {okm, _} =
      Enum.reduce(1..n, {<<>>, <<>>}, fn i, {acc, t_prev} ->
        t = :crypto.mac(:hmac, hash, prk, t_prev <> info <> <<i>>)
        {acc <> t, t}
      end)

    binary_part(okm, 0, length)
  end

  @doc """
  HKDF key derivation for ECC per Part 6, §6.8.1.
  """
  def derive_keys_ecc(opts) do
    hash = Keyword.fetch!(opts, :hash)
    shared_secret = Keyword.fetch!(opts, :shared_secret)
    client_nonce = Keyword.fetch!(opts, :client_nonce)
    server_nonce = Keyword.fetch!(opts, :server_nonce)
    sig_len = Keyword.fetch!(opts, :signing_key_length)
    enc_len = Keyword.fetch!(opts, :encrypting_key_length)
    iv_len = Keyword.fetch!(opts, :iv_length)

    sig_bytes = div(sig_len, 8)
    enc_bytes = div(enc_len, 8)
    iv_bytes = div(iv_len, 8)
    total = sig_bytes + enc_bytes + iv_bytes

    # L as 16-bit LE integer
    l_bytes = <<total::little-16>>

    # Step 1: Calculate Salts (Part 6, §6.8.1)
    server_salt = l_bytes <> "opcua-server" <> server_nonce <> client_nonce
    client_salt = l_bytes <> "opcua-client" <> client_nonce <> server_nonce

    # Step 2 & 3: Extract + Expand for client keys
    client_prk = hkdf_extract(hash, client_salt, shared_secret)
    client_material = hkdf_expand(hash, client_prk, client_salt, total)

    <<c_sig::binary-size(^sig_bytes), c_enc::binary-size(^enc_bytes), c_iv::binary-size(^iv_bytes)>> =
      client_material

    # Step 2 & 3: Extract + Expand for server keys
    server_prk = hkdf_extract(hash, server_salt, shared_secret)
    server_material = hkdf_expand(hash, server_prk, server_salt, total)

    <<s_sig::binary-size(^sig_bytes), s_enc::binary-size(^enc_bytes), s_iv::binary-size(^iv_bytes)>> =
      server_material

    %{
      client_signing_key: c_sig,
      client_encrypting_key: c_enc,
      client_iv: c_iv,
      server_signing_key: s_sig,
      server_encrypting_key: s_enc,
      server_iv: s_iv
    }
  end

  @doc """
  Per-message IV derivation for ECC profiles (Part 6, Table 68).
  XOR first 8 bytes of base IV with TokenId(LE32) || LastSequenceNumber(LE32).
  """
  def derive_message_iv(base_iv, token_id, last_sequence_number) do
    mask = <<token_id::little-32, last_sequence_number::little-32>>
    <<iv_head::binary-8, iv_tail::binary>> = base_iv
    xored = :crypto.exor(iv_head, mask)
    xored <> iv_tail
  end

  defp hash_length(:sha256), do: 32
  defp hash_length(:sha384), do: 48

  # --- Constant-time comparison ---

  defp secure_compare(a, b) when byte_size(a) != byte_size(b), do: false

  defp secure_compare(a, b) do
    a_bytes = :binary.bin_to_list(a)
    b_bytes = :binary.bin_to_list(b)

    Enum.zip(a_bytes, b_bytes)
    |> Enum.reduce(0, fn {x, y}, acc -> Bitwise.bor(acc, Bitwise.bxor(x, y)) end)
    |> Kernel.==(0)
  end
end
