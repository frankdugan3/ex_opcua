defmodule ExOpcua.Security.SecureChannel do
  @moduledoc """
  Secure channel message security operations per Part 6, Section 6.7.

  Applies signing and encryption to MessageChunks:
  - Asymmetric security for OPN messages (RSA sign + RSA encrypt)
  - Symmetric security for MSG/CLO messages (HMAC sign + AES encrypt)

  The security operations follow the Part 6 message structure:
  1. Encode the chunk (header + security header + sequence header + body)
  2. Add padding to align encrypted block to cipher block size
  3. Sign: compute signature over (security header + sequence header + body + padding)
  4. Encrypt: encrypt (sequence header + body + padding + signature) [asymmetric]
             or (body + padding + signature) [symmetric - sequence header is in the clear]
  """

  alias ExOpcua.Protocol.Chunk
  alias ExOpcua.Protocol.Chunk.{AsymmetricSecurityHeader, SymmetricSecurityHeader}
  alias ExOpcua.Security.{Crypto, Policy}

  # --- Public API ---

  @doc """
  Apply signing and encryption to a chunk according to the security policy.
  Returns `{:ok, iodata}` with the fully secured message ready to send.
  """
  def sign_and_encrypt(%Chunk{} = chunk, %Policy{} = policy, ctx) do
    if Policy.none?(policy) do
      {:ok, Chunk.encode(chunk)}
    else
      security_mode = Map.get(ctx, :security_mode, :sign_and_encrypt)

      case {chunk.security_header, security_mode, Policy.ecc?(policy)} do
        # ECC asymmetric: always sign-only (no RSA-style encryption)
        {%AsymmetricSecurityHeader{}, _, true} -> ecc_asymmetric_sign_only(chunk, policy, ctx)
        # ECC symmetric: authenticated encryption (encrypt then MAC)
        {%SymmetricSecurityHeader{}, :sign, true} -> ecc_symmetric_sign_only(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, _, true} -> ecc_symmetric_sign_and_encrypt(chunk, policy, ctx)
        # RSA paths
        {%AsymmetricSecurityHeader{}, :sign, _} -> asymmetric_sign_only(chunk, policy, ctx)
        {%AsymmetricSecurityHeader{}, _, _} -> asymmetric_sign_and_encrypt(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, :sign, _} -> symmetric_sign_only(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, _, _} -> symmetric_sign_and_encrypt(chunk, policy, ctx)
      end
    end
  end

  @doc """
  Verify and decrypt a received chunk according to the security policy.
  Returns `{:ok, chunk_with_decrypted_body}` or `{:error, reason}`.
  """
  def verify_and_decrypt(%Chunk{} = chunk, %Policy{} = policy, ctx) do
    if Policy.none?(policy) do
      {:ok, chunk}
    else
      security_mode = Map.get(ctx, :security_mode, :sign_and_encrypt)

      case {chunk.security_header, security_mode, Policy.ecc?(policy)} do
        {%AsymmetricSecurityHeader{}, _, true} -> ecc_asymmetric_verify_only(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, :sign, true} -> ecc_symmetric_verify_only(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, _, true} -> ecc_symmetric_verify_and_decrypt(chunk, policy, ctx)
        {%AsymmetricSecurityHeader{}, :sign, _} -> asymmetric_verify_only(chunk, policy, ctx)
        {%AsymmetricSecurityHeader{}, _, _} -> asymmetric_verify_and_decrypt(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, :sign, _} -> symmetric_verify_only(chunk, policy, ctx)
        {%SymmetricSecurityHeader{}, _, _} -> symmetric_verify_and_decrypt(chunk, policy, ctx)
      end
    end
  end

  @doc """
  Validate received nonce length per Part 6, §6.7.5.
  """
  def validate_nonce(nonce, %Policy{} = policy) do
    if Policy.none?(policy) do
      :ok
    else
      validate_nonce_length(nonce, policy.secure_channel_nonce_length)
    end
  end

  defp validate_nonce_length(nonce, required_length) when byte_size(nonce) >= required_length, do: :ok

  defp validate_nonce_length(nonce, required_length) do
    {:error, {:bad_nonce_invalid, "Nonce is #{byte_size(nonce)} bytes, need >= #{required_length}"}}
  end

  @doc """
  Generate a nonce for the OpenSecureChannel exchange.
  For RSA: random bytes of policy-specified length.
  For ECC: ephemeral ECDH public key (x || y encoding).
  Returns `nonce` for RSA, `{nonce, ephemeral_private_key}` for ECC.
  """
  def generate_nonce(%Policy{} = policy) do
    if Policy.none?(policy) do
      <<>>
    else
      if Policy.ecc?(policy) do
        curve = Policy.curve(policy)
        {pub, priv} = Crypto.generate_ec_keypair(curve)
        nonce = Crypto.encode_ecc_nonce(pub)
        {nonce, priv}
      else
        :crypto.strong_rand_bytes(policy.secure_channel_nonce_length)
      end
    end
  end

  # --- Asymmetric Security (OPN messages) ---
  # Per Part 6, Section 6.7.2:
  # - Sign over: security header + sequence header + body + padding
  # - Encrypt: sequence header + body + padding + signature
  # - The message header and security header are NOT encrypted

  defp asymmetric_sign_and_encrypt(chunk, policy, ctx) do
    sender_private_key = ctx.sender_private_key
    receiver_public_key = ctx.receiver_public_key
    receiver_key_bytes = div(ctx.receiver_key_length_bits, 8)

    # Encode parts separately
    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    # Calculate sizes
    sig_algo = policy.asymmetric_signature_algorithm
    enc_algo = policy.asymmetric_encryption_algorithm
    signature_size = rsa_signature_size(sender_private_key)
    plain_block_size = rsa_plain_block_size(enc_algo, receiver_key_bytes)

    # Data to be encrypted (before padding): sequence_header + body
    to_encrypt_data = sequence_header_bytes <> body_bytes

    # Per Part 6, Section 6.7.2.5.1:
    # For RSA keys > 256 bytes (> 2048 bits), an ExtraPaddingByte is needed
    has_extra_padding = receiver_key_bytes > 256

    padding_size =
      calculate_asymmetric_padding_size(
        byte_size(to_encrypt_data),
        plain_block_size,
        signature_size,
        has_extra_padding
      )

    pad_value_low = rem(padding_size, 256)
    padding_data = :binary.copy(<<pad_value_low>>, padding_size)

    padding_field =
      if has_extra_padding do
        pad_value_high = div(padding_size, 256)
        padding_data <> <<pad_value_low, pad_value_high>>
      else
        padding_data <> <<pad_value_low>>
      end

    # Compute total message size (needed for header, which is part of signed data)
    plaintext_to_encrypt_size = byte_size(to_encrypt_data) + byte_size(padding_field) + signature_size
    num_blocks = div(plaintext_to_encrypt_size, plain_block_size)
    ciphertext_size = num_blocks * receiver_key_bytes
    total_size = 12 + byte_size(security_header_bytes) + ciphertext_size
    header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(header))

    # Sign: header + security_header + sequence_header + body + padding_field
    to_sign = header_bytes <> security_header_bytes <> to_encrypt_data <> padding_field
    signature = Crypto.rsa_sign(sig_algo, sender_private_key, to_sign)

    # Encrypt: sequence_header + body + padding_field + signature
    plaintext_to_encrypt = to_encrypt_data <> padding_field <> signature

    # RSA encrypt in blocks
    ciphertext =
      rsa_encrypt_blocks(enc_algo, receiver_public_key, plaintext_to_encrypt, plain_block_size)

    {:ok, [header_bytes, security_header_bytes, ciphertext]}
  end

  defp asymmetric_verify_and_decrypt(chunk, policy, ctx) do
    sender_public_key = ctx.sender_public_key
    receiver_private_key = ctx.receiver_private_key
    receiver_key_bytes = div(ctx.receiver_key_length_bits, 8)

    sig_algo = policy.asymmetric_signature_algorithm
    enc_algo = policy.asymmetric_encryption_algorithm

    # The chunk.body at this point contains the encrypted portion
    # (sequence header + body + padding + signature were encrypted together)
    # But Chunk.decode already parsed the security header, so chunk.body contains
    # the encrypted data that includes sequence_header + body + padding + signature

    # Actually, Chunk.decode parses: header -> security_header -> sequence_header -> body
    # But if the message is encrypted, the sequence_header + body are encrypted.
    # We need to work with the raw encrypted bytes.
    # The chunk as decoded has the encrypted bytes in sequence_header + body fields,
    # which is wrong. We need to get the raw bytes after the security header.

    # Re-encode what we have to get back the encrypted portion
    # The encrypted portion starts after the security header
    encrypted_data = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    # RSA decrypt in blocks
    plaintext =
      try do
        rsa_decrypt_blocks(enc_algo, receiver_private_key, encrypted_data, receiver_key_bytes)
      rescue
        _ -> :decrypt_failed
      end

    with :ok <- check_decrypt_result(plaintext),
         sender_key_bytes = rsa_key_bytes(sender_public_key),
         signature_size = sender_key_bytes,
         :ok <- check_plaintext_length(plaintext, signature_size + 1),
         :ok <-
           verify_asymmetric_signature(
             chunk,
             plaintext,
             signature_size,
             sig_algo,
             sender_public_key
           ) do
      signed_plaintext = binary_part(plaintext, 0, byte_size(plaintext) - signature_size)
      content = strip_asymmetric_padding(signed_plaintext, receiver_key_bytes)

      # Parse sequence header from content
      <<seq_num::little-32, req_id::little-32, body::binary>> = content

      {:ok,
       %{
         chunk
         | sequence_header: %Chunk.SequenceHeader{
             sequence_number: seq_num,
             request_id: req_id
           },
           body: body
       }}
    end
  end

  defp check_decrypt_result(:decrypt_failed), do: {:error, :decryption_failed}
  defp check_decrypt_result(_plaintext), do: :ok

  defp check_plaintext_length(plaintext, min_size) do
    if byte_size(plaintext) < min_size, do: {:error, :message_too_short}, else: :ok
  end

  defp verify_asymmetric_signature(chunk, plaintext, signature_size, sig_algo, sender_public_key) do
    signature = binary_part(plaintext, byte_size(plaintext) - signature_size, signature_size)
    signed_plaintext = binary_part(plaintext, 0, byte_size(plaintext) - signature_size)

    header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))

    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    to_verify = header_bytes <> security_header_bytes <> signed_plaintext

    if Crypto.rsa_verify(sig_algo, sender_public_key, to_verify, signature),
      do: :ok,
      else: {:error, :signature_invalid}
  end

  defp strip_asymmetric_padding(signed_plaintext, receiver_key_bytes) do
    has_extra_padding = receiver_key_bytes > 256

    {padding_size, padding_header_size} =
      if has_extra_padding do
        low = :binary.at(signed_plaintext, byte_size(signed_plaintext) - 2)
        high = :binary.at(signed_plaintext, byte_size(signed_plaintext) - 1)
        {low + high * 256, 2}
      else
        low = :binary.at(signed_plaintext, byte_size(signed_plaintext) - 1)
        {low, 1}
      end

    content_size = byte_size(signed_plaintext) - padding_size - padding_header_size
    binary_part(signed_plaintext, 0, content_size)
  end

  # --- Symmetric Security (MSG/CLO messages) ---
  # Per Part 6, Section 6.7.2:
  # - Sign over: header + security_header + sequence_header + body + padding
  # - Encrypt: sequence_header + body + padding + signature (only the payload portion)
  # Actually for symmetric: encrypt everything after the security header
  # i.e., encrypt(sequence_header + body + padding + signature)

  defp symmetric_sign_and_encrypt(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    encrypting_key = ctx.encrypting_key

    # Use the derived IV directly (per-message IV XOR is only for ECC profiles)
    iv = ctx.iv

    # Encode parts
    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    # Signature size from policy (in bits -> bytes)
    signature_size = div(policy.symmetric_signature_length, 8)
    block_size = cipher_block_size(policy.symmetric_encryption_algorithm)

    # Data to encrypt: sequence_header + body + padding + signature
    to_encrypt_unpadded = sequence_header_bytes <> body_bytes

    # Calculate padding
    padding_size = Crypto.padding_size(byte_size(to_encrypt_unpadded), block_size, signature_size)
    pad_byte = padding_size
    padding = :binary.copy(<<pad_byte>>, padding_size) <> <<pad_byte>>

    # Calculate final message size first (needed for signing)
    plaintext_to_encrypt = to_encrypt_unpadded <> padding
    total_encrypted_size = byte_size(plaintext_to_encrypt) + signature_size
    total_size = 12 + byte_size(security_header_bytes) + total_encrypted_size

    # Re-encode header with correct size
    final_header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(final_header))

    # Sign: header + security_header + sequence_header + body + padding
    to_sign = header_bytes <> security_header_bytes <> to_encrypt_unpadded <> padding
    signature = Crypto.hmac_sha256(signing_key, to_sign)

    # Encrypt: sequence_header + body + padding + signature
    to_encrypt = plaintext_to_encrypt <> signature

    ciphertext =
      symmetric_encrypt(policy.symmetric_encryption_algorithm, encrypting_key, iv, to_encrypt)

    {:ok, [header_bytes, security_header_bytes, ciphertext]}
  end

  defp symmetric_verify_and_decrypt(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    encrypting_key = ctx.encrypting_key

    # Use the derived IV directly (per-message IV XOR is only for ECC profiles)
    iv = ctx.iv

    signature_size = div(policy.symmetric_signature_length, 8)
    block_size = cipher_block_size(policy.symmetric_encryption_algorithm)

    # The encrypted portion: sequence_header + body (as stored in chunk)
    # Chunk.decode already split these, but they're actually encrypted together.
    # We need to reconstruct the encrypted bytes.
    encrypted_data = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    with :ok <- check_block_alignment(encrypted_data, block_size) do
      # Decrypt
      plaintext =
        symmetric_decrypt(
          policy.symmetric_encryption_algorithm,
          encrypting_key,
          iv,
          encrypted_data
        )

      with :ok <- check_plaintext_length(plaintext, signature_size + 1 + 8),
           :ok <- verify_symmetric_signature(chunk, plaintext, signature_size, signing_key) do
        content = strip_symmetric_padding(plaintext, signature_size)

        # Parse sequence header from content
        <<seq_num::little-32, req_id::little-32, body::binary>> = content

        {:ok,
         %{
           chunk
           | sequence_header: %Chunk.SequenceHeader{
               sequence_number: seq_num,
               request_id: req_id
             },
             body: body
         }}
      end
    end
  end

  defp check_block_alignment(data, block_size) do
    if rem(byte_size(data), block_size) == 0, do: :ok, else: {:error, :invalid_block_alignment}
  end

  defp verify_symmetric_signature(chunk, plaintext, signature_size, signing_key) do
    signature = binary_part(plaintext, byte_size(plaintext) - signature_size, signature_size)
    before_sig = binary_part(plaintext, 0, byte_size(plaintext) - signature_size)

    header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))
    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    to_verify = header_bytes <> security_header_bytes <> before_sig

    if Crypto.verify_hmac_sha256(signing_key, to_verify, signature),
      do: :ok,
      else: {:error, :signature_invalid}
  end

  defp strip_symmetric_padding(plaintext, signature_size) do
    before_sig = binary_part(plaintext, 0, byte_size(plaintext) - signature_size)
    padding_size_byte = :binary.at(before_sig, byte_size(before_sig) - 1)
    padding_total = padding_size_byte + 1
    binary_part(before_sig, 0, byte_size(before_sig) - padding_total)
  end

  # --- Symmetric Sign-Only (Part 6, §6.7.4) ---
  # Sign mode: signature appended after body, no padding, no encryption.

  defp symmetric_sign_only(chunk, policy, ctx) do
    signing_key = ctx.signing_key

    signature_size = div(policy.symmetric_signature_length, 8)

    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    payload = sequence_header_bytes <> body_bytes
    total_size = 12 + byte_size(security_header_bytes) + byte_size(payload) + signature_size
    final_header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(final_header))

    to_sign = header_bytes <> security_header_bytes <> payload
    signature = Crypto.hmac_sha256(signing_key, to_sign)

    {:ok, [header_bytes, security_header_bytes, payload, signature]}
  end

  defp symmetric_verify_only(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    signature_size = div(policy.symmetric_signature_length, 8)

    # chunk.body at this point includes sequence_header + body + signature
    # (Chunk.decode parsed the security header but treated the rest as raw data)
    raw = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    if byte_size(raw) < signature_size + 8 do
      {:error, :message_too_short}
    else
      signature = binary_part(raw, byte_size(raw) - signature_size, signature_size)
      content = binary_part(raw, 0, byte_size(raw) - signature_size)

      header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))
      security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
      to_verify = header_bytes <> security_header_bytes <> content

      if Crypto.verify_hmac_sha256(signing_key, to_verify, signature) do
        <<seq_num::little-32, req_id::little-32, body::binary>> = content

        {:ok,
         %{
           chunk
           | sequence_header: %Chunk.SequenceHeader{
               sequence_number: seq_num,
               request_id: req_id
             },
             body: body
         }}
      else
        {:error, :signature_invalid}
      end
    end
  end

  # --- Asymmetric Sign-Only (Part 6, §6.7.4) ---

  defp asymmetric_sign_only(chunk, policy, ctx) do
    sender_private_key = ctx.sender_private_key
    sig_algo = policy.asymmetric_signature_algorithm

    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    payload = sequence_header_bytes <> body_bytes
    signature_size = rsa_signature_size(sender_private_key)

    total_size = 12 + byte_size(security_header_bytes) + byte_size(payload) + signature_size
    header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(header))

    to_sign = header_bytes <> security_header_bytes <> payload
    signature = Crypto.rsa_sign(sig_algo, sender_private_key, to_sign)

    {:ok, [header_bytes, security_header_bytes, payload, signature]}
  end

  defp asymmetric_verify_only(chunk, policy, ctx) do
    sender_public_key = ctx.sender_public_key
    sig_algo = policy.asymmetric_signature_algorithm
    sender_key_bytes = rsa_key_bytes(sender_public_key)

    header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))

    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    raw = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    if byte_size(raw) < sender_key_bytes + 8 do
      {:error, :message_too_short}
    else
      signature = binary_part(raw, byte_size(raw) - sender_key_bytes, sender_key_bytes)
      content = binary_part(raw, 0, byte_size(raw) - sender_key_bytes)

      to_verify = header_bytes <> security_header_bytes <> content

      if Crypto.rsa_verify(sig_algo, sender_public_key, to_verify, signature) do
        <<seq_num::little-32, req_id::little-32, body::binary>> = content

        {:ok,
         %{
           chunk
           | sequence_header: %Chunk.SequenceHeader{
               sequence_number: seq_num,
               request_id: req_id
             },
             body: body
         }}
      else
        {:error, :signature_invalid}
      end
    end
  end

  # --- RSA helpers ---

  defp rsa_signature_size(private_key) do
    rsa_key_bytes(private_key)
  end

  defp rsa_key_bytes({:RSAPrivateKey, _, modulus, _, _, _, _, _, _, _, _}) do
    byte_size(:binary.encode_unsigned(modulus))
  end

  defp rsa_key_bytes({:RSAPublicKey, modulus, _}) do
    byte_size(:binary.encode_unsigned(modulus))
  end

  defp rsa_plain_block_size(:rsa_oaep_sha1, key_bytes) do
    # RSA-OAEP with SHA-1: plaintext block = key_bytes - 42
    key_bytes - 42
  end

  defp rsa_plain_block_size(:rsa_oaep_sha256, key_bytes) do
    # RSA-OAEP with SHA-256: plaintext block = key_bytes - 66
    key_bytes - 66
  end

  defp rsa_encrypt_blocks(algo, public_key, plaintext, block_size) do
    for <<block::binary-size(^block_size) <- plaintext>>, into: <<>> do
      Crypto.rsa_encrypt(algo, public_key, block)
    end
  end

  defp rsa_decrypt_blocks(algo, private_key, ciphertext, cipher_block_size) do
    for <<block::binary-size(^cipher_block_size) <- ciphertext>>, into: <<>> do
      Crypto.rsa_decrypt(algo, private_key, block)
    end
  end

  defp calculate_asymmetric_padding_size(data_size, plain_block_size, signature_size, has_extra_padding) do
    padding_header = if has_extra_padding, do: 2, else: 1
    # Total encrypted = data_size + padding_header + padding_size + signature_size
    # Must be multiple of plain_block_size
    total_without_padding = data_size + padding_header + signature_size
    remainder = rem(total_without_padding, plain_block_size)

    if remainder == 0 do
      0
    else
      plain_block_size - remainder
    end
  end

  # --- Symmetric crypto dispatch ---

  defp symmetric_encrypt(:aes_256_cbc, key, iv, plaintext) do
    Crypto.aes_256_cbc_encrypt(key, iv, plaintext)
  end

  defp symmetric_encrypt(:aes_128_cbc, key, iv, plaintext) do
    Crypto.aes_128_cbc_encrypt(key, iv, plaintext)
  end

  defp symmetric_decrypt(:aes_256_cbc, key, iv, ciphertext) do
    Crypto.aes_256_cbc_decrypt(key, iv, ciphertext)
  end

  defp symmetric_decrypt(:aes_128_cbc, key, iv, ciphertext) do
    Crypto.aes_128_cbc_decrypt(key, iv, ciphertext)
  end

  defp cipher_block_size(:aes_256_cbc), do: 16
  defp cipher_block_size(:aes_128_cbc), do: 16

  # ============================================================
  # ECC Asymmetric Security (OPN messages) — Sign-only
  # Per Part 6, §6.8.1: ECC OPN is always sign-only, no encryption.
  # ============================================================

  defp ecc_asymmetric_sign_only(chunk, policy, ctx) do
    sender_private_key = ctx.sender_private_key
    sig_algo = policy.asymmetric_signature_algorithm
    sig_size = Policy.ecdsa_signature_size(policy)

    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    payload = sequence_header_bytes <> body_bytes
    total_size = 12 + byte_size(security_header_bytes) + byte_size(payload) + sig_size
    header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(header))

    to_sign = header_bytes <> security_header_bytes <> payload
    signature = Crypto.ecdsa_sign(sig_algo, sender_private_key, to_sign)

    {:ok, [header_bytes, security_header_bytes, payload, signature]}
  end

  defp ecc_asymmetric_verify_only(chunk, policy, ctx) do
    sender_public_key = ctx.sender_public_key
    sig_algo = policy.asymmetric_signature_algorithm
    sig_size = Policy.ecdsa_signature_size(policy)

    header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))

    security_header_bytes =
      IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(chunk.security_header))

    raw = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    if byte_size(raw) < sig_size + 8 do
      {:error, :message_too_short}
    else
      signature = binary_part(raw, byte_size(raw) - sig_size, sig_size)
      content = binary_part(raw, 0, byte_size(raw) - sig_size)

      to_verify = header_bytes <> security_header_bytes <> content

      if Crypto.ecdsa_verify(sig_algo, sender_public_key, to_verify, signature) do
        <<seq_num::little-32, req_id::little-32, body::binary>> = content

        {:ok,
         %{
           chunk
           | sequence_header: %Chunk.SequenceHeader{
               sequence_number: seq_num,
               request_id: req_id
             },
             body: body
         }}
      else
        {:error, :signature_invalid}
      end
    end
  end

  # ============================================================
  # ECC Symmetric Security (MSG/CLO) — Authenticated Encryption
  # Per Part 6, §6.8.1, Figure 14: Encrypt first, then sign.
  # Signature covers: msg_header + sec_header + encrypted_data
  # Per-message IV: XOR base IV with TokenId + LastSequenceNumber
  # ============================================================

  defp ecc_derive_message_iv(ctx) do
    Crypto.derive_message_iv(ctx.iv, ctx.token_id, ctx.last_sequence_number)
  end

  defp ecc_symmetric_hmac(policy) do
    Policy.kdf_hash(policy)
  end

  defp ecc_symmetric_sign_and_encrypt(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    encrypting_key = ctx.encrypting_key
    iv = ecc_derive_message_iv(ctx)
    hash = ecc_symmetric_hmac(policy)

    signature_size = div(policy.symmetric_signature_length, 8)
    block_size = cipher_block_size(policy.symmetric_encryption_algorithm)

    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    # Data to encrypt: sequence_header + body, padded to block boundary
    plaintext = sequence_header_bytes <> body_bytes
    padding_needed = block_padding(byte_size(plaintext), block_size)
    padded_plaintext = plaintext <> :binary.copy(<<0>>, padding_needed)

    # Encrypt
    ciphertext =
      symmetric_encrypt(policy.symmetric_encryption_algorithm, encrypting_key, iv, padded_plaintext)

    # Calculate total message size
    total_size = 12 + byte_size(security_header_bytes) + byte_size(ciphertext) + signature_size
    final_header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(final_header))

    # Sign: HMAC over msg_header + sec_header + encrypted_data
    to_sign = header_bytes <> security_header_bytes <> ciphertext
    signature = Crypto.hmac(hash, signing_key, to_sign)

    {:ok, [header_bytes, security_header_bytes, ciphertext, signature]}
  end

  defp ecc_symmetric_verify_and_decrypt(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    encrypting_key = ctx.encrypting_key
    iv = ecc_derive_message_iv(ctx)
    hash = ecc_symmetric_hmac(policy)

    signature_size = div(policy.symmetric_signature_length, 8)
    block_size = cipher_block_size(policy.symmetric_encryption_algorithm)

    # Raw data after security header: encrypted_data + signature
    raw = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    with :ok <- check_min_size(raw, signature_size + 8),
         {encrypted_data, signature} = split_signature(raw, signature_size),
         :ok <- check_block_alignment(encrypted_data, block_size),
         :ok <- ecc_verify_hmac(chunk, encrypted_data, signature, hash, signing_key) do
      plaintext =
        symmetric_decrypt(policy.symmetric_encryption_algorithm, encrypting_key, iv, encrypted_data)

      <<seq_num::little-32, req_id::little-32, body_with_padding::binary>> = plaintext

      {:ok,
       %{
         chunk
         | sequence_header: %Chunk.SequenceHeader{
             sequence_number: seq_num,
             request_id: req_id
           },
           body: body_with_padding
       }}
    end
  end

  defp check_min_size(data, min) do
    if byte_size(data) < min, do: {:error, :message_too_short}, else: :ok
  end

  defp split_signature(raw, sig_size) do
    {binary_part(raw, 0, byte_size(raw) - sig_size), binary_part(raw, byte_size(raw) - sig_size, sig_size)}
  end

  defp ecc_verify_hmac(chunk, encrypted_data, signature, hash, signing_key) do
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))
    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    to_verify = header_bytes <> security_header_bytes <> encrypted_data

    if Crypto.verify_hmac(hash, signing_key, to_verify, signature),
      do: :ok,
      else: {:error, :signature_invalid}
  end

  defp ecc_symmetric_sign_only(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    hash = ecc_symmetric_hmac(policy)
    signature_size = div(policy.symmetric_signature_length, 8)

    security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
    sequence_header_bytes = Chunk.encode_sequence_header(chunk.sequence_header)
    body_bytes = IO.iodata_to_binary(chunk.body)

    payload = sequence_header_bytes <> body_bytes
    total_size = 12 + byte_size(security_header_bytes) + byte_size(payload) + signature_size
    final_header = %{chunk.header | message_size: total_size}
    header_bytes = IO.iodata_to_binary(Chunk.encode_header(final_header))

    to_sign = header_bytes <> security_header_bytes <> payload
    signature = Crypto.hmac(hash, signing_key, to_sign)

    {:ok, [header_bytes, security_header_bytes, payload, signature]}
  end

  defp ecc_symmetric_verify_only(chunk, policy, ctx) do
    signing_key = ctx.signing_key
    hash = ecc_symmetric_hmac(policy)
    signature_size = div(policy.symmetric_signature_length, 8)

    raw = Chunk.encode_sequence_header(chunk.sequence_header) <> chunk.body

    if byte_size(raw) < signature_size + 8 do
      {:error, :message_too_short}
    else
      signature = binary_part(raw, byte_size(raw) - signature_size, signature_size)
      content = binary_part(raw, 0, byte_size(raw) - signature_size)

      header_bytes = IO.iodata_to_binary(Chunk.encode_header(chunk.header))
      security_header_bytes = Chunk.encode_symmetric_security_header(chunk.security_header)
      to_verify = header_bytes <> security_header_bytes <> content

      if Crypto.verify_hmac(hash, signing_key, to_verify, signature) do
        <<seq_num::little-32, req_id::little-32, body::binary>> = content

        {:ok,
         %{
           chunk
           | sequence_header: %Chunk.SequenceHeader{
               sequence_number: seq_num,
               request_id: req_id
             },
             body: body
         }}
      else
        {:error, :signature_invalid}
      end
    end
  end

  # Zero-pad to next block boundary
  defp block_padding(size, block_size) do
    rem = rem(size, block_size)
    if rem == 0, do: 0, else: block_size - rem
  end
end
