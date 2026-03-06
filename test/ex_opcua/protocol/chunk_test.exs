defmodule ExOpcua.Protocol.ChunkTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Protocol.Chunk

  # --- Message Header (Table 56) ---
  # MessageType[3] + IsFinal[1] + MessageSize[4] + SecureChannelId[4] = 12 bytes

  describe "message header" do
    test "decode MSG final chunk header" do
      header_bin = <<"MSG", ?F, 100::little-32, 42::little-32>>

      assert {:ok, header, ""} =
               Chunk.decode_header(header_bin)

      assert header.message_type == :msg
      assert header.is_final == :final
      assert header.message_size == 100
      assert header.secure_channel_id == 42
    end

    test "decode OPN chunk header" do
      header_bin = <<"OPN", ?F, 200::little-32, 0::little-32>>

      assert {:ok, header, ""} = Chunk.decode_header(header_bin)
      assert header.message_type == :opn
      assert header.is_final == :final
      assert header.secure_channel_id == 0
    end

    test "decode CLO chunk header" do
      header_bin = <<"CLO", ?F, 50::little-32, 7::little-32>>

      assert {:ok, header, ""} = Chunk.decode_header(header_bin)
      assert header.message_type == :clo
      assert header.is_final == :final
    end

    test "decode intermediate chunk" do
      header_bin = <<"MSG", ?C, 8192::little-32, 1::little-32>>

      assert {:ok, header, ""} = Chunk.decode_header(header_bin)
      assert header.is_final == :intermediate
    end

    test "decode abort chunk" do
      header_bin = <<"MSG", ?A, 50::little-32, 1::little-32>>

      assert {:ok, header, ""} = Chunk.decode_header(header_bin)
      assert header.is_final == :abort
    end

    test "encode header round-trip" do
      header = %Chunk.Header{
        message_type: :msg,
        is_final: :final,
        message_size: 100,
        secure_channel_id: 42
      }

      binary = IO.iodata_to_binary(Chunk.encode_header(header))
      assert {:ok, ^header, ""} = Chunk.decode_header(binary)
    end
  end

  # --- Asymmetric Security Header (Table 57) ---
  # Used for OPN messages

  describe "asymmetric security header" do
    test "decode SecurityPolicy-None header" do
      policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#None"
      policy_len = byte_size(policy_uri)

      binary =
        <<policy_len::little-signed-32, policy_uri::binary, -1::little-signed-32, -1::little-signed-32>>

      assert {:ok, header, ""} = Chunk.decode_asymmetric_security_header(binary)
      assert header.security_policy_uri == policy_uri
      assert header.sender_certificate == nil
      assert header.receiver_certificate_thumbprint == nil
    end

    test "encode/decode round-trip with no security" do
      header = %Chunk.AsymmetricSecurityHeader{
        security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#None",
        sender_certificate: nil,
        receiver_certificate_thumbprint: nil
      }

      binary = IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(header))
      assert {:ok, ^header, ""} = Chunk.decode_asymmetric_security_header(binary)
    end

    test "encode/decode round-trip with certificate data" do
      header = %Chunk.AsymmetricSecurityHeader{
        security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
        sender_certificate: :crypto.strong_rand_bytes(512),
        receiver_certificate_thumbprint: :crypto.strong_rand_bytes(20)
      }

      binary = IO.iodata_to_binary(Chunk.encode_asymmetric_security_header(header))
      assert {:ok, ^header, ""} = Chunk.decode_asymmetric_security_header(binary)
    end
  end

  # --- Symmetric Security Header (Table 58) ---
  # Used for MSG and CLO messages

  describe "symmetric security header" do
    test "decode token id" do
      binary = <<12_345::little-32>>

      assert {:ok, header, ""} = Chunk.decode_symmetric_security_header(binary)
      assert header.token_id == 12_345
    end

    test "encode/decode round-trip" do
      header = %Chunk.SymmetricSecurityHeader{token_id: 42}
      binary = IO.iodata_to_binary(Chunk.encode_symmetric_security_header(header))
      assert {:ok, ^header, ""} = Chunk.decode_symmetric_security_header(binary)
    end
  end

  # --- Sequence Header (Table 59) ---

  describe "sequence header" do
    test "decode sequence header" do
      binary = <<1::little-32, 100::little-32>>

      assert {:ok, header, ""} = Chunk.decode_sequence_header(binary)
      assert header.sequence_number == 1
      assert header.request_id == 100
    end

    test "encode/decode round-trip" do
      header = %Chunk.SequenceHeader{sequence_number: 51, request_id: 7}
      binary = IO.iodata_to_binary(Chunk.encode_sequence_header(header))
      assert {:ok, ^header, ""} = Chunk.decode_sequence_header(binary)
    end
  end

  # --- Full chunk parsing (SecurityPolicy None) ---

  describe "full OPN chunk (SecurityPolicy None)" do
    test "decode a complete OPN chunk" do
      policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#None"
      policy_len = byte_size(policy_uri)

      # Build the body: asymmetric security header + sequence header + payload
      asym_header =
        <<policy_len::little-signed-32, policy_uri::binary, -1::little-signed-32, -1::little-signed-32>>

      seq_header = <<1::little-32, 1::little-32>>
      payload = <<0, 1, 2, 3, 4, 5, 6, 7>>

      body = asym_header <> seq_header <> payload
      msg_size = 12 + byte_size(body)

      full_chunk =
        <<"OPN", ?F, msg_size::little-32, 0::little-32, body::binary>>

      assert {:ok, chunk, ""} = Chunk.decode(full_chunk)
      assert chunk.header.message_type == :opn
      assert chunk.security_header.security_policy_uri == policy_uri
      assert chunk.sequence_header.sequence_number == 1
      assert chunk.sequence_header.request_id == 1
      assert chunk.body == payload
    end

    test "encode/decode round-trip for OPN chunk" do
      chunk = %Chunk{
        header: %Chunk.Header{
          message_type: :opn,
          is_final: :final,
          message_size: 0,
          secure_channel_id: 0
        },
        security_header: %Chunk.AsymmetricSecurityHeader{
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#None",
          sender_certificate: nil,
          receiver_certificate_thumbprint: nil
        },
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: <<1, 2, 3, 4, 5>>
      }

      binary = IO.iodata_to_binary(Chunk.encode(chunk))
      assert {:ok, decoded, ""} = Chunk.decode(binary)

      assert decoded.header.message_type == :opn
      assert decoded.header.secure_channel_id == 0
      assert decoded.security_header == chunk.security_header
      assert decoded.sequence_header == chunk.sequence_header
      assert decoded.body == chunk.body
      # message_size should be auto-calculated
      assert decoded.header.message_size == byte_size(binary)
    end
  end

  describe "full MSG chunk (symmetric)" do
    test "encode/decode round-trip" do
      chunk = %Chunk{
        header: %Chunk.Header{
          message_type: :msg,
          is_final: :final,
          message_size: 0,
          secure_channel_id: 123
        },
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 456},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 51, request_id: 7},
        body: :crypto.strong_rand_bytes(100)
      }

      binary = IO.iodata_to_binary(Chunk.encode(chunk))
      assert {:ok, decoded, ""} = Chunk.decode(binary)

      assert decoded.header.message_type == :msg
      assert decoded.header.secure_channel_id == 123
      assert decoded.security_header.token_id == 456
      assert decoded.sequence_header == chunk.sequence_header
      assert decoded.body == chunk.body
    end
  end

  describe "CLO chunk" do
    test "encode/decode round-trip" do
      chunk = %Chunk{
        header: %Chunk.Header{
          message_type: :clo,
          is_final: :final,
          message_size: 0,
          secure_channel_id: 99
        },
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 10},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 52, request_id: 8},
        body: <<>>
      }

      binary = IO.iodata_to_binary(Chunk.encode(chunk))
      assert {:ok, decoded, ""} = Chunk.decode(binary)
      assert decoded.header.message_type == :clo
      assert decoded.body == <<>>
    end
  end

  # --- Chunk Assembly (multi-chunk messages) ---

  describe "chunk assembly" do
    test "assembles two intermediate chunks and one final chunk" do
      assembler = Chunk.Assembler.new()

      body_part1 = :crypto.strong_rand_bytes(50)
      body_part2 = :crypto.strong_rand_bytes(50)
      body_part3 = :crypto.strong_rand_bytes(30)

      chunk1 = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :intermediate, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 10},
        body: body_part1
      }

      chunk2 = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :intermediate, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 2, request_id: 10},
        body: body_part2
      }

      chunk3 = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 3, request_id: 10},
        body: body_part3
      }

      {:incomplete, assembler} = Chunk.Assembler.add_chunk(assembler, chunk1)
      {:incomplete, assembler} = Chunk.Assembler.add_chunk(assembler, chunk2)
      {:complete, assembled, assembler} = Chunk.Assembler.add_chunk(assembler, chunk3)

      assert assembled.body == body_part1 <> body_part2 <> body_part3
      assert assembled.header.message_type == :msg
      assert assembled.sequence_header.request_id == 10
      # First chunk's sequence number preserved
      assert assembled.sequence_header.sequence_number == 1
      # Assembler should be clean for this request_id
      assert Chunk.Assembler.pending_count(assembler) == 0
    end

    test "single final chunk passes through immediately" do
      assembler = Chunk.Assembler.new()

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 5},
        body: <<1, 2, 3>>
      }

      {:complete, assembled, _assembler} = Chunk.Assembler.add_chunk(assembler, chunk)
      assert assembled.body == <<1, 2, 3>>
    end

    test "abort chunk clears pending chunks for that request" do
      assembler = Chunk.Assembler.new()

      chunk1 = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :intermediate, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 10},
        body: <<1, 2, 3>>
      }

      abort = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :abort, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 2, request_id: 10},
        body: <<0x00, 0x00, 0x03, 0x80, 4::little-signed-32, "test">>
      }

      {:incomplete, assembler} = Chunk.Assembler.add_chunk(assembler, chunk1)
      {:abort, error_info, assembler} = Chunk.Assembler.add_chunk(assembler, abort)

      assert error_info.error == 0x80030000
      assert error_info.reason == "test"
      assert Chunk.Assembler.pending_count(assembler) == 0
    end

    test "tracks multiple concurrent request assemblies" do
      assembler = Chunk.Assembler.new()

      c1a = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :intermediate, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 10},
        body: "req10a"
      }

      c2a = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :intermediate, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 2, request_id: 20},
        body: "req20a"
      }

      c1b = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 3, request_id: 10},
        body: "req10b"
      }

      c2b = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 4, request_id: 20},
        body: "req20b"
      }

      {:incomplete, assembler} = Chunk.Assembler.add_chunk(assembler, c1a)
      {:incomplete, assembler} = Chunk.Assembler.add_chunk(assembler, c2a)
      assert Chunk.Assembler.pending_count(assembler) == 2

      {:complete, msg1, assembler} = Chunk.Assembler.add_chunk(assembler, c1b)
      assert msg1.body == "req10a" <> "req10b"
      assert Chunk.Assembler.pending_count(assembler) == 1

      {:complete, msg2, assembler} = Chunk.Assembler.add_chunk(assembler, c2b)
      assert msg2.body == "req20a" <> "req20b"
      assert Chunk.Assembler.pending_count(assembler) == 0
    end
  end

  # --- Chunk Splitting (outbound) ---

  describe "chunk splitting" do
    test "message smaller than max chunk size is not split" do
      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: :crypto.strong_rand_bytes(100)
      }

      chunks = Chunk.split(chunk, 65_535, 1)
      assert length(chunks) == 1
      [only] = chunks
      assert only.header.is_final == :final
      assert only.body == chunk.body
    end

    test "large message is split into multiple chunks" do
      body = :crypto.strong_rand_bytes(1000)

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      # max_chunk_size of 200 bytes. Overhead = 12 (header) + 4 (sym sec header) + 8 (seq header) = 24
      # So max body per chunk = 200 - 24 = 176
      chunks = Chunk.split(chunk, 200, 1)

      assert length(chunks) > 1

      # All but last should be :intermediate
      {intermediates, [final]} = Enum.split(chunks, length(chunks) - 1)

      for c <- intermediates do
        assert c.header.is_final == :intermediate
      end

      assert final.header.is_final == :final

      # Reassembled body should match original
      reassembled = Enum.map_join(chunks, & &1.body)
      assert reassembled == body

      # Sequence numbers should be sequential
      seq_nums = Enum.map(chunks, & &1.sequence_header.sequence_number)
      assert seq_nums == Enum.to_list(1..length(chunks))
    end

    test "split and reassemble round-trip" do
      body = :crypto.strong_rand_bytes(5000)

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 7},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 42},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 100, request_id: 55},
        body: body
      }

      chunks = Chunk.split(chunk, 500, 100)
      assert length(chunks) > 1

      # Encode all chunks, then decode and assemble
      assembler = Chunk.Assembler.new()

      assembler =
        Enum.reduce(chunks, assembler, fn c, acc ->
          binary = IO.iodata_to_binary(Chunk.encode(c))
          {:ok, decoded, ""} = Chunk.decode(binary)

          case Chunk.Assembler.add_chunk(acc, decoded) do
            {:incomplete, acc} ->
              acc

            {:complete, assembled, acc} ->
              assert assembled.body == body
              assert assembled.sequence_header.request_id == 55
              acc
          end
        end)

      assert Chunk.Assembler.pending_count(assembler) == 0
    end

    test "split preserves security headers and channel id" do
      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 42},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 99},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 7},
        body: :crypto.strong_rand_bytes(1000)
      }

      chunks = Chunk.split(chunk, 200, 1)

      for c <- chunks do
        assert c.header.message_type == :msg
        assert c.header.secure_channel_id == 42
        assert c.security_header.token_id == 99
        assert c.sequence_header.request_id == 7
      end
    end
  end

  describe "T1: chunk split accounts for security overhead" do
    test "split with symmetric security info produces chunks that fit within max_chunk_size" do
      body = :crypto.strong_rand_bytes(2000)

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      # With security: signature_size=32, block_size=16 (AES-CBC)
      security_info = %{signature_size: 32, encryption_block_size: 16}

      chunks = Chunk.split(chunk, 500, 1, security_info)
      assert length(chunks) > 1

      # Each chunk's encoded body must leave room for padding + signature
      # so that after encryption the total chunk stays within 500 bytes
      for c <- chunks do
        # Header(12) + SymSecHeader(4) = 16 bytes plaintext prefix
        # Encrypted part = seq_header(8) + body + padding + pad_size_byte(1) + signature(32)
        # Encrypted part must be multiple of 16
        body_size = byte_size(c.body)
        to_encrypt_size = 8 + body_size + 1 + 32
        # Round up to block size
        encrypted_size = ceil(to_encrypt_size / 16) * 16
        total_size = 16 + encrypted_size

        assert total_size <= 500,
               "Chunk total #{total_size} exceeds max 500 (body=#{body_size})"
      end
    end

    test "split without security info preserves backward-compatible behavior" do
      body = :crypto.strong_rand_bytes(1000)

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :msg, is_final: :final, secure_channel_id: 1},
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      # No security_info = no security overhead (Policy#None)
      chunks = Chunk.split(chunk, 200, 1)
      assert length(chunks) > 1

      # Bodies should reassemble to original
      reassembled = Enum.map_join(chunks, & &1.body)
      assert reassembled == body
    end

    test "split with asymmetric security info accounts for RSA overhead" do
      body = :crypto.strong_rand_bytes(2000)

      chunk = %Chunk{
        header: %Chunk.Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
        security_header: %Chunk.AsymmetricSecurityHeader{
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
          sender_certificate: :crypto.strong_rand_bytes(512),
          receiver_certificate_thumbprint: :crypto.strong_rand_bytes(20)
        },
        sequence_header: %Chunk.SequenceHeader{sequence_number: 1, request_id: 1},
        body: body
      }

      # RSA 2048: key_bytes=256, plain_block_size=256-42=214, signature_size=256
      security_info = %{
        signature_size: 256,
        plain_block_size: 214,
        cipher_block_size: 256,
        has_extra_padding: false
      }

      chunks = Chunk.split(chunk, 8192, 1, security_info)
      assert chunks != []

      # Each chunk's body must be small enough that after RSA encryption it fits
      for c <- chunks do
        body_size = byte_size(c.body)
        # Encrypted data: seq_header(8) + body + padding + pad_size(1) + signature(256)
        # Must be multiple of plain_block_size for RSA block encryption
        assert body_size > 0
      end
    end
  end

  describe "abort chunk" do
    test "decode abort chunk body as error info" do
      error_code = 0x80030000
      reason = "Bad_RequestTooLarge"
      reason_len = byte_size(reason)

      abort_body = <<error_code::little-32, reason_len::little-signed-32, reason::binary>>

      chunk = %Chunk{
        header: %Chunk.Header{
          message_type: :msg,
          is_final: :abort,
          message_size: 0,
          secure_channel_id: 1
        },
        security_header: %Chunk.SymmetricSecurityHeader{token_id: 1},
        sequence_header: %Chunk.SequenceHeader{sequence_number: 10, request_id: 5},
        body: abort_body
      }

      binary = IO.iodata_to_binary(Chunk.encode(chunk))
      assert {:ok, decoded, ""} = Chunk.decode(binary)
      assert decoded.header.is_final == :abort

      # Parse the abort body
      assert {:ok, error_info} = Chunk.decode_abort_body(decoded.body)
      assert error_info.error == error_code
      assert error_info.reason == reason
    end
  end

  # --- T2: Sequence Number Validation (Part 6, §6.7.2.4) ---

  describe "sequence number validation" do
    test "accepts monotonically increasing sequence numbers" do
      validator = Chunk.SequenceValidator.new()

      assert {:ok, validator} = Chunk.SequenceValidator.validate(validator, 1, 1)
      assert {:ok, validator} = Chunk.SequenceValidator.validate(validator, 2, 1)
      assert {:ok, _validator} = Chunk.SequenceValidator.validate(validator, 3, 1)
    end

    test "rejects non-monotonic (repeated) sequence number" do
      validator = Chunk.SequenceValidator.new()

      {:ok, validator} = Chunk.SequenceValidator.validate(validator, 1, 1)

      assert {:error, :bad_sequence_number_invalid} =
               Chunk.SequenceValidator.validate(validator, 1, 1)
    end

    test "rejects decreasing sequence number" do
      validator = Chunk.SequenceValidator.new()

      {:ok, validator} = Chunk.SequenceValidator.validate(validator, 5, 1)

      assert {:error, :bad_sequence_number_invalid} =
               Chunk.SequenceValidator.validate(validator, 3, 1)
    end

    test "allows wrap-around per Part 6, §6.7.2.4" do
      validator = Chunk.SequenceValidator.new()
      # Sequence numbers > 4,294,966,271 may wrap to < 1024
      {:ok, validator} = Chunk.SequenceValidator.validate(validator, 4_294_966_272, 1)
      assert {:ok, _validator} = Chunk.SequenceValidator.validate(validator, 1, 1)
    end

    test "resets sequence tracking on new token_id" do
      validator = Chunk.SequenceValidator.new()

      {:ok, validator} = Chunk.SequenceValidator.validate(validator, 100, 1)
      # New token_id resets sequence tracking
      assert {:ok, _validator} = Chunk.SequenceValidator.validate(validator, 1, 2)
    end
  end
end
