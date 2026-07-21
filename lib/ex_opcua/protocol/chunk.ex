defmodule ExOpcua.Protocol.Chunk do
  @moduledoc """
  OPC UA Secure Conversation MessageChunk encoding/decoding.
  Per Part 6, Section 6.7.2.

  A MessageChunk consists of:
  - Message Header (12 bytes): MessageType[3] + IsFinal[1] + MessageSize[4] + SecureChannelId[4]
  - Security Header: Asymmetric (OPN) or Symmetric (MSG/CLO)
  - Sequence Header (8 bytes): SequenceNumber[4] + RequestId[4]
  - Body: The encoded message payload (may be encrypted)
  - Footer: Padding + Signature (when security is applied)
  """

  alias ExOpcua.Encoding.Binary
  # --- Structs ---
  alias ExOpcua.Protocol.Chunk

  defstruct [:header, :security_header, :sequence_header, :body]

  defmodule Header do
    @moduledoc "Message header (Table 56)"
    defstruct message_type: :msg,
              is_final: :final,
              message_size: 0,
              secure_channel_id: 0
  end

  defmodule AsymmetricSecurityHeader do
    @moduledoc "Asymmetric algorithm security header for OPN messages (Table 57)"
    defstruct security_policy_uri: "",
              sender_certificate: nil,
              receiver_certificate_thumbprint: nil
  end

  defmodule SymmetricSecurityHeader do
    @moduledoc "Symmetric algorithm security header for MSG/CLO messages (Table 58)"
    defstruct token_id: 0
  end

  defmodule SequenceHeader do
    @moduledoc "Sequence header (Table 59)"
    defstruct sequence_number: 0,
              request_id: 0
  end

  # --- Message type atoms <-> 3-byte ASCII ---

  @type_to_bytes %{msg: "MSG", opn: "OPN", clo: "CLO"}
  @bytes_to_type %{"MSG" => :msg, "OPN" => :opn, "CLO" => :clo}

  @final_to_byte %{final: ?F, intermediate: ?C, abort: ?A}
  @byte_to_final %{?F => :final, ?C => :intermediate, ?A => :abort}

  # --- Header encode/decode ---

  def encode_header(%Header{} = h) do
    type_bytes = Map.fetch!(@type_to_bytes, h.message_type)
    final_byte = Map.fetch!(@final_to_byte, h.is_final)

    [type_bytes, final_byte, <<h.message_size::little-32, h.secure_channel_id::little-32>>]
  end

  def decode_header(<<type::binary-3, final::8, size::little-32, channel_id::little-32, rest::binary>>) do
    with {:ok, message_type} <- map_fetch(@bytes_to_type, type),
         {:ok, is_final} <- map_fetch(@byte_to_final, final) do
      {:ok,
       %Header{
         message_type: message_type,
         is_final: is_final,
         message_size: size,
         secure_channel_id: channel_id
       }, rest}
    end
  end

  def decode_header(_), do: {:error, :insufficient_data}

  # --- Asymmetric Security Header encode/decode (Table 57) ---

  def encode_asymmetric_security_header(%AsymmetricSecurityHeader{} = h) do
    [
      Binary.encode_byte_string(h.security_policy_uri),
      Binary.encode_byte_string(h.sender_certificate),
      Binary.encode_byte_string(h.receiver_certificate_thumbprint)
    ]
  end

  def decode_asymmetric_security_header(data) do
    with {:ok, policy_uri, rest} <- Binary.decode_byte_string(data),
         {:ok, sender_cert, rest} <- Binary.decode_byte_string(rest),
         {:ok, receiver_thumbprint, rest} <- Binary.decode_byte_string(rest) do
      {:ok,
       %AsymmetricSecurityHeader{
         security_policy_uri: policy_uri,
         sender_certificate: sender_cert,
         receiver_certificate_thumbprint: receiver_thumbprint
       }, rest}
    end
  end

  # --- Symmetric Security Header encode/decode (Table 58) ---

  def encode_symmetric_security_header(%SymmetricSecurityHeader{} = h) do
    <<h.token_id::little-32>>
  end

  def decode_symmetric_security_header(<<token_id::little-32, rest::binary>>) do
    {:ok, %SymmetricSecurityHeader{token_id: token_id}, rest}
  end

  def decode_symmetric_security_header(_), do: {:error, :insufficient_data}

  # --- Sequence Header encode/decode (Table 59) ---

  def encode_sequence_header(%SequenceHeader{} = h) do
    <<h.sequence_number::little-32, h.request_id::little-32>>
  end

  def decode_sequence_header(<<seq::little-32, req_id::little-32, rest::binary>>) do
    {:ok, %SequenceHeader{sequence_number: seq, request_id: req_id}, rest}
  end

  def decode_sequence_header(_), do: {:error, :insufficient_data}

  # --- Full chunk encode ---

  def encode(%__MODULE__{} = chunk) do
    security_header_bytes =
      case chunk.security_header do
        %AsymmetricSecurityHeader{} = h -> encode_asymmetric_security_header(h)
        %SymmetricSecurityHeader{} = h -> encode_symmetric_security_header(h)
      end

    inner =
      IO.iodata_to_binary([
        security_header_bytes,
        encode_sequence_header(chunk.sequence_header),
        chunk.body
      ])

    # Total message size = 12 (header) + inner
    message_size = 12 + byte_size(inner)

    header = %{chunk.header | message_size: message_size}
    [encode_header(header), inner]
  end

  # --- Full chunk decode ---

  def decode(data) do
    with {:ok, header, rest} <- decode_header(data) do
      body_size = header.message_size - 12

      if byte_size(rest) >= body_size do
        <<body_data::binary-size(^body_size), remainder::binary>> = rest
        decode_chunk_body(header, body_data, remainder)
      else
        {:error, :insufficient_data}
      end
    end
  end

  defp decode_chunk_body(%Header{message_type: :opn} = header, data, remainder) do
    with {:ok, sec_header, rest} <- decode_asymmetric_security_header(data),
         {:ok, seq_header, body} <- decode_sequence_header(rest) do
      {:ok,
       %__MODULE__{
         header: header,
         security_header: sec_header,
         sequence_header: seq_header,
         body: body
       }, remainder}
    end
  end

  defp decode_chunk_body(%Header{} = header, data, remainder) do
    with {:ok, sec_header, rest} <- decode_symmetric_security_header(data),
         {:ok, seq_header, body} <- decode_sequence_header(rest) do
      {:ok,
       %__MODULE__{
         header: header,
         security_header: sec_header,
         sequence_header: seq_header,
         body: body
       }, remainder}
    end
  end

  # --- Chunk Splitting (outbound) ---

  @doc """
  Split a chunk into multiple chunks if the encoded size exceeds max_chunk_size.
  Returns a list of chunks with incrementing sequence numbers starting from
  the given start_sequence_number. All but the last chunk have is_final=:intermediate.
  """
  def split(%__MODULE__{} = chunk, max_chunk_size, start_sequence_number, security_info \\ nil) do
    overhead = chunk_overhead(chunk.security_header)
    max_body = max_body_size(max_chunk_size, overhead, chunk.security_header, security_info)

    if max_body >= byte_size(chunk.body) do
      [
        %{
          chunk
          | sequence_header: %{chunk.sequence_header | sequence_number: start_sequence_number}
        }
      ]
    else
      body_parts = split_binary(chunk.body, max_body)
      count = length(body_parts)

      body_parts
      |> Enum.with_index()
      |> Enum.map(&build_split_chunk(&1, chunk, count, start_sequence_number))
    end
  end

  defp build_split_chunk({part, idx}, chunk, count, start_sequence_number) do
    is_final = if idx == count - 1, do: :final, else: :intermediate

    %__MODULE__{
      header: %{chunk.header | is_final: is_final},
      security_header: chunk.security_header,
      sequence_header: %SequenceHeader{
        sequence_number: start_sequence_number + idx,
        request_id: chunk.sequence_header.request_id
      },
      body: part
    }
  end

  defp chunk_overhead(%AsymmetricSecurityHeader{} = h) do
    policy_len = if h.security_policy_uri, do: byte_size(h.security_policy_uri), else: 0
    cert_len = if h.sender_certificate, do: byte_size(h.sender_certificate), else: 0

    thumb_len =
      if h.receiver_certificate_thumbprint,
        do: byte_size(h.receiver_certificate_thumbprint),
        else: 0

    # 12 (header) + 4+policy + 4+cert + 4+thumb + 8 (seq header)
    12 + (4 + policy_len) + (4 + cert_len) + (4 + thumb_len) + 8
  end

  defp chunk_overhead(%SymmetricSecurityHeader{}) do
    # 12 (header) + 4 (token_id) + 8 (seq header)
    24
  end

  # Calculate max body size accounting for security overhead (padding + signature)
  # Per Part 6, Section 6.7.2.5.1
  defp max_body_size(max_chunk_size, header_overhead, _security_header, nil) do
    # No security — body fills remaining space after headers
    max_chunk_size - header_overhead
  end

  defp max_body_size(max_chunk_size, header_overhead, %SymmetricSecurityHeader{}, security_info) do
    sig_size = Map.get(security_info, :signature_size, 0)
    block_size = Map.get(security_info, :encryption_block_size, 1)

    # Encrypted portion: seq_header(8) + body + padding + pad_size_byte(1) + signature
    # Must be multiple of block_size
    # Available encrypted space = max_chunk_size - plaintext_prefix
    # plaintext_prefix = header(12) + sec_header(4) = 16
    plaintext_prefix = header_overhead
    max_encrypted = max_chunk_size - plaintext_prefix

    # Round down to block boundary
    max_encrypted_aligned = div(max_encrypted, block_size) * block_size

    # max body = aligned_encrypted - seq_header(8) - padding_size_byte(1) - signature
    # We subtract 1 extra for worst-case where we need at least 0 padding bytes
    # but the padding_size_byte is always present
    max_encrypted_aligned - 8 - 1 - sig_size
  end

  defp max_body_size(max_chunk_size, header_overhead, %AsymmetricSecurityHeader{}, security_info) do
    sig_size = Map.get(security_info, :signature_size, 0)
    plain_block = Map.get(security_info, :plain_block_size, 1)
    cipher_block = Map.get(security_info, :cipher_block_size, 1)
    has_extra_padding = Map.get(security_info, :has_extra_padding, false)

    # Available space for ciphertext after header + security header
    max_cipher = max_chunk_size - header_overhead

    # Number of RSA blocks we can fit
    num_blocks = div(max_cipher, cipher_block)

    # Total plaintext capacity
    total_plain = num_blocks * plain_block

    # Subtract: seq_header(8) + pad_size(1 or 2) + signature
    pad_header = if has_extra_padding, do: 2, else: 1
    total_plain - 8 - pad_header - sig_size
  end

  defp split_binary(binary, chunk_size) do
    split_binary(binary, chunk_size, [])
  end

  defp split_binary(<<>>, _chunk_size, acc), do: Enum.reverse(acc)

  defp split_binary(binary, chunk_size, acc) when byte_size(binary) <= chunk_size do
    Enum.reverse([binary | acc])
  end

  defp split_binary(binary, chunk_size, acc) do
    <<part::binary-size(^chunk_size), rest::binary>> = binary
    split_binary(rest, chunk_size, [part | acc])
  end

  # --- Sequence Number Validation (Part 6, §6.7.2.4) ---

  defmodule SequenceValidator do
    @moduledoc """
    Validates incoming sequence numbers per Part 6, §6.7.2.4.

    Sequence numbers must be monotonically increasing per token_id.
    Numbers > 4,294,966,271 may wrap around to < 1024.
    A new token_id resets sequence tracking.
    """

    defstruct last_sequence_number: nil, token_id: nil

    def new, do: %__MODULE__{}

    @wrap_threshold 4_294_966_271
    @wrap_max 1024

    def validate(%__MODULE__{token_id: prev_token} = v, seq_num, token_id) when prev_token != token_id do
      # New token_id resets sequence tracking
      {:ok, %{v | last_sequence_number: seq_num, token_id: token_id}}
    end

    def validate(%__MODULE__{last_sequence_number: nil} = v, seq_num, token_id) do
      {:ok, %{v | last_sequence_number: seq_num, token_id: token_id}}
    end

    def validate(%__MODULE__{last_sequence_number: last} = v, seq_num, _token_id) do
      cond do
        # Normal monotonic increase
        seq_num > last ->
          {:ok, %{v | last_sequence_number: seq_num}}

        # Wrap-around: last was above threshold, new is below wrap_max
        last > @wrap_threshold and seq_num < @wrap_max ->
          {:ok, %{v | last_sequence_number: seq_num}}

        true ->
          {:error, :bad_sequence_number_invalid}
      end
    end
  end

  # --- Abort body (Table 62) ---

  def decode_abort_body(data) do
    with {:ok, error, rest} <- Binary.decode_uint32(data),
         {:ok, reason, _rest} <- Binary.decode_string(rest) do
      {:ok, %{error: error, reason: reason}}
    end
  end

  defp map_fetch(map, key) do
    case Map.fetch(map, key) do
      {:ok, val} -> {:ok, val}
      :error -> {:error, :unknown_message_type}
    end
  end

  # --- Chunk Assembler ---

  defmodule Assembler do
    @moduledoc """
    Assembles multi-chunk messages. Tracks intermediate chunks by request_id
    and concatenates their bodies when the final chunk arrives.
    """

    defstruct pending: %{}

    def new, do: %__MODULE__{}

    @doc """
    Add a chunk to the assembler.

    Returns:
    - `{:incomplete, assembler}` — intermediate chunk stored, waiting for more
    - `{:complete, assembled_chunk, assembler}` — final chunk received, message assembled
    - `{:abort, error_info, assembler}` — abort chunk received, pending chunks cleared
    """
    def add_chunk(%__MODULE__{} = state, %Chunk{} = chunk) do
      request_id = chunk.sequence_header.request_id

      case chunk.header.is_final do
        :intermediate ->
          pending_chunks = Map.get(state.pending, request_id, [])

          state = %{
            state
            | pending: Map.put(state.pending, request_id, pending_chunks ++ [chunk])
          }

          {:incomplete, state}

        :final ->
          case Map.pop(state.pending, request_id, []) do
            {[], pending} ->
              # No preceding intermediate chunks — single-chunk message
              {:complete, chunk, %{state | pending: pending}}

            {prev_chunks, pending} ->
              all_chunks = prev_chunks ++ [chunk]
              assembled_body = Enum.map_join(all_chunks, & &1.body)
              first = hd(prev_chunks)

              assembled = %Chunk{
                header: %{first.header | is_final: :final},
                security_header: first.security_header,
                sequence_header: first.sequence_header,
                body: assembled_body
              }

              {:complete, assembled, %{state | pending: pending}}
          end

        :abort ->
          state = %{state | pending: Map.delete(state.pending, request_id)}

          case Chunk.decode_abort_body(chunk.body) do
            {:ok, error_info} -> {:abort, error_info, state}
            {:error, _} -> {:abort, %{error: 0, reason: nil}, state}
          end
      end
    end

    @doc "Number of request_ids with pending intermediate chunks."
    def pending_count(%__MODULE__{pending: pending}), do: map_size(pending)
  end
end
