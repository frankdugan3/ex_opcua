defmodule ExOpcua.Protocol.Transport do
  @moduledoc """
  OPC UA Connection Protocol (UACP) message encoding/decoding.
  Per Part 6, Section 7.1.2.

  Handles the four transport-level message types:
  - HEL (Hello) — client announces buffer sizes and endpoint URL
  - ACK (Acknowledge) — server responds with negotiated parameters
  - ERR (Error) — protocol-level error with status code and reason
  - RHE (ReverseHello) — server-initiated connection announcement
  """

  alias ExOpcua.Encoding.Binary

  # --- Message structs ---

  defmodule Hello do
    @moduledoc "OPC UA Hello message (Table 72)"
    defstruct protocol_version: 0,
              receive_buffer_size: 8192,
              send_buffer_size: 8192,
              max_message_size: 0,
              max_chunk_count: 0,
              endpoint_url: ""
  end

  defmodule Acknowledge do
    @moduledoc "OPC UA Acknowledge message (Table 73)"
    defstruct protocol_version: 0,
              receive_buffer_size: 8192,
              send_buffer_size: 8192,
              max_message_size: 0,
              max_chunk_count: 0
  end

  defmodule Error do
    @moduledoc "OPC UA Error message (Table 74)"
    defstruct error: 0,
              reason: nil
  end

  defmodule ReverseHello do
    @moduledoc "OPC UA ReverseHello message (Table 75)"
    defstruct server_uri: "",
              endpoint_url: ""
  end

  # --- Encode ---

  @max_endpoint_url_length 4096

  def encode(%Hello{} = msg) do
    if msg.endpoint_url && byte_size(msg.endpoint_url) > @max_endpoint_url_length do
      raise ArgumentError,
            "EndpointUrl exceeds maximum length of #{@max_endpoint_url_length} bytes per Part 6, Table 72"
    end

    body = [
      Binary.encode_uint32(msg.protocol_version),
      Binary.encode_uint32(msg.receive_buffer_size),
      Binary.encode_uint32(msg.send_buffer_size),
      Binary.encode_uint32(msg.max_message_size),
      Binary.encode_uint32(msg.max_chunk_count),
      Binary.encode_string(msg.endpoint_url)
    ]

    encode_message("HEL", body)
  end

  def encode(%Acknowledge{} = msg) do
    body = [
      Binary.encode_uint32(msg.protocol_version),
      Binary.encode_uint32(msg.receive_buffer_size),
      Binary.encode_uint32(msg.send_buffer_size),
      Binary.encode_uint32(msg.max_message_size),
      Binary.encode_uint32(msg.max_chunk_count)
    ]

    encode_message("ACK", body)
  end

  def encode(%Error{} = msg) do
    body = [
      Binary.encode_uint32(msg.error),
      Binary.encode_string(msg.reason)
    ]

    encode_message("ERR", body)
  end

  def encode(%ReverseHello{} = msg) do
    body = [
      Binary.encode_string(msg.server_uri),
      Binary.encode_string(msg.endpoint_url)
    ]

    encode_message("RHE", body)
  end

  defp encode_message(type, body) do
    body_binary = IO.iodata_to_binary(body)
    message_size = 8 + byte_size(body_binary)
    [type, ?F, <<message_size::little-32>>, body_binary]
  end

  # --- Decode ---

  def decode(<<"HEL", _reserved::8, size::little-32, rest::binary>>) when byte_size(rest) >= size - 8 do
    body_size = size - 8
    <<body::binary-size(^body_size), remainder::binary>> = rest

    with {:ok, protocol_version, body} <- Binary.decode_uint32(body),
         {:ok, receive_buffer_size, body} <- Binary.decode_uint32(body),
         {:ok, send_buffer_size, body} <- Binary.decode_uint32(body),
         {:ok, max_message_size, body} <- Binary.decode_uint32(body),
         {:ok, max_chunk_count, body} <- Binary.decode_uint32(body),
         {:ok, endpoint_url, _body} <- Binary.decode_string(body),
         :ok <- validate_endpoint_url_length(endpoint_url) do
      {:ok,
       %Hello{
         protocol_version: protocol_version,
         receive_buffer_size: receive_buffer_size,
         send_buffer_size: send_buffer_size,
         max_message_size: max_message_size,
         max_chunk_count: max_chunk_count,
         endpoint_url: endpoint_url
       }, remainder}
    end
  end

  def decode(<<"ACK", _reserved::8, size::little-32, rest::binary>>) when byte_size(rest) >= size - 8 do
    body_size = size - 8
    <<body::binary-size(^body_size), remainder::binary>> = rest

    with {:ok, protocol_version, body} <- Binary.decode_uint32(body),
         {:ok, receive_buffer_size, body} <- Binary.decode_uint32(body),
         {:ok, send_buffer_size, body} <- Binary.decode_uint32(body),
         {:ok, max_message_size, body} <- Binary.decode_uint32(body),
         {:ok, max_chunk_count, _body} <- Binary.decode_uint32(body) do
      {:ok,
       %Acknowledge{
         protocol_version: protocol_version,
         receive_buffer_size: receive_buffer_size,
         send_buffer_size: send_buffer_size,
         max_message_size: max_message_size,
         max_chunk_count: max_chunk_count
       }, remainder}
    end
  end

  def decode(<<"ERR", _reserved::8, size::little-32, rest::binary>>) when byte_size(rest) >= size - 8 do
    body_size = size - 8
    <<body::binary-size(^body_size), remainder::binary>> = rest

    with {:ok, error, body} <- Binary.decode_uint32(body),
         {:ok, reason, _body} <- Binary.decode_string(body) do
      {:ok, %Error{error: error, reason: reason}, remainder}
    end
  end

  def decode(<<"RHE", _reserved::8, size::little-32, rest::binary>>) when byte_size(rest) >= size - 8 do
    body_size = size - 8
    <<body::binary-size(^body_size), remainder::binary>> = rest

    with {:ok, server_uri, body} <- Binary.decode_string(body),
         {:ok, endpoint_url, _body} <- Binary.decode_string(body) do
      {:ok,
       %ReverseHello{
         server_uri: server_uri,
         endpoint_url: endpoint_url
       }, remainder}
    end
  end

  def decode(<<type::binary-3, _::8, _size::little-32, _rest::binary>>) when type not in ["HEL", "ACK", "ERR", "RHE"] do
    {:error, :unknown_message_type}
  end

  def decode(_), do: {:error, :insufficient_data}

  defp validate_endpoint_url_length(nil), do: :ok

  defp validate_endpoint_url_length(url) when byte_size(url) > 4096, do: {:error, :endpoint_url_too_long}

  defp validate_endpoint_url_length(_), do: :ok

  # --- Validation ---

  @min_buffer_size 8192

  @doc """
  Validate an ACK message per Part 6, Table 73.
  Buffer sizes must be >= 8192 bytes.
  """
  def validate_ack(%Acknowledge{receive_buffer_size: recv}) when recv < @min_buffer_size do
    {:error, {:bad_tcp_message_too_large, "receive_buffer_size #{recv} < #{@min_buffer_size}"}}
  end

  def validate_ack(%Acknowledge{send_buffer_size: send}) when send < @min_buffer_size do
    {:error, {:bad_tcp_message_too_large, "send_buffer_size #{send} < #{@min_buffer_size}"}}
  end

  def validate_ack(%Acknowledge{}), do: :ok

  @doc """
  Negotiate ACK parameters against the Hello message per Part 6, §7.1.3.

  Buffer sizes are clamped to the minimum of each side's advertised value.
  For max_message_size and max_chunk_count, 0 means unlimited — the non-zero
  value is used when one side specifies 0.
  """
  def negotiate_ack(%Hello{} = hello, %Acknowledge{} = ack) do
    %{
      ack
      | send_buffer_size: min(ack.send_buffer_size, hello.receive_buffer_size),
        receive_buffer_size: min(ack.receive_buffer_size, hello.send_buffer_size),
        max_message_size: negotiate_zero(hello.max_message_size, ack.max_message_size),
        max_chunk_count: negotiate_zero(hello.max_chunk_count, ack.max_chunk_count)
    }
  end

  # 0 = unlimited. If both are 0, result is 0 (unlimited).
  # If one is 0, use the other. If both non-zero, use the minimum.
  defp negotiate_zero(0, 0), do: 0
  defp negotiate_zero(0, b), do: b
  defp negotiate_zero(a, 0), do: a
  defp negotiate_zero(a, b), do: min(a, b)
end
