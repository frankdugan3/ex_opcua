defmodule ExOpcua.Encoding.NodeId do
  @moduledoc """
  Binary encoding/decoding for NodeId and ExpandedNodeId.
  Per Part 6, Section 5.2.2.9-10, Tables 15-20.
  """

  import Bitwise

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Types.ExpandedNodeId
  alias ExOpcua.Types.NodeId

  # NodeId encoding format byte values (Table 16)
  @two_byte 0x00
  @four_byte 0x01
  @numeric 0x02
  @string 0x03
  @guid 0x04
  @byte_string 0x05
  @namespace_uri_flag 0x80
  @server_index_flag 0x40

  # Encode NodeId — choose most compact encoding
  def encode(%NodeId{type: :numeric, namespace: 0, value: val}) when val >= 0 and val <= 255 do
    <<@two_byte, val::unsigned-8>>
  end

  def encode(%NodeId{type: :numeric, namespace: ns, value: val})
      when ns >= 0 and ns <= 255 and val >= 0 and val <= 65_535 do
    <<@four_byte, ns::unsigned-8, val::little-unsigned-16>>
  end

  def encode(%NodeId{type: :numeric, namespace: ns, value: val}) do
    <<@numeric, ns::little-unsigned-16, val::little-unsigned-32>>
  end

  def encode(%NodeId{type: :string, namespace: ns, value: val}) do
    [<<@string, ns::little-unsigned-16>>, Binary.encode_string(val)]
  end

  def encode(%NodeId{type: :guid, namespace: ns, value: val}) do
    [<<@guid, ns::little-unsigned-16>>, Binary.encode_guid(val)]
  end

  def encode(%NodeId{type: :opaque, namespace: ns, value: val}) do
    [<<@byte_string, ns::little-unsigned-16>>, Binary.encode_byte_string(val)]
  end

  # Decode NodeId
  def decode(<<@two_byte, id::unsigned-8, rest::binary>>) do
    {:ok, NodeId.numeric(id, 0), rest}
  end

  def decode(<<@four_byte, ns::unsigned-8, id::little-unsigned-16, rest::binary>>) do
    {:ok, NodeId.numeric(id, ns), rest}
  end

  def decode(<<@numeric, ns::little-unsigned-16, id::little-unsigned-32, rest::binary>>) do
    {:ok, NodeId.numeric(id, ns), rest}
  end

  def decode(<<@string, ns::little-unsigned-16, rest::binary>>) do
    with {:ok, str, rest} <- Binary.decode_string(rest) do
      {:ok, NodeId.string(str, ns), rest}
    end
  end

  def decode(<<@guid, ns::little-unsigned-16, rest::binary>>) do
    with {:ok, guid, rest} <- Binary.decode_guid(rest) do
      {:ok, NodeId.guid(guid, ns), rest}
    end
  end

  def decode(<<@byte_string, ns::little-unsigned-16, rest::binary>>) do
    with {:ok, bytes, rest} <- Binary.decode_byte_string(rest) do
      {:ok, NodeId.opaque(bytes, ns), rest}
    end
  end

  def decode(_), do: {:error, :insufficient_data}

  # Encode ExpandedNodeId (Table 20)
  # Per 5.2.2.10: "If the NamespaceUri is present, then the encoder shall
  # encode the NamespaceIndex as 0 in the stream."
  def encode_expanded(%ExpandedNodeId{node_id: node_id, namespace_uri: ns_uri, server_index: srv_idx}) do
    node_id_to_encode =
      if ns_uri != nil and ns_uri != "" do
        %{node_id | namespace: 0}
      else
        node_id
      end

    node_id_binary = IO.iodata_to_binary(encode(node_id_to_encode))
    <<encoding_byte, node_rest::binary>> = node_id_binary

    flags =
      encoding_byte
      |> maybe_set_flag(ns_uri != nil and ns_uri != "", @namespace_uri_flag)
      |> maybe_set_flag(srv_idx != nil and srv_idx != 0, @server_index_flag)

    parts = [<<flags>>, node_rest]

    parts =
      if ns_uri != nil and ns_uri != "" do
        parts ++ [Binary.encode_string(ns_uri)]
      else
        parts
      end

    parts =
      if srv_idx != nil and srv_idx != 0 do
        parts ++ [Binary.encode_uint32(srv_idx)]
      else
        parts
      end

    parts
  end

  # Decode ExpandedNodeId
  def decode_expanded(<<encoding_byte, _rest::binary>> = data) do
    has_ns_uri = (encoding_byte &&& @namespace_uri_flag) != 0
    has_srv_idx = (encoding_byte &&& @server_index_flag) != 0

    # Strip the flags from the encoding byte before decoding the NodeId
    masked = encoding_byte &&& 0x3F
    <<_::8, rest::binary>> = data

    with {:ok, node_id, rest} <- decode(<<masked, rest::binary>>),
         {:ok, ns_uri, rest} <- maybe_decode_string(rest, has_ns_uri),
         {:ok, srv_idx, rest} <- maybe_decode_uint32(rest, has_srv_idx) do
      {:ok,
       %ExpandedNodeId{
         node_id: node_id,
         namespace_uri: ns_uri,
         server_index: srv_idx || 0
       }, rest}
    end
  end

  defp maybe_set_flag(byte, true, flag), do: byte ||| flag
  defp maybe_set_flag(byte, false, _flag), do: byte

  defp maybe_decode_string(rest, true), do: Binary.decode_string(rest)
  defp maybe_decode_string(rest, false), do: {:ok, nil, rest}

  defp maybe_decode_uint32(rest, true), do: Binary.decode_uint32(rest)
  defp maybe_decode_uint32(rest, false), do: {:ok, nil, rest}
end
