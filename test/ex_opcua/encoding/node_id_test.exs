defmodule ExOpcua.Encoding.NodeIdTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias ExOpcua.Encoding.NodeId, as: NodeIdEncoding
  alias ExOpcua.Types.ExpandedNodeId
  alias ExOpcua.Types.NodeId

  # === NodeId encoding (5.2.2.9) ===

  describe "two-byte encoding" do
    test "numeric ns=0, id=72 per Figure 8" do
      node_id = NodeId.numeric(72, 0)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      # Encoding byte 0x00, Identifier 72
      assert encoded == <<0x00, 72>>
    end

    test "decodes two-byte" do
      {:ok, node_id, <<>>} = NodeIdEncoding.decode(<<0x00, 72>>)
      assert node_id.namespace == 0
      assert node_id.type == :numeric
      assert node_id.value == 72
    end

    test "used for ns=0, id 0-255" do
      for id <- [0, 1, 127, 255] do
        node_id = NodeId.numeric(id, 0)
        encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
        assert byte_size(encoded) == 2, "id=#{id} should use two-byte encoding"
      end
    end
  end

  describe "four-byte encoding" do
    test "numeric ns=5, id=1025 per Figure 9" do
      node_id = NodeId.numeric(1025, 5)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      # Encoding byte 0x01, Namespace 5, Identifier 1025 (0x0401) little-endian
      assert encoded == <<0x01, 0x05, 0x01, 0x04>>
    end

    test "used for ns=1-255, id=256-65535" do
      node_id = NodeId.numeric(1000, 3)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      assert byte_size(encoded) == 4
    end

    test "decodes four-byte" do
      {:ok, node_id, <<>>} = NodeIdEncoding.decode(<<0x01, 0x05, 0x01, 0x04>>)
      assert node_id.namespace == 5
      assert node_id.value == 1025
    end
  end

  describe "standard (numeric) encoding" do
    test "used for large namespace or large id" do
      node_id = NodeId.numeric(100_000, 1000)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      # Encoding byte 0x02, Namespace UInt16, Identifier UInt32 = 1 + 2 + 4 = 7 bytes
      assert byte_size(encoded) == 7
    end

    test "round-trip" do
      node_id = NodeId.numeric(100_000, 1000)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode(encoded)
      assert decoded == node_id
    end
  end

  describe "string NodeId" do
    test "encodes string NodeId per Figure 7" do
      # Namespace=1, Identifier="Hot 水"
      node_id = NodeId.string("Hot 水", 1)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      # Encoding 0x03, Namespace 1 (LE UInt16), then String "Hot 水"
      # "Hot 水" = 0x48 6F 74 20 E6 B0 B4 = 7 bytes
      assert encoded ==
               <<0x03, 0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x48, 0x6F, 0x74, 0x20, 0xE6, 0xB0, 0xB4>>
    end

    test "round-trip" do
      node_id = NodeId.string("TestNode", 2)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode(encoded)
      assert decoded == node_id
    end
  end

  describe "guid NodeId" do
    test "round-trip" do
      guid = "C496578A-0DFE-4B8F-870A-745238C6AEAE"
      node_id = NodeId.guid(guid, 2)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode(encoded)
      assert decoded.namespace == 2
      assert decoded.type == :guid
      assert String.upcase(decoded.value) == String.upcase(guid)
    end
  end

  describe "opaque NodeId" do
    test "round-trip" do
      node_id = NodeId.opaque(<<1, 2, 3, 4>>, 3)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode(encoded)
      assert decoded == node_id
    end
  end

  # === ExpandedNodeId (5.2.2.10) ===

  describe "expanded node id" do
    test "simple (no uri, no server index)" do
      expanded = %ExpandedNodeId{node_id: NodeId.numeric(42, 0)}
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode_expanded(expanded))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode_expanded(encoded)
      assert decoded.node_id.value == 42
      assert decoded.namespace_uri == nil
      assert decoded.server_index == 0
    end

    test "with namespace uri" do
      expanded = %ExpandedNodeId{
        node_id: NodeId.numeric(42, 0),
        namespace_uri: "http://example.com"
      }

      encoded = IO.iodata_to_binary(NodeIdEncoding.encode_expanded(expanded))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode_expanded(encoded)
      assert decoded.node_id.value == 42
      assert decoded.namespace_uri == "http://example.com"
    end

    test "with server index" do
      expanded = %ExpandedNodeId{
        node_id: NodeId.numeric(42, 0),
        server_index: 5
      }

      encoded = IO.iodata_to_binary(NodeIdEncoding.encode_expanded(expanded))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode_expanded(encoded)
      assert decoded.node_id.value == 42
      assert decoded.server_index == 5
    end

    test "with both uri and server index" do
      expanded = %ExpandedNodeId{
        node_id: NodeId.numeric(42, 0),
        namespace_uri: "urn:test",
        server_index: 3
      }

      encoded = IO.iodata_to_binary(NodeIdEncoding.encode_expanded(expanded))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode_expanded(encoded)
      assert decoded.node_id.value == 42
      assert decoded.namespace_uri == "urn:test"
      assert decoded.server_index == 3
    end
  end

  describe "expanded node id spec compliance (Part 6, 5.2.2.10)" do
    test "E3: namespace index zeroed when namespace URI present" do
      # Part 6, 5.2.2.10: "If the NamespaceUri is present, then the encoder
      # shall encode the NamespaceIndex as 0 in the stream"
      expanded = %ExpandedNodeId{
        node_id: NodeId.numeric(42, 5),
        namespace_uri: "urn:test"
      }

      encoded = IO.iodata_to_binary(NodeIdEncoding.encode_expanded(expanded))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode_expanded(encoded)

      # The inner NodeId namespace must be 0 in the encoded form
      assert decoded.node_id.namespace == 0,
             "NamespaceIndex must be 0 when NamespaceUri is present (Part 6, 5.2.2.10)"

      assert decoded.namespace_uri == "urn:test"
    end
  end

  # === Property-based round-trips ===

  property "numeric NodeId round-trip" do
    check all(
            ns <- integer(0..65_535),
            id <- integer(0..4_294_967_295)
          ) do
      node_id = NodeId.numeric(id, ns)
      encoded = IO.iodata_to_binary(NodeIdEncoding.encode(node_id))
      {:ok, decoded, <<>>} = NodeIdEncoding.decode(encoded)
      assert decoded == node_id
    end
  end
end
