defmodule ExOpcua.Types.NodeIdTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Types.NodeId

  describe "parse/1" do
    test "numeric id in namespace 0" do
      assert {:ok, %NodeId{namespace: 0, type: :numeric, value: 85}} = NodeId.parse("i=85")
    end

    test "numeric id in an explicit namespace" do
      assert {:ok, %NodeId{namespace: 2, type: :numeric, value: 1001}} = NodeId.parse("ns=2;i=1001")
    end

    test "string id, namespace 0" do
      assert {:ok, %NodeId{namespace: 0, type: :string, value: "Hello"}} = NodeId.parse("s=Hello")
    end

    test "string id with an explicit namespace preserves special characters" do
      id = "ns=2;s=/Channel/Parameter/R"

      assert {:ok, %NodeId{namespace: 2, type: :string, value: "/Channel/Parameter/R"}} =
               NodeId.parse(id)
    end

    test "string id may contain ; and = characters" do
      assert {:ok, %NodeId{namespace: 2, type: :string, value: "a;b=c"}} =
               NodeId.parse("ns=2;s=a;b=c")
    end

    test "guid id" do
      guid = "72962B91-FA75-4AE6-8D28-B404DC7DAF63"

      assert {:ok, %NodeId{namespace: 3, type: :guid, value: ^guid}} =
               NodeId.parse("ns=3;g=#{guid}")
    end

    test "opaque id decodes base64 to raw bytes" do
      encoded = Base.encode64(<<1, 2, 3, 4>>)

      assert {:ok, %NodeId{namespace: 1, type: :opaque, value: <<1, 2, 3, 4>>}} =
               NodeId.parse("ns=1;b=#{encoded}")
    end

    test "rejects malformed input" do
      assert {:error, :invalid_node_id} = NodeId.parse("nonsense")
      assert {:error, :invalid_node_id} = NodeId.parse("i=notanumber")
      assert {:error, :invalid_node_id} = NodeId.parse("ns=x;i=5")
      assert {:error, :invalid_node_id} = NodeId.parse("ns=2;i=5trailing")
      assert {:error, :invalid_node_id} = NodeId.parse("b=!!!notbase64")
      assert {:error, :invalid_node_id} = NodeId.parse(:not_a_string)
    end
  end

  describe "String.Chars round-trip" do
    for {label, string} <- [
          numeric_ns0: "i=85",
          numeric_ns2: "ns=2;i=1001",
          string_ns0: "s=Hello",
          string_ns2: "ns=2;s=/Channel/Parameter/R",
          guid_ns3: "ns=3;g=72962B91-FA75-4AE6-8D28-B404DC7DAF63"
        ] do
      test "#{label} survives parse |> to_string" do
        {:ok, node_id} = NodeId.parse(unquote(string))
        assert to_string(node_id) == unquote(string)
      end
    end

    test "opaque round-trips through parse" do
      {:ok, node_id} = NodeId.parse("ns=1;b=#{Base.encode64(<<9, 8, 7>>)}")
      assert {:ok, ^node_id} = NodeId.parse(to_string(node_id))
    end
  end
end
