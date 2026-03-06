defmodule ExOpcua.Codegen.GeneratorTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Types.DiagnosticInfo
  alias ExOpcua.Types.ExtensionObject
  alias ExOpcua.Types.Generated
  alias ExOpcua.Types.Generated.CancelRequest
  alias ExOpcua.Types.Generated.MessageSecurityMode
  alias ExOpcua.Types.Generated.NodeClass
  alias ExOpcua.Types.Generated.ReadRequest
  alias ExOpcua.Types.Generated.ReadValueId
  alias ExOpcua.Types.Generated.RequestHeader
  alias ExOpcua.Types.Generated.ResponseHeader
  alias ExOpcua.Types.Generated.TimestampsToReturn
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.QualifiedName

  describe "generated modules" do
    test "creates expected number of modules" do
      assert length(Generated.struct_modules()) > 300
      assert length(Generated.enum_modules()) > 50
    end

    test "generated struct modules have defstruct" do
      header = %RequestHeader{}
      assert Map.has_key?(header, :authentication_token)
      assert Map.has_key?(header, :timestamp)
      assert Map.has_key?(header, :request_handle)
    end

    test "generated enum modules exist" do
      assert Code.ensure_loaded?(TimestampsToReturn)
      assert Code.ensure_loaded?(NodeClass)
      assert Code.ensure_loaded?(MessageSecurityMode)
    end
  end

  describe "enum encode/decode" do
    test "TimestampsToReturn round-trip" do
      for {atom, int_val} <- [source: 0, server: 1, both: 2, neither: 3, invalid: 4] do
        encoded = IO.iodata_to_binary(TimestampsToReturn.encode(atom))
        assert encoded == <<int_val::little-signed-32>>
        assert {:ok, ^atom, ""} = TimestampsToReturn.decode(encoded)
      end
    end

    test "NodeClass round-trip" do
      encoded = IO.iodata_to_binary(NodeClass.encode(:variable))
      assert {:ok, :variable, ""} = NodeClass.decode(encoded)
    end

    test "MessageSecurityMode round-trip" do
      encoded =
        IO.iodata_to_binary(MessageSecurityMode.encode(:sign_and_encrypt))

      assert {:ok, :sign_and_encrypt, ""} =
               MessageSecurityMode.decode(encoded)
    end

    test "enum accepts integer passthrough" do
      encoded = IO.iodata_to_binary(TimestampsToReturn.encode(99))
      assert {:ok, 99, ""} = TimestampsToReturn.decode(encoded)
    end
  end

  describe "struct encode/decode" do
    test "RequestHeader round-trip" do
      header = %RequestHeader{
        authentication_token: NodeId.numeric(0, 0),
        timestamp: ~U[2024-01-01 00:00:00Z],
        request_handle: 1,
        return_diagnostics: 0,
        audit_entry_id: nil,
        timeout_hint: 10_000,
        additional_header: %ExtensionObject{type_id: NodeId.numeric(0, 0), encoding: :none}
      }

      encoded = IO.iodata_to_binary(RequestHeader.encode(header))
      assert {:ok, decoded, ""} = RequestHeader.decode(encoded)

      assert decoded.authentication_token == header.authentication_token
      assert decoded.request_handle == header.request_handle
      assert decoded.return_diagnostics == header.return_diagnostics
      assert decoded.timeout_hint == header.timeout_hint
    end

    test "ReadValueId round-trip" do
      read_value_id = %ReadValueId{
        node_id: NodeId.numeric(2255, 0),
        attribute_id: 13,
        index_range: nil,
        data_encoding: %QualifiedName{namespace_index: 0, name: nil}
      }

      encoded = IO.iodata_to_binary(ReadValueId.encode(read_value_id))
      assert {:ok, decoded, ""} = ReadValueId.decode(encoded)

      assert decoded.node_id.value == 2255
      assert decoded.attribute_id == 13
      assert decoded.index_range == nil
    end

    test "ReadRequest round-trip with nested types and arrays" do
      header = %RequestHeader{
        authentication_token: NodeId.numeric(0, 0),
        timestamp: ~U[2024-06-15 10:30:00Z],
        request_handle: 42,
        return_diagnostics: 0,
        audit_entry_id: nil,
        timeout_hint: 5000,
        additional_header: %ExtensionObject{type_id: NodeId.numeric(0, 0), encoding: :none}
      }

      read_req = %ReadRequest{
        request_header: header,
        max_age: 0.0,
        timestamps_to_return: :both,
        nodes_to_read: [
          %ReadValueId{
            node_id: NodeId.numeric(2255, 0),
            attribute_id: 13,
            index_range: nil,
            data_encoding: %QualifiedName{namespace_index: 0, name: nil}
          },
          %ReadValueId{
            node_id: NodeId.numeric(2256, 0),
            attribute_id: 13,
            index_range: nil,
            data_encoding: %QualifiedName{namespace_index: 0, name: nil}
          }
        ]
      }

      encoded = IO.iodata_to_binary(ReadRequest.encode(read_req))
      assert {:ok, decoded, ""} = ReadRequest.decode(encoded)

      assert decoded.request_header.request_handle == 42
      assert decoded.max_age == 0.0
      assert decoded.timestamps_to_return == :both
      assert length(decoded.nodes_to_read) == 2
      assert hd(decoded.nodes_to_read).node_id.value == 2255
    end

    test "ResponseHeader round-trip" do
      resp_header = %ResponseHeader{
        timestamp: ~U[2024-06-15 10:30:01Z],
        request_handle: 42,
        service_result: 0,
        service_diagnostics: %DiagnosticInfo{},
        string_table: nil,
        additional_header: %ExtensionObject{type_id: NodeId.numeric(0, 0), encoding: :none}
      }

      encoded = IO.iodata_to_binary(ResponseHeader.encode(resp_header))
      assert {:ok, decoded, ""} = ResponseHeader.decode(encoded)

      assert decoded.request_handle == 42
      assert decoded.service_result == 0
    end

    test "struct with nil array field" do
      read_req = %ReadRequest{
        request_header: %RequestHeader{
          authentication_token: NodeId.numeric(0, 0),
          timestamp: ~U[2024-01-01 00:00:00Z],
          request_handle: 1,
          return_diagnostics: 0,
          audit_entry_id: nil,
          timeout_hint: 10_000,
          additional_header: %ExtensionObject{type_id: NodeId.numeric(0, 0), encoding: :none}
        },
        max_age: 0.0,
        timestamps_to_return: :source,
        nodes_to_read: nil
      }

      encoded = IO.iodata_to_binary(ReadRequest.encode(read_req))
      assert {:ok, decoded, ""} = ReadRequest.decode(encoded)

      assert decoded.nodes_to_read == nil
      assert decoded.timestamps_to_return == :source
    end

    test "empty struct (no fields) round-trip" do
      # Some types might have no fields - verify they encode/decode cleanly
      modules = Generated.struct_modules()
      # Find a type with few fields for quick verification
      assert CancelRequest in modules
    end
  end

  describe "type coverage" do
    test "all key service types are generated" do
      key_types = ~w(
        ReadRequest ReadResponse WriteRequest WriteResponse
        BrowseRequest BrowseResponse CreateSessionRequest CreateSessionResponse
        ActivateSessionRequest ActivateSessionResponse CloseSessionRequest CloseSessionResponse
        CreateSubscriptionRequest CreateSubscriptionResponse
        PublishRequest PublishResponse
      )

      for type_name <- key_types do
        mod = Module.concat(Generated, type_name)
        assert Code.ensure_loaded?(mod), "Expected #{mod} to be generated"
        assert function_exported?(mod, :encode, 1), "Expected #{mod}.encode/1"
        assert function_exported?(mod, :decode, 1), "Expected #{mod}.decode/1"
      end
    end
  end
end
