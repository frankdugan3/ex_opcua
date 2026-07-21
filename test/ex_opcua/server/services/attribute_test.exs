defmodule ExOpcua.Server.Services.AttributeTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.Services.Attribute
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.Variant

  @var_nid %NodeId{namespace: 0, type: :numeric, value: 1000}
  @root_nid %NodeId{namespace: 0, type: :numeric, value: 84}
  @nonexistent_nid %NodeId{namespace: 0, type: :numeric, value: 9999}

  # Callback-only node that does not exist in the address space
  @callback_nid %NodeId{namespace: 0, type: :numeric, value: 5000}

  setup do
    as = AddressSpace.new()

    var_node =
      Node.variable(@var_nid, {0, "TestVar"},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        value: 42,
        access_level: 3
      )

    root_node =
      Node.object(@root_nid, {0, "Root"}, display_name: "Root")

    AddressSpace.add_node(as, var_node)
    AddressSpace.add_node(as, root_node)

    context = %{address_space: as, callback_module: nil}

    %{as: as, context: context}
  end

  defp read_request(node_id, attribute_id) do
    %G.ReadRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      max_age: 0.0,
      timestamps_to_return: 2,
      nodes_to_read: [
        %G.ReadValueId{
          node_id: node_id,
          attribute_id: attribute_id,
          index_range: nil,
          data_encoding: {0, nil}
        }
      ]
    }
  end

  defp write_request(node_id, attribute_id, value) do
    %G.WriteRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      nodes_to_write: [
        %G.WriteValue{
          node_id: node_id,
          attribute_id: attribute_id,
          index_range: nil,
          value: %DataValue{value: value}
        }
      ]
    }
  end

  describe "read/2" do
    test "read variable value", %{context: context} do
      request = read_request(@var_nid, 13)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: 42, status: 0}]} = response
    end

    test "read node class", %{context: context} do
      request = read_request(@var_nid, 2)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: value, status: 0}]} = response
      # variable node class = 2, wrapped for wire encoding
      assert value == %Variant{type: :int32, value: 2}
    end

    test "read browse name", %{context: context} do
      request = read_request(@var_nid, 3)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [
                 %DataValue{value: %Variant{type: :qualified_name, value: {0, "TestVar"}}, status: 0}
               ]
             } = response
    end

    test "read display name", %{context: context} do
      request = read_request(@var_nid, 4)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [
                 %DataValue{value: %Variant{type: :localized_text, value: {nil, "TestVar"}}, status: 0}
               ]
             } = response
    end

    test "read nonexistent node", %{context: context} do
      request = read_request(@nonexistent_nid, 13)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: nil, status: 0x80340000}]} = response
    end

    test "read invalid attribute", %{context: context} do
      request = read_request(@var_nid, 99)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: nil, status: 0x80350000}]} = response
    end

    test "read object node class returns 1", %{context: context} do
      request = read_request(@root_nid, 2)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [%DataValue{value: %Variant{type: :int32, value: 1}, status: 0}]
             } = response
    end

    test "SV14: timestampsToReturn=0 (Source) returns only source_timestamp", %{
      context: context
    } do
      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 0,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: @var_nid,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [result]} = response
      assert result.source_timestamp != nil

      assert result.server_timestamp == nil,
             "timestampsToReturn=Source should not include server_timestamp"
    end

    test "SV14: timestampsToReturn=1 (Server) returns only server_timestamp", %{
      context: context
    } do
      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 1,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: @var_nid,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [result]} = response

      assert result.source_timestamp == nil,
             "timestampsToReturn=Server should not include source_timestamp"

      assert result.server_timestamp != nil
    end

    test "SV14: timestampsToReturn=3 (Neither) returns no timestamps", %{context: context} do
      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 3,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: @var_nid,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [result]} = response
      assert result.source_timestamp == nil
      assert result.server_timestamp == nil
    end

    test "read object display name", %{context: context} do
      request = read_request(@root_nid, 4)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [
                 %DataValue{value: %Variant{type: :localized_text, value: {nil, "Root"}}, status: 0}
               ]
             } = response
    end
  end

  describe "write/2" do
    test "write variable value", %{context: context} do
      write_req = write_request(@var_nid, 13, 99)
      write_resp = Attribute.write(write_req, context)

      assert %G.WriteResponse{results: [0]} = write_resp

      # Read back to verify the value was updated
      read_req = read_request(@var_nid, 13)
      read_resp = Attribute.read(read_req, context)

      assert %G.ReadResponse{results: [%DataValue{value: 99, status: 0}]} = read_resp
    end

    test "write to non-writable attribute", %{context: context} do
      write_req = write_request(@var_nid, 2, 999)
      write_resp = Attribute.write(write_req, context)

      assert %G.WriteResponse{results: [0x803B0000]} = write_resp
    end

    test "SV18: write to read-only variable returns Bad_NotWritable", %{as: as, context: context} do
      # access_level=1 means CurrentRead only (no CurrentWrite bit)
      read_only_nid = %NodeId{namespace: 0, type: :numeric, value: 2000}

      read_only_node =
        Node.variable(read_only_nid, {0, "ReadOnly"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: 42,
          access_level: 1
        )

      AddressSpace.add_node(as, read_only_node)

      write_req = write_request(read_only_nid, 13, 99)
      write_resp = Attribute.write(write_req, context)

      # Bad_NotWritable = 0x803B0000
      assert %G.WriteResponse{results: [0x803B0000]} = write_resp
    end

    test "write to nonexistent node", %{context: context} do
      write_req = write_request(@nonexistent_nid, 13, 42)
      write_resp = Attribute.write(write_req, context)

      assert %G.WriteResponse{results: [0x80340000]} = write_resp
    end
  end

  describe "read with callback module" do
    defmodule TestReadCallback do
      def handle_read(_node_id, 13, _context), do: {:ok, 999}
      def handle_read(_node_id, _attr, _context), do: {:error, 0x80350000}
    end

    test "callback module provides value for unknown node", %{context: context} do
      context = %{context | callback_module: TestReadCallback}
      request = read_request(@callback_nid, 13)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: 999, status: 0}]} = response
    end

    test "callback module returns error for unsupported attribute", %{context: context} do
      context = %{context | callback_module: TestReadCallback}
      request = read_request(@callback_nid, 2)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{results: [%DataValue{value: nil, status: 0x80350000}]} = response
    end
  end

  describe "SV19: userAccessLevel separate from accessLevel" do
    test "read userAccessLevel returns user_access_level, not access_level", %{as: as, context: context} do
      # Create a variable with different access_level and user_access_level
      diff_nid = %NodeId{namespace: 0, type: :numeric, value: 3000}

      diff_node =
        Node.variable(diff_nid, {0, "DiffAccess"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: 42,
          access_level: 3,
          user_access_level: 1
        )

      AddressSpace.add_node(as, diff_node)

      # Read accessLevel (attribute 17) — should return 3
      request_al = read_request(diff_nid, 17)
      response_al = Attribute.read(request_al, context)

      assert %G.ReadResponse{
               results: [%DataValue{value: %Variant{type: :byte, value: 3}, status: 0}]
             } = response_al

      # Read userAccessLevel (attribute 18) — should return 1, not 3
      request_ual = read_request(diff_nid, 18)
      response_ual = Attribute.read(request_ual, context)

      assert %G.ReadResponse{
               results: [%DataValue{value: %Variant{type: :byte, value: 1}, status: 0}]
             } = response_ual
    end
  end

  describe "AS7: Variable AccessLevelEx attribute" do
    test "read AccessLevelEx (attribute 27) returns value from node", %{as: as, context: context} do
      # Create a variable with access_level_ex set
      nid = %NodeId{namespace: 0, type: :numeric, value: 6000}

      node =
        Node.variable(nid, {0, "ExtVar"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: 42,
          access_level: 3,
          access_level_ex: 0x0103
        )

      AddressSpace.add_node(as, node)

      # Attribute 27 = AccessLevelEx per Part 3, Table 13
      request = read_request(nid, 27)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [%DataValue{value: %Variant{type: :uint32, value: 0x0103}, status: 0}]
             } = response
    end

    test "AccessLevelEx defaults to access_level when not explicitly set", %{context: context} do
      # The existing @var_nid has access_level: 3, no explicit access_level_ex
      request = read_request(@var_nid, 27)
      response = Attribute.read(request, context)

      assert %G.ReadResponse{
               results: [%DataValue{value: %Variant{type: :uint32, value: 3}, status: 0}]
             } = response
    end
  end

  describe "SV16: write data type validation" do
    test "write rejects value with wrong data type", %{as: as, context: context} do
      # Create an Int32 variable (data_type = NodeId(value: 6))
      typed_nid = %NodeId{namespace: 0, type: :numeric, value: 3100}

      typed_node =
        Node.variable(typed_nid, {0, "TypedVar"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: 42,
          access_level: 3
        )

      AddressSpace.add_node(as, typed_node)

      # Writing a string value to an Int32 variable should fail with Bad_TypeMismatch
      write_req = %G.WriteRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        nodes_to_write: [
          %G.WriteValue{
            node_id: typed_nid,
            attribute_id: 13,
            index_range: nil,
            value: %DataValue{value: %Variant{type: :string, value: "wrong type"}}
          }
        ]
      }

      write_resp = Attribute.write(write_req, context)
      # Bad_TypeMismatch = 0x80740000
      assert %G.WriteResponse{results: [0x80740000]} = write_resp
    end

    test "write accepts value with matching data type", %{as: as, context: context} do
      typed_nid = %NodeId{namespace: 0, type: :numeric, value: 3101}

      typed_node =
        Node.variable(typed_nid, {0, "TypedVar2"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: 42,
          access_level: 3
        )

      AddressSpace.add_node(as, typed_node)

      # Writing an Int32 value to an Int32 variable should succeed
      write_req = %G.WriteRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        nodes_to_write: [
          %G.WriteValue{
            node_id: typed_nid,
            attribute_id: 13,
            index_range: nil,
            value: %DataValue{value: %Variant{type: :int32, value: 99}}
          }
        ]
      }

      write_resp = Attribute.write(write_req, context)
      assert %G.WriteResponse{results: [0]} = write_resp
    end
  end

  describe "SV15: read with indexRange for arrays" do
    test "indexRange returns subset of array value", %{as: as, context: context} do
      # Create an array variable
      array_nid = %NodeId{namespace: 0, type: :numeric, value: 4000}

      array_node =
        Node.variable(array_nid, {0, "ArrayVar"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: %Variant{type: :int32, value: [10, 20, 30, 40, 50]},
          access_level: 3,
          value_rank: 1
        )

      AddressSpace.add_node(as, array_node)

      # Read with indexRange "1:3" — should return elements at indices 1,2,3
      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 2,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: array_nid,
            attribute_id: 13,
            index_range: "1:3",
            data_encoding: {0, nil}
          }
        ]
      }

      response = Attribute.read(request, context)
      assert %G.ReadResponse{results: [result]} = response
      assert result.status == 0

      # Should contain only elements [20, 30, 40]
      assert %Variant{value: [20, 30, 40]} = result.value
    end

    test "indexRange single index returns single element", %{as: as, context: context} do
      array_nid = %NodeId{namespace: 0, type: :numeric, value: 4001}

      array_node =
        Node.variable(array_nid, {0, "ArrayVar2"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: %Variant{type: :int32, value: [10, 20, 30]},
          access_level: 3,
          value_rank: 1
        )

      AddressSpace.add_node(as, array_node)

      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 2,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: array_nid,
            attribute_id: 13,
            index_range: "2",
            data_encoding: {0, nil}
          }
        ]
      }

      response = Attribute.read(request, context)
      assert %G.ReadResponse{results: [result]} = response
      assert result.status == 0
      assert %Variant{value: [30]} = result.value
    end
  end

  describe "SV17: write with indexRange for arrays" do
    test "indexRange writes subset of array value", %{as: as, context: context} do
      array_nid = %NodeId{namespace: 0, type: :numeric, value: 4100}

      array_node =
        Node.variable(array_nid, {0, "WritableArray"},
          data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
          value: %Variant{type: :int32, value: [10, 20, 30, 40, 50]},
          access_level: 3,
          value_rank: 1
        )

      AddressSpace.add_node(as, array_node)

      # Write [77, 88] at indexRange "1:2"
      write_req = %G.WriteRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        nodes_to_write: [
          %G.WriteValue{
            node_id: array_nid,
            attribute_id: 13,
            index_range: "1:2",
            value: %DataValue{value: %Variant{type: :int32, value: [77, 88]}}
          }
        ]
      }

      write_resp = Attribute.write(write_req, context)
      assert %G.WriteResponse{results: [0]} = write_resp

      # Read back full array — should be [10, 77, 88, 40, 50]
      read_req = read_request(array_nid, 13)
      read_resp = Attribute.read(read_req, context)
      assert %G.ReadResponse{results: [%DataValue{status: 0} = dv]} = read_resp
      assert %Variant{value: [10, 77, 88, 40, 50]} = dv.value
    end
  end

  describe "SV13: maxAge parameter" do
    test "maxAge=0 returns fresh value with current timestamp", %{context: context} do
      request = %G.ReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        max_age: 0.0,
        timestamps_to_return: 2,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: @var_nid,
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      before = DateTime.utc_now()
      response = Attribute.read(request, context)
      assert %G.ReadResponse{results: [result]} = response
      assert result.status == 0

      # maxAge=0 means "always fresh" — server_timestamp should be recent
      assert DateTime.compare(result.server_timestamp, before) in [:gt, :eq]
    end
  end

  describe "history_read/2" do
    defp history_read_request(node_id) do
      %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        history_read_details: nil,
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: node_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }
    end

    test "returns Bad_HistoryOperationUnsupported without callback", %{context: context} do
      request = history_read_request(@var_nid)
      response = Attribute.history_read(request, context)

      assert %G.HistoryReadResponse{results: [result]} = response
      assert result.status_code == 0x80920000
      assert result.history_data == nil
    end

    defmodule TestHistoryCallback do
      def handle_history_read(node_id, _details, _context) do
        if node_id.value == 1000 do
          {:ok, %{data_values: [%{value: 10}, %{value: 20}, %{value: 30}]}}
        else
          {:error, 0x80340000}
        end
      end
    end

    test "delegates to callback module", %{context: context} do
      context = %{context | callback_module: TestHistoryCallback}
      request = history_read_request(@var_nid)
      response = Attribute.history_read(request, context)

      assert %G.HistoryReadResponse{results: [result]} = response
      assert result.status_code == 0
      assert result.history_data.data_values == [%{value: 10}, %{value: 20}, %{value: 30}]
    end

    test "callback returns error for unknown node", %{context: context} do
      context = %{context | callback_module: TestHistoryCallback}
      request = history_read_request(@nonexistent_nid)
      response = Attribute.history_read(request, context)

      assert %G.HistoryReadResponse{results: [result]} = response
      assert result.status_code == 0x80340000
    end

    test "handles empty nodes_to_read", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        history_read_details: nil,
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: []
      }

      response = Attribute.history_read(request, context)
      assert %G.HistoryReadResponse{results: []} = response
    end
  end
end
