defmodule ExOpcua.Server.Services.MethodTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.Services.Method
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @object_id %NodeId{namespace: 0, type: :numeric, value: 1000}
  @method_id %NodeId{namespace: 0, type: :numeric, value: 1001}

  defmodule MethodTestCallback do
    def handle_call(_obj, _method, args, _ctx), do: {:ok, [Enum.sum(args)]}
  end

  defmodule ErrorCallback do
    def handle_call(_obj, _method, _args, _ctx), do: {:error, 0x80010000}
  end

  @has_component %NodeId{namespace: 0, type: :numeric, value: 47}

  setup do
    as = AddressSpace.new()
    AddressSpace.add_node(as, Node.object(@object_id, {0, "TestObj"}))
    AddressSpace.add_node(as, Node.method(@method_id, {0, "TestMethod"}))
    # Per spec: methods must be linked via HasComponent
    AddressSpace.add_reference(as, @object_id, @has_component, @method_id)

    context = %{address_space: as, callback_module: nil}

    %{as: as, context: context}
  end

  defp call_request(object_id, method_id, input_arguments) do
    %G.CallRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      methods_to_call: [
        %G.CallMethodRequest{
          object_id: object_id,
          method_id: method_id,
          input_arguments: input_arguments
        }
      ]
    }
  end

  describe "call/2" do
    test "call without callback returns Bad_NotImplemented", %{context: context} do
      request = call_request(@object_id, @method_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      assert %G.CallMethodResult{status_code: 0x80400000, output_arguments: nil} = result
    end

    test "call with callback returns output arguments", %{context: context} do
      context = Map.put(context, :callback_module, MethodTestCallback)
      request = call_request(@object_id, @method_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      assert %G.CallMethodResult{status_code: 0, output_arguments: [6]} = result
    end

    test "call with callback error returns error status", %{context: context} do
      context = Map.put(context, :callback_module, ErrorCallback)
      request = call_request(@object_id, @method_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      assert %G.CallMethodResult{status_code: 0x80010000, output_arguments: nil} = result
    end

    test "SV24: call with non-object/objectType objectId returns Bad_NodeIdInvalid", %{
      context: context
    } do
      # Use the method node as objectId — it's a method, not an object
      context = Map.put(context, :callback_module, MethodTestCallback)
      request = call_request(@method_id, @method_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response

      # Per Part 4, §5.12.2: objectId must be Object or ObjectType
      assert result.status_code != 0,
             "Calling with a non-Object objectId should fail"
    end

    test "SV25: call without HasComponent reference returns Bad_MethodInvalid", %{
      as: as,
      context: context
    } do
      # Create a second object that does NOT have a HasComponent reference to the method
      other_obj = %NodeId{namespace: 0, type: :numeric, value: 2000}
      AddressSpace.add_node(as, Node.object(other_obj, {0, "OtherObj"}))

      context = Map.put(context, :callback_module, MethodTestCallback)
      request = call_request(other_obj, @method_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response

      # Per Part 4, §5.12.2: objectId must have HasComponent reference to methodId
      assert result.status_code != 0,
             "Calling method from unrelated object should fail"
    end

    test "SV26: call on non-executable method returns Bad_NotExecutable", %{as: as, context: context} do
      # Create a method with executable: false
      non_exec_method = %NodeId{namespace: 0, type: :numeric, value: 1002}
      AddressSpace.add_node(as, Node.method(non_exec_method, {0, "NoExecMethod"}, executable: false))
      AddressSpace.add_reference(as, @object_id, @has_component, non_exec_method)

      context = Map.put(context, :callback_module, MethodTestCallback)
      request = call_request(@object_id, non_exec_method, [1, 2])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      # Bad_NotExecutable = 0x81110000
      assert result.status_code == 0x81110000,
             "Non-executable methods must return Bad_NotExecutable"
    end

    test "SV27: call with wrong argument count returns error", %{as: as, context: context} do
      # Create a method with input_arguments metadata (expects 2 arguments)
      typed_method = %NodeId{namespace: 0, type: :numeric, value: 1003}

      AddressSpace.add_node(
        as,
        Node.method(typed_method, {0, "TypedMethod"},
          input_arguments: [
            %{name: "x", data_type: %NodeId{namespace: 0, type: :numeric, value: 6}},
            %{name: "y", data_type: %NodeId{namespace: 0, type: :numeric, value: 6}}
          ]
        )
      )

      AddressSpace.add_reference(as, @object_id, @has_component, typed_method)

      context = Map.put(context, :callback_module, MethodTestCallback)

      # Call with too few arguments (1 instead of 2)
      request = call_request(@object_id, typed_method, [1])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      # Bad_ArgumentsMissing = 0x80760000
      assert result.status_code == 0x80760000,
             "Too few arguments must return Bad_ArgumentsMissing, got #{inspect(result.status_code)}"
    end

    test "SV27: call with too many arguments returns error", %{as: as, context: context} do
      typed_method = %NodeId{namespace: 0, type: :numeric, value: 1004}

      AddressSpace.add_node(
        as,
        Node.method(typed_method, {0, "TypedMethod2"},
          input_arguments: [
            %{name: "x", data_type: %NodeId{namespace: 0, type: :numeric, value: 6}}
          ]
        )
      )

      AddressSpace.add_reference(as, @object_id, @has_component, typed_method)

      context = Map.put(context, :callback_module, MethodTestCallback)

      # Call with too many arguments (3 instead of 1)
      request = call_request(@object_id, typed_method, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      # Bad_TooManyArguments = 0x80E50000
      assert result.status_code == 0x80E50000,
             "Too many arguments must return Bad_TooManyArguments, got #{inspect(result.status_code)}"
    end

    test "call on non-method node returns Bad_MethodInvalid", %{context: context} do
      # Try to call the object node as if it were a method
      request = call_request(@object_id, @object_id, [1, 2, 3])
      response = Method.call(request, context)

      assert %G.CallResponse{results: [result]} = response
      assert %G.CallMethodResult{status_code: 0x80750000, output_arguments: nil} = result
    end
  end
end
