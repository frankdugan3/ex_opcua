defmodule ExOpcua.Server.Services.Method do
  @moduledoc """
  Server-side Method service handler: Call.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @good 0
  @bad_node_id_invalid 0x80330000
  @bad_method_invalid 0x80750000
  @bad_not_executable 0x81110000
  @bad_not_implemented 0x80400000
  @bad_arguments_missing 0x80760000
  @bad_too_many_arguments 0x80E50000

  def call(request, context) do
    as = context.address_space
    callback = context[:callback_module]

    results =
      (request.methods_to_call || [])
      |> Enum.map(fn method_req -> call_method(as, method_req, callback, context) end)

    %G.CallResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  # HasComponent reference type ID
  @has_component %NodeId{namespace: 0, type: :numeric, value: 47}

  defp call_method(as, %{object_id: object_id, method_id: method_id, input_arguments: args}, callback, context) do
    # Part 4, §5.12.2: Verify objectId is an Object or ObjectType
    with {:ok, object_node} <- AddressSpace.get_node(as, object_id),
         true <- object_node.node_class in [:object, :object_type] do
      call_on_object(as, object_id, method_id, args, callback, context)
    else
      false ->
        error_result(@bad_node_id_invalid)

      {:error, :node_not_found} ->
        # Object doesn't exist in address space — try callback
        invoke_method(object_id, method_id, args || [], callback, context)
    end
  end

  defp call_on_object(as, object_id, method_id, args, callback, context) do
    # Verify the method node exists and is a method
    case AddressSpace.get_node(as, method_id) do
      {:ok, method_node} ->
        validate_and_invoke(as, object_id, method_id, method_node, args, callback, context)

      {:error, :node_not_found} ->
        # Method might be handled entirely by callback
        invoke_method(object_id, method_id, args || [], callback, context)
    end
  end

  defp validate_and_invoke(as, object_id, method_id, method_node, args, callback, context) do
    actual_args = args || []

    with :method <- method_node.node_class,
         {:component, true} <- {:component, has_component_reference?(as, object_id, method_id)},
         {:executable, true} <- {:executable, Map.get(method_node.attrs, :executable, true)},
         :ok <- validate_argument_count(actual_args, Map.get(method_node.attrs, :input_arguments)) do
      invoke_method(object_id, method_id, actual_args, callback, context)
    else
      node_class when is_atom(node_class) -> error_result(@bad_method_invalid)
      {:component, false} -> error_result(@bad_method_invalid)
      {:executable, false} -> error_result(@bad_not_executable)
      {:error, status} -> error_result(status)
    end
  end

  defp has_component_reference?(as, object_id, method_id) do
    {:ok, refs} = AddressSpace.browse(as, object_id, direction: :forward)

    Enum.any?(refs, fn ref ->
      ref.target_id == method_id and
        (ref.reference_type_id == @has_component or
           ref.reference_type_id.value == 47)
    end)
  end

  defp error_result(status_code) do
    %G.CallMethodResult{
      status_code: status_code,
      input_argument_results: nil,
      input_argument_diagnostic_infos: nil,
      output_arguments: nil
    }
  end

  # Part 4, §5.12.2: Validate argument count when metadata is available
  defp validate_argument_count(_args, nil), do: :ok

  defp validate_argument_count(args, input_arg_defs) when is_list(input_arg_defs) do
    expected = length(input_arg_defs)
    actual = length(args)

    cond do
      actual < expected -> {:error, @bad_arguments_missing}
      actual > expected -> {:error, @bad_too_many_arguments}
      true -> :ok
    end
  end

  defp invoke_method(object_id, method_id, args, callback, context) do
    if callback && function_exported?(callback, :handle_call, 4) do
      case callback.handle_call(object_id, method_id, args, context) do
        {:ok, output_args} ->
          %G.CallMethodResult{
            status_code: @good,
            input_argument_results: List.duplicate(@good, length(args)),
            input_argument_diagnostic_infos: nil,
            output_arguments: output_args
          }

        {:error, status} ->
          %G.CallMethodResult{
            status_code: status,
            input_argument_results: nil,
            input_argument_diagnostic_infos: nil,
            output_arguments: nil
          }
      end
    else
      %G.CallMethodResult{
        status_code: @bad_not_implemented,
        input_argument_results: nil,
        input_argument_diagnostic_infos: nil,
        output_arguments: nil
      }
    end
  end
end
