defmodule ExOpcua.Server.Services.History do
  @moduledoc """
  Server-side Historical Access service handlers.

  Supports HistoryRead (raw, processed, at-time, events) and
  HistoryUpdate (insert, replace, delete) via a pluggable backend.
  """

  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.Generated, as: G

  @good 0
  @bad_history_operation_unsupported 0x80920000

  def read(request, context) do
    backend = context[:history_backend]
    state = context[:history_backend_state]

    # Part 4, §5.10.3: when releaseContinuationPoints=true, release points and return no data
    release_cps = request.release_continuation_points == true

    results =
      (request.nodes_to_read || [])
      |> Enum.map(fn read_value_id ->
        cond do
          release_cps ->
            # Release the continuation point — return Good with no data
            %G.HistoryReadResult{
              status_code: @good,
              continuation_point: nil,
              history_data: nil
            }

          backend ->
            read_node(backend, state, read_value_id, request.history_read_details)

          true ->
            %G.HistoryReadResult{
              status_code: @bad_history_operation_unsupported,
              continuation_point: nil,
              history_data: nil
            }
        end
      end)

    %G.HistoryReadResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  def update(request, context) do
    backend = context[:history_backend]
    state = context[:history_backend_state]

    results =
      (request.history_update_details || [])
      |> Enum.map(fn detail ->
        if backend do
          process_update(backend, state, detail)
        else
          %G.HistoryUpdateResult{
            status_code: @bad_history_operation_unsupported,
            operation_results: nil,
            diagnostic_infos: nil
          }
        end
      end)

    %G.HistoryUpdateResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  # --- Read dispatching ---

  defp read_node(backend, state, read_value_id, {:read_raw, details}) do
    case backend.read_raw(
           read_value_id,
           details.start_time,
           details.end_time,
           details.num_values_per_node,
           state
         ) do
      {:ok, values, continuation} ->
        %G.HistoryReadResult{
          status_code: @good,
          continuation_point: continuation,
          history_data: %G.HistoryData{data_values: values}
        }

      {:error, status} ->
        %G.HistoryReadResult{status_code: status, continuation_point: nil, history_data: nil}
    end
  end

  defp read_node(backend, state, read_value_id, {:read_processed, details}) do
    if function_exported?(backend, :read_processed, 7) do
      case backend.read_processed(
             read_value_id,
             details.start_time,
             details.end_time,
             details.processing_interval,
             details.aggregate_type,
             Map.get(details, :aggregate_configuration),
             state
           ) do
        {:ok, values, continuation} ->
          %G.HistoryReadResult{
            status_code: @good,
            continuation_point: continuation,
            history_data: %G.HistoryData{data_values: values}
          }

        {:error, status} ->
          %G.HistoryReadResult{status_code: status, continuation_point: nil, history_data: nil}
      end
    else
      %G.HistoryReadResult{
        status_code: @bad_history_operation_unsupported,
        continuation_point: nil,
        history_data: nil
      }
    end
  end

  defp read_node(backend, state, read_value_id, {:read_modified, details}) do
    if function_exported?(backend, :read_modified, 5) do
      case backend.read_modified(
             read_value_id,
             details.start_time,
             details.end_time,
             details.num_values_per_node,
             state
           ) do
        {:ok, values, modification_infos, continuation} ->
          %G.HistoryReadResult{
            status_code: @good,
            continuation_point: continuation,
            history_data: %{data_values: values, modification_infos: modification_infos}
          }

        {:error, status} ->
          %G.HistoryReadResult{status_code: status, continuation_point: nil, history_data: nil}
      end
    else
      %G.HistoryReadResult{
        status_code: @bad_history_operation_unsupported,
        continuation_point: nil,
        history_data: nil
      }
    end
  end

  defp read_node(backend, state, read_value_id, {:read_at_time, details}) do
    if function_exported?(backend, :read_at_time, 3) do
      case backend.read_at_time(read_value_id, details.req_times, state) do
        {:ok, values, continuation} ->
          %G.HistoryReadResult{
            status_code: @good,
            continuation_point: continuation,
            history_data: %G.HistoryData{data_values: values}
          }

        {:error, status} ->
          %G.HistoryReadResult{status_code: status, continuation_point: nil, history_data: nil}
      end
    else
      %G.HistoryReadResult{
        status_code: @bad_history_operation_unsupported,
        continuation_point: nil,
        history_data: nil
      }
    end
  end

  defp read_node(backend, state, read_value_id, {:read_events, details}) do
    if function_exported?(backend, :read_events, 6) do
      case backend.read_events(
             read_value_id,
             details.start_time,
             details.end_time,
             details.num_values_per_node,
             details.filter,
             state
           ) do
        {:ok, events, continuation} ->
          %G.HistoryReadResult{
            status_code: @good,
            continuation_point: continuation,
            history_data: %{events: events}
          }

        {:error, status} ->
          %G.HistoryReadResult{status_code: status, continuation_point: nil, history_data: nil}
      end
    else
      %G.HistoryReadResult{
        status_code: @bad_history_operation_unsupported,
        continuation_point: nil,
        history_data: nil
      }
    end
  end

  defp read_node(_backend, _state, _read_value_id, _details) do
    %G.HistoryReadResult{
      status_code: @bad_history_operation_unsupported,
      continuation_point: nil,
      history_data: nil
    }
  end

  # --- Update dispatching ---

  defp process_update(backend, state, {:insert, details}) do
    if function_exported?(backend, :insert, 3) do
      case backend.insert(details.node_id, details.values, state) do
        {:ok, op_results} ->
          %G.HistoryUpdateResult{
            status_code: @good,
            operation_results: op_results,
            diagnostic_infos: nil
          }

        {:error, status} ->
          %G.HistoryUpdateResult{
            status_code: status,
            operation_results: nil,
            diagnostic_infos: nil
          }
      end
    else
      %G.HistoryUpdateResult{
        status_code: @bad_history_operation_unsupported,
        operation_results: nil,
        diagnostic_infos: nil
      }
    end
  end

  defp process_update(backend, state, {:replace, details}) do
    if function_exported?(backend, :replace, 3) do
      case backend.replace(details.node_id, details.values, state) do
        {:ok, op_results} ->
          %G.HistoryUpdateResult{
            status_code: @good,
            operation_results: op_results,
            diagnostic_infos: nil
          }

        {:error, status} ->
          %G.HistoryUpdateResult{
            status_code: status,
            operation_results: nil,
            diagnostic_infos: nil
          }
      end
    else
      %G.HistoryUpdateResult{
        status_code: @bad_history_operation_unsupported,
        operation_results: nil,
        diagnostic_infos: nil
      }
    end
  end

  defp process_update(backend, state, {:delete_raw, details}) do
    if function_exported?(backend, :delete_raw, 5) do
      case backend.delete_raw(
             details.node_id,
             details.start_time,
             details.end_time,
             details.is_delete_modified,
             state
           ) do
        {:ok, status} ->
          %G.HistoryUpdateResult{
            status_code: status,
            operation_results: nil,
            diagnostic_infos: nil
          }

        {:error, status} ->
          %G.HistoryUpdateResult{
            status_code: status,
            operation_results: nil,
            diagnostic_infos: nil
          }
      end
    else
      %G.HistoryUpdateResult{
        status_code: @bad_history_operation_unsupported,
        operation_results: nil,
        diagnostic_infos: nil
      }
    end
  end

  defp process_update(backend, state, {:delete_at_time, details}) do
    if function_exported?(backend, :delete_at_time, 3) do
      case backend.delete_at_time(details.node_id, details.timestamps, state) do
        {:ok, op_results} ->
          %G.HistoryUpdateResult{
            status_code: @good,
            operation_results: op_results,
            diagnostic_infos: nil
          }

        {:error, status} ->
          %G.HistoryUpdateResult{
            status_code: status,
            operation_results: nil,
            diagnostic_infos: nil
          }
      end
    else
      %G.HistoryUpdateResult{
        status_code: @bad_history_operation_unsupported,
        operation_results: nil,
        diagnostic_infos: nil
      }
    end
  end

  defp process_update(_backend, _state, _detail) do
    %G.HistoryUpdateResult{
      status_code: @bad_history_operation_unsupported,
      operation_results: nil,
      diagnostic_infos: nil
    }
  end
end
