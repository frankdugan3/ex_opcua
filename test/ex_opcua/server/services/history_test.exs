defmodule ExOpcua.Server.Services.HistoryTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Server.Services.History
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @var_id %NodeId{namespace: 1, type: :numeric, value: 1000}
  @event_id %NodeId{namespace: 1, type: :numeric, value: 2000}

  defmodule TestHistoryBackend do
    @behaviour ExOpcua.Server.HistoryBackend

    def init(_opts), do: {:ok, %{}}

    def read_raw(%{node_id: node_id}, _start_time, _end_time, _num_values, _state) do
      if node_id.value == 1000 do
        values = [
          %DataValue{
            value: 10,
            status: 0,
            source_timestamp: ~U[2026-01-01 00:00:00Z]
          },
          %DataValue{
            value: 20,
            status: 0,
            source_timestamp: ~U[2026-01-01 00:01:00Z]
          },
          %DataValue{
            value: 30,
            status: 0,
            source_timestamp: ~U[2026-01-01 00:02:00Z]
          }
        ]

        {:ok, values, nil}
      else
        {:error, 0x80340000}
      end
    end

    def read_processed(%{node_id: node_id}, _start_time, _end_time, _interval, _aggregate, _agg_config, _state) do
      if node_id.value == 1000 do
        {:ok, [%DataValue{value: 20.0, status: 0}], nil}
      else
        {:error, 0x80340000}
      end
    end

    def read_at_time(%{node_id: node_id}, _timestamps, _state) do
      if node_id.value == 1000 do
        {:ok, [%DataValue{value: 15, status: 0}], nil}
      else
        {:error, 0x80340000}
      end
    end

    def read_events(%{node_id: node_id}, _start_time, _end_time, _num_values, _filter, _state) do
      if node_id.value == 2000 do
        {:ok, [[%{value: "Event1"}], [%{value: "Event2"}]], nil}
      else
        {:error, 0x80340000}
      end
    end

    def insert(_node_id, values, _state) do
      {:ok, Enum.map(values, fn _ -> 0 end)}
    end

    def replace(_node_id, values, _state) do
      {:ok, Enum.map(values, fn _ -> 0 end)}
    end

    def delete_raw(_node_id, _start_time, _end_time, _is_modified, _state) do
      {:ok, 0}
    end

    def delete_at_time(_node_id, timestamps, _state) do
      {:ok, Enum.map(timestamps, fn _ -> 0 end)}
    end
  end

  defmodule ContinuationBackend do
    @behaviour ExOpcua.Server.HistoryBackend

    def init(_opts), do: {:ok, %{}}

    def read_raw(%{node_id: node_id}, _start_time, _end_time, _num_values, _state) do
      if node_id.value == 1000 do
        values = [
          %DataValue{value: 10, status: 0, source_timestamp: ~U[2026-01-01 00:00:00Z]},
          %DataValue{value: 20, status: 0, source_timestamp: ~U[2026-01-01 00:01:00Z]}
        ]

        # Return a continuation point indicating more data available
        {:ok, values, "cp_page2"}
      else
        {:error, 0x80340000}
      end
    end
  end

  setup do
    {:ok, backend_state} = TestHistoryBackend.init([])

    context = %{
      history_backend: TestHistoryBackend,
      history_backend_state: backend_state
    }

    %{context: context}
  end

  describe "read_raw" do
    test "reads raw historical data", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_raw,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 100,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert %G.HistoryReadResponse{} = response
      assert [result] = response.results
      assert result.status_code == 0
      assert length(result.history_data.data_values) == 3
    end

    test "returns error for unknown node", %{context: context} do
      unknown = %NodeId{namespace: 1, type: :numeric, value: 9999}

      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_raw,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 100,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: unknown,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0x80340000
    end
  end

  describe "read_processed" do
    test "reads processed/aggregated data", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_processed,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             processing_interval: 3_600_000.0,
             aggregate_type: :average
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0
      assert [%DataValue{value: 20.0}] = result.history_data.data_values
    end
  end

  describe "read_at_time" do
    test "reads values at specific timestamps", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 4, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_at_time,
           %{
             req_times: [~U[2026-01-01 00:00:30Z]],
             use_simple_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0
    end
  end

  describe "read_events" do
    test "reads event history", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 5, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_events,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 100,
             filter: nil
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @event_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0
      assert length(result.history_data.events) == 2
    end
  end

  describe "update (insert/replace/delete)" do
    test "inserts historical data", %{context: context} do
      request = %G.HistoryUpdateRequest{
        request_header: %G.RequestHeader{request_handle: 6, timestamp: DateTime.utc_now()},
        history_update_details: [
          {:insert,
           %{
             node_id: @var_id,
             values: [
               %DataValue{value: 99, status: 0, source_timestamp: ~U[2026-01-01 00:05:00Z]}
             ]
           }}
        ]
      }

      response = History.update(request, context)
      assert %G.HistoryUpdateResponse{} = response
      assert [result] = response.results
      assert result.status_code == 0
      assert result.operation_results == [0]
    end

    test "replaces historical data", %{context: context} do
      request = %G.HistoryUpdateRequest{
        request_header: %G.RequestHeader{request_handle: 7, timestamp: DateTime.utc_now()},
        history_update_details: [
          {:replace,
           %{
             node_id: @var_id,
             values: [
               %DataValue{value: 55, status: 0, source_timestamp: ~U[2026-01-01 00:00:00Z]}
             ]
           }}
        ]
      }

      response = History.update(request, context)
      assert [result] = response.results
      assert result.status_code == 0
    end

    test "deletes raw historical data", %{context: context} do
      request = %G.HistoryUpdateRequest{
        request_header: %G.RequestHeader{request_handle: 8, timestamp: DateTime.utc_now()},
        history_update_details: [
          {:delete_raw,
           %{
             node_id: @var_id,
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             is_delete_modified: false
           }}
        ]
      }

      response = History.update(request, context)
      assert [result] = response.results
      assert result.status_code == 0
    end

    test "deletes at specific times", %{context: context} do
      request = %G.HistoryUpdateRequest{
        request_header: %G.RequestHeader{request_handle: 9, timestamp: DateTime.utc_now()},
        history_update_details: [
          {:delete_at_time,
           %{
             node_id: @var_id,
             timestamps: [~U[2026-01-01 00:00:00Z]]
           }}
        ]
      }

      response = History.update(request, context)
      assert [result] = response.results
      assert result.status_code == 0
    end
  end

  describe "HA1: continuation point lifecycle" do
    test "continuation points are tracked and can be released", %{context: context} do
      # Use a backend that returns continuation points
      cp_context = Map.put(context, :history_backend, ContinuationBackend)

      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 20, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_raw,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 2,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, cp_context)
      assert [result] = response.results
      assert result.status_code == 0
      assert result.continuation_point != nil, "Backend should return a continuation point"

      # Release the continuation point
      release_request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 21, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_raw,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 2,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: true,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: result.continuation_point
          }
        ]
      }

      release_response = History.read(release_request, cp_context)
      assert [release_result] = release_response.results
      # When releasing, the result should be Good with no data
      assert release_result.status_code == 0
      assert release_result.history_data == nil or release_result.history_data == %G.HistoryData{data_values: []}
    end
  end

  describe "HA2: ReadProcessedDetails with aggregate_configuration (Part 11, §6.4)" do
    test "passes aggregate_configuration to backend", %{context: context} do
      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 30, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_processed,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             processing_interval: 3_600_000.0,
             aggregate_type: :average,
             aggregate_configuration: %{
               use_server_capabilities_defaults: false,
               treat_uncertain_as_bad: true,
               percent_data_good: 100,
               percent_data_bad: 0,
               use_sloped_extrapolation: false
             }
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0
    end
  end

  describe "HA3: HistoryModified tracking (Part 11, §6.8)" do
    test "read_modified returns modification records" do
      defmodule ModTrackingBackend do
        @behaviour ExOpcua.Server.HistoryBackend

        def init(_opts), do: {:ok, %{}}

        def read_raw(%{node_id: node_id}, _s, _e, _n, _state) do
          if node_id.value == 1000 do
            {:ok, [%DataValue{value: 10, status: 0}], nil}
          else
            {:error, 0x80340000}
          end
        end

        def read_modified(%{node_id: node_id}, _start_time, _end_time, _num_values, _state) do
          if node_id.value == 1000 do
            {:ok, [%DataValue{value: 10, status: 0, source_timestamp: ~U[2026-01-01 00:00:00Z]}],
             [%{modification_time: ~U[2026-01-02 00:00:00Z], update_type: :replace, user_name: "admin"}], nil}
          else
            {:error, 0x80340000}
          end
        end

        def replace(_node_id, values, _state) do
          {:ok, Enum.map(values, fn _ -> 0 end)}
        end

        def insert(_node_id, values, _state) do
          {:ok, Enum.map(values, fn _ -> 0 end)}
        end

        def delete_raw(_node_id, _start, _end, _is_modified, _state) do
          {:ok, 0}
        end

        def delete_at_time(_node_id, timestamps, _state) do
          {:ok, Enum.map(timestamps, fn _ -> 0 end)}
        end
      end

      {:ok, backend_state} = ModTrackingBackend.init([])
      context = %{history_backend: ModTrackingBackend, history_backend_state: backend_state}

      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 40, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_modified,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-03 00:00:00Z],
             num_values_per_node: 100,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0
      assert result.history_data != nil

      # Should include modification info
      assert result.history_data.modification_infos != nil
      assert result.history_data.modification_infos != []
      [mod_info | _] = result.history_data.modification_infos
      assert mod_info.update_type == :replace
      assert mod_info.user_name == "admin"
    end

    test "read_modified returns unsupported when backend doesn't implement it" do
      # Use TestHistoryBackend which doesn't have read_modified
      {:ok, backend_state} = TestHistoryBackend.init([])
      context = %{history_backend: TestHistoryBackend, history_backend_state: backend_state}

      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 41, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_modified,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-03 00:00:00Z],
             num_values_per_node: 100,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      assert result.status_code == 0x80920000
    end
  end

  describe "without backend" do
    test "returns unsupported without history backend" do
      context = %{history_backend: nil, history_backend_state: nil}

      request = %G.HistoryReadRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        history_read_details:
          {:read_raw,
           %{
             start_time: ~U[2026-01-01 00:00:00Z],
             end_time: ~U[2026-01-01 01:00:00Z],
             num_values_per_node: 100,
             return_bounds: false
           }},
        timestamps_to_return: 2,
        release_continuation_points: false,
        nodes_to_read: [
          %G.HistoryReadValueId{
            node_id: @var_id,
            index_range: nil,
            data_encoding: {0, nil},
            continuation_point: nil
          }
        ]
      }

      response = History.read(request, context)
      assert [result] = response.results
      # Bad_HistoryOperationUnsupported
      assert result.status_code == 0x80920000
    end
  end
end
