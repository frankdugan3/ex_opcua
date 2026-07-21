defmodule ExOpcua.Server.Services.Attribute do
  @moduledoc """
  Server-side Attribute service handlers: Read, Write.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.Variant

  # OPC UA Attribute IDs
  @attr_node_id 1
  @attr_node_class 2
  @attr_browse_name 3
  @attr_display_name 4
  @attr_description 5
  @attr_write_mask 6
  @attr_user_write_mask 7
  @attr_is_abstract 8
  @attr_symmetric 9
  @attr_inverse_name 10
  @attr_value 13
  @attr_data_type 14
  @attr_value_rank 15
  @attr_array_dimensions 16
  @attr_access_level 17
  @attr_user_access_level 18
  @attr_minimum_sampling_interval 19
  @attr_historizing 20
  @attr_executable 21
  @attr_user_executable 22
  @attr_access_level_ex 27

  # StatusCodes
  @good 0
  @bad_node_id_unknown 0x80340000
  @bad_attribute_id_invalid 0x80350000
  @bad_index_range_invalid 0x80360000
  @bad_index_range_no_data 0x80370000
  @bad_not_writable 0x803B0000
  @bad_type_mismatch 0x80740000

  # timestampsToReturn values per Part 4, Table 164
  @ts_source 0
  @ts_server 1
  @ts_both 2
  @ts_neither 3

  def read(request, context) do
    as = context.address_space
    callback = context[:callback_module]
    ts_return = request.timestamps_to_return || @ts_both

    results =
      (request.nodes_to_read || [])
      |> Enum.map(fn read_value_id ->
        read_attribute(as, read_value_id, callback, context)
        |> apply_timestamps_to_return(ts_return)
      end)

    %G.ReadResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  @bad_history_operation_unsupported 0x80920000

  def history_read(request, context) do
    callback = context[:callback_module]
    details = request.history_read_details

    results =
      (request.nodes_to_read || [])
      |> Enum.map(fn read_value_id ->
        history_read_node(read_value_id, details, callback, context)
      end)

    %G.HistoryReadResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  def write(request, context) do
    as = context.address_space
    callback = context[:callback_module]

    results =
      (request.nodes_to_write || [])
      |> Enum.map(fn write_value ->
        write_attribute(as, write_value, callback, context)
      end)

    %G.WriteResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  # --- Read helpers ---

  defp read_attribute(as, %{node_id: node_id, attribute_id: attr_id} = read_value_id, callback, context) do
    index_range = Map.get(read_value_id, :index_range)

    result =
      case AddressSpace.get_node(as, node_id) do
        {:ok, node} -> read_node_attribute(node, attr_id, index_range)
        {:error, :node_not_found} -> read_via_callback(callback, node_id, attr_id, context)
      end

    case result do
      {:ok, value} -> good_data_value(value)
      {:error, status} -> %DataValue{value: nil, status: status}
    end
  end

  defp read_node_attribute(node, attr_id, index_range) do
    with {:ok, value} <- get_node_attribute(node, attr_id),
         {:ok, value} <- apply_index_range_read(value, index_range) do
      {:ok, wrap_attribute_value(attr_id, value)}
    end
  end

  # Attribute values travel inside Variants (Part 4, §5.10.2). The Value
  # attribute already stores a %Variant{}; every other attribute stores a
  # raw value and is wrapped here with its spec-defined built-in type.
  @attribute_variant_types %{
    @attr_node_id => :node_id,
    @attr_node_class => :int32,
    @attr_browse_name => :qualified_name,
    @attr_display_name => :localized_text,
    @attr_description => :localized_text,
    @attr_write_mask => :uint32,
    @attr_user_write_mask => :uint32,
    @attr_is_abstract => :boolean,
    @attr_symmetric => :boolean,
    @attr_inverse_name => :localized_text,
    @attr_data_type => :node_id,
    @attr_value_rank => :int32,
    @attr_array_dimensions => :uint32,
    @attr_access_level => :byte,
    @attr_user_access_level => :byte,
    @attr_access_level_ex => :uint32,
    @attr_minimum_sampling_interval => :double,
    @attr_historizing => :boolean,
    @attr_executable => :boolean,
    @attr_user_executable => :boolean
  }

  defp wrap_attribute_value(@attr_value, value), do: value
  defp wrap_attribute_value(_attr_id, %Variant{} = value), do: value
  defp wrap_attribute_value(_attr_id, nil), do: nil

  defp wrap_attribute_value(attr_id, value) do
    case Map.fetch(@attribute_variant_types, attr_id) do
      {:ok, type} -> %Variant{type: type, value: value}
      :error -> value
    end
  end

  defp read_via_callback(callback, node_id, attr_id, context) do
    if callback && function_exported?(callback, :handle_read, 3) do
      callback.handle_read(node_id, attr_id, context)
    else
      {:error, @bad_node_id_unknown}
    end
  end

  defp good_data_value(value) do
    %DataValue{
      value: value,
      status: @good,
      source_timestamp: DateTime.utc_now(),
      server_timestamp: DateTime.utc_now(),
      source_picoseconds: 0,
      server_picoseconds: 0
    }
  end

  defp apply_timestamps_to_return(%DataValue{} = dv, @ts_source),
    do: %{dv | server_timestamp: nil, server_picoseconds: nil}

  defp apply_timestamps_to_return(%DataValue{} = dv, @ts_server),
    do: %{dv | source_timestamp: nil, source_picoseconds: nil}

  defp apply_timestamps_to_return(%DataValue{} = dv, @ts_neither),
    do: %{dv | source_timestamp: nil, source_picoseconds: nil, server_timestamp: nil, server_picoseconds: nil}

  defp apply_timestamps_to_return(%DataValue{} = dv, _), do: dv

  defp get_node_attribute(node, @attr_node_id), do: {:ok, node.node_id}
  defp get_node_attribute(node, @attr_node_class), do: {:ok, node_class_to_int(node.node_class)}
  defp get_node_attribute(node, @attr_browse_name), do: {:ok, node.browse_name}
  defp get_node_attribute(node, @attr_display_name), do: {:ok, node.display_name}
  defp get_node_attribute(node, @attr_description), do: {:ok, {nil, node.description}}
  defp get_node_attribute(node, @attr_write_mask), do: {:ok, node.write_mask || 0}
  defp get_node_attribute(node, @attr_user_write_mask), do: {:ok, node.user_write_mask || 0}

  defp get_node_attribute(node, @attr_is_abstract) do
    case node.attrs do
      %{is_abstract: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_symmetric) do
    case node.attrs do
      %{symmetric: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_inverse_name) do
    case node.attrs do
      %{inverse_name: val} -> {:ok, {nil, val}}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_value) do
    case node.attrs do
      %{value: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_data_type) do
    case node.attrs do
      %{data_type: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_value_rank) do
    case node.attrs do
      %{value_rank: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_array_dimensions) do
    case node.attrs do
      %{array_dimensions: val} when is_list(val) -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_access_level) do
    case node.attrs do
      %{access_level: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_user_access_level) do
    case node.attrs do
      %{user_access_level: val} -> {:ok, val}
      %{access_level: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_minimum_sampling_interval) do
    case node.attrs do
      %{minimum_sampling_interval: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_historizing) do
    case node.attrs do
      %{historizing: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_executable) do
    case node.attrs do
      %{executable: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_user_executable) do
    case node.attrs do
      %{executable: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(node, @attr_access_level_ex) do
    case node.attrs do
      %{access_level_ex: val} when not is_nil(val) -> {:ok, val}
      %{access_level: val} -> {:ok, val}
      _ -> {:error, @bad_attribute_id_invalid}
    end
  end

  defp get_node_attribute(_node, _attr_id), do: {:error, @bad_attribute_id_invalid}

  # --- Write helpers ---

  defp write_attribute(
         as,
         %{node_id: node_id, attribute_id: attr_id, value: data_value} = write_value,
         callback,
         context
       ) do
    index_range = Map.get(write_value, :index_range)

    result =
      case AddressSpace.get_node(as, node_id) do
        {:ok, node} -> set_node_attribute(as, node, attr_id, data_value, index_range)
        {:error, :node_not_found} -> write_via_callback(callback, node_id, attr_id, data_value, context)
      end

    case result do
      :ok -> @good
      {:error, status} -> status
    end
  end

  defp write_via_callback(callback, node_id, attr_id, data_value, context) do
    if callback && function_exported?(callback, :handle_write, 4) do
      callback.handle_write(node_id, attr_id, data_value, context)
    else
      {:error, @bad_node_id_unknown}
    end
  end

  defp set_node_attribute(as, node, @attr_value, data_value, index_range) do
    import Bitwise

    with %{value: _} <- node.attrs,
         access_level = Map.get(node.attrs, :access_level, 0),
         :ok <- check_write_access(access_level &&& 0x02),
         value = extract_write_value(data_value),
         :ok <- validate_write_type(value, Map.get(node.attrs, :data_type)),
         {:ok, final_value} <- apply_index_range_write(node.attrs[:value], value, index_range) do
      updated_node = %{node | attrs: Map.put(node.attrs, :value, final_value)}
      AddressSpace.update_node(as, updated_node)
      :ok
    else
      %{} -> {:error, @bad_not_writable}
      {:error, _} = error -> error
    end
  end

  defp set_node_attribute(_as, _node, _attr_id, _value, _index_range) do
    {:error, @bad_not_writable}
  end

  # Part 4, §5.11.3: Check AccessLevel bit 1 (CurrentWrite = 0x02)
  defp check_write_access(0), do: {:error, @bad_not_writable}
  defp check_write_access(_), do: :ok

  defp extract_write_value(data_value) when is_map(data_value), do: Map.get(data_value, :value)
  defp extract_write_value(data_value), do: data_value

  # Part 4, §5.11.3: Validate data type when Variant includes type info
  defp validate_write_type(%Variant{} = value, data_type) when data_type != nil do
    if variant_matches_data_type?(value, data_type), do: :ok, else: {:error, @bad_type_mismatch}
  end

  defp validate_write_type(_value, _data_type), do: :ok

  # --- HistoryRead helpers ---

  defp history_read_node(%{node_id: node_id}, details, callback, context) do
    if callback && function_exported?(callback, :handle_history_read, 3) do
      case callback.handle_history_read(node_id, details, context) do
        {:ok, history_data} ->
          %G.HistoryReadResult{
            status_code: @good,
            continuation_point: nil,
            history_data: history_data
          }

        {:error, status} ->
          %G.HistoryReadResult{
            status_code: status,
            continuation_point: nil,
            history_data: nil
          }
      end
    else
      %G.HistoryReadResult{
        status_code: @bad_history_operation_unsupported,
        continuation_point: nil,
        history_data: nil
      }
    end
  end

  # Part 4, §5.11.3: Map Variant types to their data type NodeIds
  # Only numeric NodeIds in namespace 0 are checked
  @variant_type_to_node_id %{
    boolean: 1,
    sbyte: 2,
    byte: 3,
    int16: 4,
    uint16: 5,
    int32: 6,
    uint32: 7,
    int64: 8,
    uint64: 9,
    float: 10,
    double: 11,
    string: 12,
    date_time: 13,
    guid: 14,
    byte_string: 15,
    xml_element: 16,
    node_id: 17,
    expanded_node_id: 18,
    status_code: 19,
    qualified_name: 20,
    localized_text: 21
  }

  defp variant_matches_data_type?(%Variant{type: vtype}, %NodeId{namespace: 0, type: :numeric, value: expected_id}) do
    case Map.get(@variant_type_to_node_id, vtype) do
      nil -> true
      actual_id -> actual_id == expected_id
    end
  end

  defp variant_matches_data_type?(_value, _data_type), do: true

  # --- IndexRange helpers (Part 4, §7.27) ---

  defp apply_index_range_read(value, nil), do: {:ok, value}
  defp apply_index_range_read(value, ""), do: {:ok, value}

  defp apply_index_range_read(%Variant{value: list} = variant, range) when is_list(list) do
    case parse_index_range(range) do
      {:ok, from, to} ->
        if from >= length(list) do
          {:error, @bad_index_range_no_data}
        else
          sliced = Enum.slice(list, from..min(to, length(list) - 1)//1)
          {:ok, %{variant | value: sliced}}
        end

      :error ->
        {:error, @bad_index_range_invalid}
    end
  end

  defp apply_index_range_read(_value, _range), do: {:error, @bad_index_range_invalid}

  defp apply_index_range_write(_existing, value, nil), do: {:ok, value}
  defp apply_index_range_write(_existing, value, ""), do: {:ok, value}

  defp apply_index_range_write(%Variant{value: existing_list} = existing_variant, %Variant{value: new_elements}, range)
       when is_list(existing_list) and is_list(new_elements) do
    with {:ok, from, to} <- parse_index_range(range),
         :ok <- validate_range_bounds(from, to, existing_list, new_elements) do
      updated = splice_list(existing_list, new_elements, from, to)
      {:ok, %{existing_variant | value: updated}}
    else
      :error -> {:error, @bad_index_range_invalid}
      {:error, _} = error -> error
    end
  end

  defp apply_index_range_write(_existing, value, _range), do: {:ok, value}

  defp validate_range_bounds(from, to, existing_list, new_elements) do
    count = to - from + 1

    if from >= length(existing_list) or length(new_elements) != count do
      {:error, @bad_index_range_no_data}
    else
      :ok
    end
  end

  defp splice_list(existing_list, new_elements, from, to) do
    existing_list
    |> Enum.with_index()
    |> Enum.map(fn
      {_elem, i} when i >= from and i <= to -> Enum.at(new_elements, i - from)
      {elem, _i} -> elem
    end)
  end

  defp parse_index_range(range) when is_binary(range) do
    case String.split(range, ":") do
      [single] ->
        case Integer.parse(single) do
          {idx, ""} when idx >= 0 -> {:ok, idx, idx}
          _ -> :error
        end

      [from_str, to_str] ->
        with {from, ""} <- Integer.parse(from_str),
             {to, ""} <- Integer.parse(to_str),
             true <- from >= 0 and to >= from do
          {:ok, from, to}
        else
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp parse_index_range(_), do: :error

  # Node class integer values per spec
  defp node_class_to_int(:object), do: 1
  defp node_class_to_int(:variable), do: 2
  defp node_class_to_int(:method), do: 4
  defp node_class_to_int(:object_type), do: 8
  defp node_class_to_int(:variable_type), do: 16
  defp node_class_to_int(:reference_type), do: 32
  defp node_class_to_int(:data_type), do: 64
  defp node_class_to_int(:view), do: 128
end
