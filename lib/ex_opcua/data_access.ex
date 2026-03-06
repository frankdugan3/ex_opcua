defmodule ExOpcua.DataAccess do
  @moduledoc """
  OPC UA Data Access (Part 8) helpers for creating DA-specific variable nodes
  with proper type definitions and properties.

  Provides high-level functions to create:
  - AnalogItemType variables (with EURange, InstrumentRange, EngineeringUnits)
  - DiscreteItemType variables (TwoState, MultiState, MultiStateValue)
  - ArrayItemType variables (for spectrum/image data)
  - DataItem variables (with Definition and ValuePrecision)
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Types.NodeId
  # Well-known reference type NodeIds
  @has_property %NodeId{namespace: 0, type: :numeric, value: 46}
  @has_type_definition %NodeId{namespace: 0, type: :numeric, value: 40}

  # Well-known type definition NodeIds
  @analog_item_type %NodeId{namespace: 0, type: :numeric, value: 2368}
  @two_state_discrete_type %NodeId{namespace: 0, type: :numeric, value: 2373}
  @multi_state_discrete_type %NodeId{namespace: 0, type: :numeric, value: 2376}
  @multi_state_value_discrete_type %NodeId{namespace: 0, type: :numeric, value: 11_238}
  @array_item_type %NodeId{namespace: 0, type: :numeric, value: 12_021}
  @data_item_type %NodeId{namespace: 0, type: :numeric, value: 2365}

  # Data type NodeIds
  @range_type %NodeId{namespace: 0, type: :numeric, value: 884}
  @eu_info_type %NodeId{namespace: 0, type: :numeric, value: 887}
  @localized_text_type %NodeId{namespace: 0, type: :numeric, value: 21}
  @string_type %NodeId{namespace: 0, type: :numeric, value: 12}
  @double_type %NodeId{namespace: 0, type: :numeric, value: 11}
  @int32_type %NodeId{namespace: 0, type: :numeric, value: 6}

  @doc """
  Create an AnalogItemType variable with EURange and optional properties.

  Options:
  - `:value` — initial value
  - `:eu_range` — `%Range{low: _, high: _}` (required)
  - `:instrument_range` — `%Range{}` (optional)
  - `:engineering_units` — `%EUInformation{}` (optional)
  - `:data_type` — DataType NodeId (default: Double)
  - `:access_level` — access level bitmask (default: 3 = read+write)
  - Plus standard variable opts: `:display_name`, `:description`
  """
  def add_analog_item(as, node_id, browse_name, opts) do
    # Part 8, §5.3.2.3: EURange is mandatory for AnalogItemType
    eu_range =
      Keyword.get(opts, :eu_range) ||
        raise ArgumentError, "eu_range is mandatory for AnalogItemType per Part 8, §5.3.2.3"

    var_opts = [
      value: Keyword.get(opts, :value),
      data_type: Keyword.get(opts, :data_type, @double_type),
      access_level: Keyword.get(opts, :access_level, 3),
      display_name: Keyword.get(opts, :display_name),
      description: Keyword.get(opts, :description)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)
    AddressSpace.add_reference(as, node_id, @has_type_definition, @analog_item_type)

    # EURange property (mandatory for AnalogItemType)
    add_property(as, node_id, "EURange", eu_range, data_type: @range_type)

    # InstrumentRange property (optional)
    if instrument_range = Keyword.get(opts, :instrument_range) do
      add_property(as, node_id, "InstrumentRange", instrument_range, data_type: @range_type)
    end

    # EngineeringUnits property (optional)
    if engineering_units = Keyword.get(opts, :engineering_units) do
      add_property(as, node_id, "EngineeringUnits", engineering_units, data_type: @eu_info_type)
    end

    as
  end

  @doc """
  Create a TwoStateDiscreteType variable.

  Options:
  - `:value` — boolean value
  - `:false_state` — LocalizedText for false state
  - `:true_state` — LocalizedText for true state
  """
  def add_two_state_discrete(as, node_id, browse_name, opts) do
    false_state = Keyword.fetch!(opts, :false_state)
    true_state = Keyword.fetch!(opts, :true_state)

    validate_localized_text!(false_state, "false_state")
    validate_localized_text!(true_state, "true_state")

    var_opts = [
      value: Keyword.get(opts, :value, false),
      data_type: %NodeId{namespace: 0, type: :numeric, value: 1},
      access_level: Keyword.get(opts, :access_level, 3)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)
    AddressSpace.add_reference(as, node_id, @has_type_definition, @two_state_discrete_type)

    add_property(as, node_id, "FalseState", false_state, data_type: @localized_text_type)
    add_property(as, node_id, "TrueState", true_state, data_type: @localized_text_type)

    as
  end

  @doc """
  Create a MultiStateDiscreteType variable.

  Options:
  - `:value` — integer index into enum_strings
  - `:enum_strings` — list of LocalizedText values
  """
  def add_multi_state_discrete(as, node_id, browse_name, opts) do
    var_opts = [
      value: Keyword.get(opts, :value, 0),
      data_type: %NodeId{namespace: 0, type: :numeric, value: 28},
      access_level: Keyword.get(opts, :access_level, 3)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)
    AddressSpace.add_reference(as, node_id, @has_type_definition, @multi_state_discrete_type)

    add_property(as, node_id, "EnumStrings", Keyword.fetch!(opts, :enum_strings),
      data_type: @localized_text_type,
      value_rank: 1
    )

    as
  end

  @doc """
  Create a MultiStateValueDiscreteType variable.

  Options:
  - `:value` — integer value
  - `:enum_values` — list of `%{value: integer, display_name: localized_text, description: localized_text}`
  """
  def add_multi_state_value_discrete(as, node_id, browse_name, opts) do
    var_opts = [
      value: Keyword.get(opts, :value, 0),
      data_type: @int32_type,
      access_level: Keyword.get(opts, :access_level, 3)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)

    AddressSpace.add_reference(
      as,
      node_id,
      @has_type_definition,
      @multi_state_value_discrete_type
    )

    enum_values = Keyword.fetch!(opts, :enum_values)
    add_property(as, node_id, "EnumValues", enum_values, value_rank: 1)

    # ValueAsText — current value as localized text
    current = Keyword.get(opts, :value, 0)

    text =
      case Enum.find(enum_values, &(&1.value == current || &1[:value] == current)) do
        %{display_name: dn} -> dn
        _ -> {nil, ""}
      end

    add_property(as, node_id, "ValueAsText", text, data_type: @localized_text_type)

    as
  end

  @doc """
  Create an ArrayItemType variable for spectrum/matrix data.

  Options:
  - `:value` — array value
  - `:value_rank` — dimensionality (1 = array, 2 = matrix, etc.)
  - `:eu_range` — `%Range{}` (optional)
  - `:instrument_range` — `%Range{}` (optional)
  - `:engineering_units` — `%EUInformation{}` (optional)
  - `:title` — LocalizedText (optional)
  - `:axis_scale_type` — integer 0=Linear, 1=Log, 2=Ln (optional)
  """
  def add_array_item(as, node_id, browse_name, opts) do
    var_opts = [
      value: Keyword.get(opts, :value),
      data_type: Keyword.get(opts, :data_type, @double_type),
      value_rank: Keyword.get(opts, :value_rank, 1),
      access_level: Keyword.get(opts, :access_level, 3)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)
    AddressSpace.add_reference(as, node_id, @has_type_definition, @array_item_type)

    if eu_range = Keyword.get(opts, :eu_range) do
      add_property(as, node_id, "EURange", eu_range, data_type: @range_type)
    end

    if instrument_range = Keyword.get(opts, :instrument_range) do
      add_property(as, node_id, "InstrumentRange", instrument_range, data_type: @range_type)
    end

    if engineering_units = Keyword.get(opts, :engineering_units) do
      add_property(as, node_id, "EngineeringUnits", engineering_units, data_type: @eu_info_type)
    end

    if title = Keyword.get(opts, :title) do
      add_property(as, node_id, "Title", title, data_type: @localized_text_type)
    end

    if axis_scale = Keyword.get(opts, :axis_scale_type) do
      add_property(as, node_id, "AxisScaleType", axis_scale, data_type: @int32_type)
    end

    as
  end

  @doc """
  Create a DataItemType variable with Definition and ValuePrecision properties.

  Options:
  - `:value` — initial value
  - `:definition` — string describing how the value is derived
  - `:value_precision` — float precision of the value
  """
  def add_data_item(as, node_id, browse_name, opts) do
    var_opts = [
      value: Keyword.get(opts, :value),
      data_type: Keyword.get(opts, :data_type, @double_type),
      access_level: Keyword.get(opts, :access_level, 3)
    ]

    node = Node.variable(node_id, browse_name, var_opts)
    AddressSpace.add_node(as, node)
    AddressSpace.add_reference(as, node_id, @has_type_definition, @data_item_type)

    if definition = Keyword.get(opts, :definition) do
      add_property(as, node_id, "Definition", definition, data_type: @string_type)
    end

    if value_precision = Keyword.get(opts, :value_precision) do
      add_property(as, node_id, "ValuePrecision", value_precision, data_type: @double_type)
    end

    as
  end

  @doc """
  Update the ValueAsText property of a MultiStateValueDiscreteType variable
  when its value changes. Per Part 8, §5.3.3.4: ValueAsText must reflect
  the current value's display name from the EnumValues array.
  """
  def update_value_as_text(as, parent_id, new_value, enum_values) do
    text =
      case Enum.find(enum_values, &(&1.value == new_value || &1[:value] == new_value)) do
        %{display_name: dn} -> dn
        _ -> {nil, ""}
      end

    # Find the ValueAsText property node and update it
    prop_id = property_node_id(parent_id, "ValueAsText")

    case AddressSpace.get_node(as, prop_id) do
      {:ok, node} ->
        updated_attrs = Map.put(node.attrs, :value, text)
        AddressSpace.update_node(as, %{node | attrs: updated_attrs})
        :ok

      {:error, _} ->
        {:error, :value_as_text_not_found}
    end
  end

  defp validate_localized_text!({_locale, text}, _field) when is_binary(text) or is_nil(text), do: :ok

  defp validate_localized_text!(value, field) do
    raise ArgumentError,
          "#{field} must be a LocalizedText tuple {locale, text}, got: #{inspect(value)}"
  end

  # --- Internal helpers ---

  defp add_property(as, parent_id, name, value, opts) do
    # Generate a property NodeId by hashing parent + name for deterministic IDs
    prop_id = property_node_id(parent_id, name)

    prop_opts = [
      value: value,
      data_type: Keyword.get(opts, :data_type),
      value_rank: Keyword.get(opts, :value_rank, -1),
      access_level: 1
    ]

    prop_node = Node.variable(prop_id, {0, name}, prop_opts)
    AddressSpace.add_node(as, prop_node)
    AddressSpace.add_reference(as, parent_id, @has_property, prop_id)

    as
  end

  defp property_node_id(%NodeId{namespace: ns, value: parent_val}, name) do
    # Use a deterministic hash so property IDs are stable
    hash = :erlang.phash2({ns, parent_val, name}, 0xFFFFFF)
    %NodeId{namespace: ns, type: :numeric, value: 1_000_000 + hash}
  end
end
