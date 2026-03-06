defmodule ExOpcua.DataAccessTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.DataAccess
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  # Well-known NodeIds
  @has_property %NodeId{namespace: 0, type: :numeric, value: 46}
  @has_type_definition %NodeId{namespace: 0, type: :numeric, value: 40}

  setup do
    as = AddressSpace.new()
    %{as: as}
  end

  defp find_property_node(as, parent_id, prop_name) do
    {:ok, refs} =
      AddressSpace.browse(as, parent_id, direction: :forward, reference_type: @has_property)

    ref =
      Enum.find(refs, fn ref ->
        {:ok, n} = AddressSpace.get_node(as, ref.target_id)
        n.browse_name == {0, prop_name}
      end)

    {:ok, node} = AddressSpace.get_node(as, ref.target_id)
    node
  end

  describe "AnalogItemType" do
    test "creates analog variable with EURange", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 100}

      DataAccess.add_analog_item(as, node_id, {1, "Temperature"},
        value: 25.0,
        eu_range: %G.Range{low: -40.0, high: 120.0}
      )

      # Main variable node exists
      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.node_class == :variable
      assert node.attrs.value == 25.0

      # EURange property exists as child
      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      eu_range_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "EURange"}
        end)

      assert eu_range_ref != nil

      {:ok, eu_range_node} = AddressSpace.get_node(as, eu_range_ref.target_id)
      assert %G.Range{low: -40.0, high: 120.0} = eu_range_node.attrs.value
    end

    test "creates analog variable with engineering units", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 101}

      DataAccess.add_analog_item(as, node_id, {1, "Pressure"},
        value: 101.3,
        eu_range: %G.Range{low: 0.0, high: 200.0},
        engineering_units: %G.EUInformation{
          namespace_uri: "http://www.opcfoundation.org/UA/units/un/cefact",
          unit_id: 4_932_940,
          display_name: {nil, "kPa"},
          description: {nil, "kilopascal"}
        }
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      eu_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "EngineeringUnits"}
        end)

      assert eu_ref != nil

      {:ok, eu_node} = AddressSpace.get_node(as, eu_ref.target_id)
      assert %G.EUInformation{display_name: {nil, "kPa"}} = eu_node.attrs.value
    end

    test "creates analog variable with instrument range", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 102}

      DataAccess.add_analog_item(as, node_id, {1, "Level"},
        value: 50.0,
        eu_range: %G.Range{low: 0.0, high: 100.0},
        instrument_range: %G.Range{low: -5.0, high: 105.0}
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      ir_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "InstrumentRange"}
        end)

      assert ir_ref != nil

      {:ok, ir_node} = AddressSpace.get_node(as, ir_ref.target_id)
      assert %G.Range{low: -5.0, high: 105.0} = ir_node.attrs.value
    end

    test "sets HasTypeDefinition to AnalogItemType", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 103}

      DataAccess.add_analog_item(as, node_id, {1, "Temp"},
        value: 0.0,
        eu_range: %G.Range{low: 0.0, high: 100.0}
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id,
          direction: :forward,
          reference_type: @has_type_definition
        )

      assert length(refs) == 1
      # AnalogItemType = i=2368
      assert hd(refs).target_id == %NodeId{namespace: 0, type: :numeric, value: 2368}
    end
  end

  describe "DA1: AnalogItemType EURange mandatory" do
    test "add_analog_item raises when eu_range is not provided", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 150}

      assert_raise ArgumentError, ~r/eu_range is mandatory/, fn ->
        DataAccess.add_analog_item(as, node_id, {1, "NoRange"}, value: 25.0)
      end
    end
  end

  describe "DiscreteItemType" do
    test "creates TwoStateDiscrete variable", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 200}

      DataAccess.add_two_state_discrete(as, node_id, {1, "Valve"},
        value: false,
        false_state: {nil, "Closed"},
        true_state: {nil, "Open"}
      )

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.attrs.value == false

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      false_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "FalseState"}
        end)

      assert false_ref != nil
      {:ok, false_node} = AddressSpace.get_node(as, false_ref.target_id)
      assert false_node.attrs.value == {nil, "Closed"}

      true_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "TrueState"}
        end)

      assert true_ref != nil
      {:ok, true_node} = AddressSpace.get_node(as, true_ref.target_id)
      assert true_node.attrs.value == {nil, "Open"}
    end

    test "sets HasTypeDefinition to TwoStateDiscreteType", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 201}

      DataAccess.add_two_state_discrete(as, node_id, {1, "Switch"},
        value: true,
        false_state: {nil, "Off"},
        true_state: {nil, "On"}
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id,
          direction: :forward,
          reference_type: @has_type_definition
        )

      # TwoStateDiscreteType = i=2373
      assert hd(refs).target_id == %NodeId{namespace: 0, type: :numeric, value: 2373}
    end

    test "creates MultiStateDiscrete variable", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 210}

      DataAccess.add_multi_state_discrete(as, node_id, {1, "Speed"},
        value: 1,
        enum_strings: [{nil, "Low"}, {nil, "Medium"}, {nil, "High"}]
      )

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.attrs.value == 1

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      enum_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "EnumStrings"}
        end)

      assert enum_ref != nil
      {:ok, enum_node} = AddressSpace.get_node(as, enum_ref.target_id)
      assert enum_node.attrs.value == [{nil, "Low"}, {nil, "Medium"}, {nil, "High"}]
    end

    test "creates MultiStateValueDiscrete variable", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 220}

      enum_values = [
        %{value: 0, display_name: {nil, "Idle"}, description: {nil, "System idle"}},
        %{value: 1, display_name: {nil, "Running"}, description: {nil, "System running"}},
        %{value: 2, display_name: {nil, "Error"}, description: {nil, "System error"}}
      ]

      DataAccess.add_multi_state_value_discrete(as, node_id, {1, "SystemState"},
        value: 0,
        enum_values: enum_values
      )

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.attrs.value == 0

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      ev_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "EnumValues"}
        end)

      assert ev_ref != nil

      vat_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "ValueAsText"}
        end)

      assert vat_ref != nil
    end
  end

  describe "DA2: MultiStateValueDiscreteType ValueAsText update" do
    test "update_value_as_text updates ValueAsText when value changes", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 230}

      enum_values = [
        %{value: 0, display_name: {nil, "Idle"}, description: {nil, "System idle"}},
        %{value: 1, display_name: {nil, "Running"}, description: {nil, "System running"}},
        %{value: 2, display_name: {nil, "Error"}, description: {nil, "System error"}}
      ]

      DataAccess.add_multi_state_value_discrete(as, node_id, {1, "SystemState"},
        value: 0,
        enum_values: enum_values
      )

      # Initially ValueAsText should be "Idle"
      vat_node = find_property_node(as, node_id, "ValueAsText")
      assert vat_node.attrs.value == {nil, "Idle"}

      # Update the value to 2 (Error)
      DataAccess.update_value_as_text(as, node_id, 2, enum_values)

      # ValueAsText should now be "Error"
      vat_node = find_property_node(as, node_id, "ValueAsText")
      assert vat_node.attrs.value == {nil, "Error"}
    end
  end

  describe "DA3: TrueState/FalseState type validation" do
    test "add_two_state_discrete raises if false_state is not LocalizedText", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 240}

      assert_raise ArgumentError, ~r/must be a LocalizedText/, fn ->
        DataAccess.add_two_state_discrete(as, node_id, {1, "BadValve"},
          value: false,
          false_state: "plain string",
          true_state: {nil, "Open"}
        )
      end
    end

    test "add_two_state_discrete raises if true_state is not LocalizedText", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 241}

      assert_raise ArgumentError, ~r/must be a LocalizedText/, fn ->
        DataAccess.add_two_state_discrete(as, node_id, {1, "BadValve2"},
          value: false,
          false_state: {nil, "Closed"},
          true_state: "plain string"
        )
      end
    end
  end

  describe "ArrayItemType" do
    test "creates array item with axis definitions", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 300}

      DataAccess.add_array_item(as, node_id, {1, "Spectrum"},
        value: [1.0, 2.0, 3.0, 4.0],
        value_rank: 1,
        eu_range: %G.Range{low: 0.0, high: 100.0},
        engineering_units: %G.EUInformation{
          namespace_uri: "",
          unit_id: 0,
          display_name: {nil, "dB"},
          description: {nil, "decibels"}
        },
        title: {nil, "Signal Spectrum"},
        axis_scale_type: 0
      )

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.attrs.value == [1.0, 2.0, 3.0, 4.0]
      assert node.attrs.value_rank == 1

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      # Check properties exist
      prop_names =
        Enum.map(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name
        end)

      assert {0, "EURange"} in prop_names
      assert {0, "EngineeringUnits"} in prop_names
      assert {0, "Title"} in prop_names
      assert {0, "AxisScaleType"} in prop_names
    end

    test "sets HasTypeDefinition to ArrayItemType", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 301}

      DataAccess.add_array_item(as, node_id, {1, "Data"},
        value: [0.0],
        value_rank: 1
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id,
          direction: :forward,
          reference_type: @has_type_definition
        )

      # ArrayItemType = i=12021
      assert hd(refs).target_id == %NodeId{namespace: 0, type: :numeric, value: 12_021}
    end
  end

  describe "DataItem properties" do
    test "creates variable with definition and value precision", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 400}

      DataAccess.add_data_item(as, node_id, {1, "Measurement"},
        value: 3.14159,
        definition: "Average of 10 samples",
        value_precision: 0.001
      )

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.attrs.value == 3.14159

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      def_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "Definition"}
        end)

      assert def_ref != nil
      {:ok, def_node} = AddressSpace.get_node(as, def_ref.target_id)
      assert def_node.attrs.value == "Average of 10 samples"

      prec_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "ValuePrecision"}
        end)

      assert prec_ref != nil
      {:ok, prec_node} = AddressSpace.get_node(as, prec_ref.target_id)
      assert prec_node.attrs.value == 0.001
    end
  end

  describe "Engineering units" do
    test "common UNECE codes are available" do
      celsius = DataAccess.EngineeringUnits.celsius()
      assert %G.EUInformation{} = celsius
      assert celsius.display_name == {nil, "°C"}
      assert celsius.unit_id == 4_408_652

      percent = DataAccess.EngineeringUnits.percent()
      assert %G.EUInformation{} = percent
      assert percent.display_name == {nil, "%"}

      pascal = DataAccess.EngineeringUnits.pascal()
      assert %G.EUInformation{} = pascal
    end

    test "can create custom engineering unit" do
      custom = DataAccess.EngineeringUnits.custom("widgets/s", "Widgets per second")
      assert %G.EUInformation{} = custom
      assert custom.display_name == {nil, "widgets/s"}
      assert custom.description == {nil, "Widgets per second"}
      assert custom.unit_id == 0
    end

    test "analog item with UNECE unit helper", %{as: as} do
      node_id = %NodeId{namespace: 1, type: :numeric, value: 500}

      DataAccess.add_analog_item(as, node_id, {1, "RoomTemp"},
        value: 22.5,
        eu_range: %G.Range{low: -20.0, high: 60.0},
        engineering_units: DataAccess.EngineeringUnits.celsius()
      )

      {:ok, refs} =
        AddressSpace.browse(as, node_id, direction: :forward, reference_type: @has_property)

      eu_ref =
        Enum.find(refs, fn ref ->
          {:ok, n} = AddressSpace.get_node(as, ref.target_id)
          n.browse_name == {0, "EngineeringUnits"}
        end)

      {:ok, eu_node} = AddressSpace.get_node(as, eu_ref.target_id)
      assert eu_node.attrs.value.unit_id == 4_408_652
    end
  end
end
