defmodule ExOpcua.AddressSpace.NodesetLoaderTest do
  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.NodesetLoader
  alias ExOpcua.Types.NodeId

  @nodeset_path "priv/schemas/Opc.Ua.NodeSet2.xml"

  describe "loading standard namespace" do
    setup do
      as = AddressSpace.new()
      {:ok, as} = NodesetLoader.load(as, @nodeset_path)
      %{as: as}
    end

    test "loads thousands of nodes", %{as: as} do
      count = AddressSpace.node_count(as)
      # The standard namespace has ~5400 nodes
      assert count > 5000
    end

    test "loads reference types", %{as: as} do
      # References (i=31) — root of all reference types
      {:ok, refs_node} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 31})

      assert refs_node.node_class == :reference_type
      assert refs_node.browse_name == {0, "References"}

      # Organizes (i=35)
      {:ok, organizes} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 35})

      assert organizes.node_class == :reference_type
      assert organizes.browse_name == {0, "Organizes"}

      # HasComponent (i=47)
      {:ok, has_component} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 47})

      assert has_component.node_class == :reference_type
      assert has_component.browse_name == {0, "HasComponent"}
    end

    test "loads well-known object types", %{as: as} do
      # BaseObjectType (i=58)
      {:ok, bot} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 58})
      assert bot.node_class == :object_type
      assert bot.browse_name == {0, "BaseObjectType"}

      # FolderType (i=61)
      {:ok, ft} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 61})
      assert ft.node_class == :object_type
      assert ft.browse_name == {0, "FolderType"}
    end

    test "loads Root node (i=84) and its children", %{as: as} do
      root = %NodeId{namespace: 0, type: :numeric, value: 84}
      {:ok, root_node} = AddressSpace.get_node(as, root)
      assert root_node.node_class == :object
      assert root_node.browse_name == {0, "Root"}

      # Root should have Organizes references to Objects(85), Types(86), Views(87)
      {:ok, refs} = AddressSpace.browse(as, root, direction: :forward)
      target_values = Enum.map(refs, & &1.target_id.value) |> MapSet.new()
      # Objects
      assert 85 in target_values
      # Types
      assert 86 in target_values
      # Views
      assert 87 in target_values
    end

    test "loads Objects folder (i=85)", %{as: as} do
      {:ok, objects} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 85})
      assert objects.node_class == :object
      assert objects.browse_name == {0, "Objects"}
    end

    test "loads Server object (i=2253)", %{as: as} do
      {:ok, server} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2253})

      assert server.node_class == :object
      assert server.browse_name == {0, "Server"}
    end

    test "loads data types", %{as: as} do
      # Boolean (i=1)
      {:ok, bool_dt} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 1})
      assert bool_dt.node_class == :data_type
      assert bool_dt.browse_name == {0, "Boolean"}
    end

    test "loads variables with data type", %{as: as} do
      # ServerStatus (i=2256) — a variable under Server
      {:ok, var} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2256})
      assert var.node_class == :variable
    end

    test "loads methods", %{as: as} do
      # There should be methods in the standard namespace
      methods = AddressSpace.all_nodes(as) |> Enum.filter(&(&1.node_class == :method))
      assert length(methods) > 100
    end

    test "loads references with correct counts", %{as: as} do
      ref_count = AddressSpace.reference_count(as)
      # Standard namespace has thousands of references
      assert ref_count > 5000
    end

    test "AS3: loads Description from XML", %{as: as} do
      # Default Binary (i=3062) has a <Description> in the NodeSet2.xml
      {:ok, node} = AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 3062})

      assert node.description != nil,
             "Nodes with <Description> in NodeSet2.xml must have description populated"

      assert node.description =~ "default binary encoding",
             "Description should contain the text from the XML"
    end

    test "AS5: NamespaceArray variable (i=2255) has value", %{as: as} do
      # NamespaceArray (i=2255) should contain the namespace table
      {:ok, ns_var} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2255})

      assert ns_var.node_class == :variable

      # The value should be populated with at least the default namespace URI
      assert ns_var.attrs.value != nil,
             "NamespaceArray (i=2255) must have its value populated with namespace URIs"

      assert is_list(ns_var.attrs.value),
             "NamespaceArray value must be a list of strings"

      assert "http://opcfoundation.org/UA/" in ns_var.attrs.value,
             "NamespaceArray must include the OPC UA default namespace"
    end

    test "AS2: loads Value elements from XML for variables", %{as: as} do
      # IsNamespaceSubset (i=15961) has <Value><Boolean>false</Boolean></Value>
      {:ok, bool_var} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 15_961})

      assert bool_var.node_class == :variable

      assert bool_var.attrs.value == false,
             "Boolean <Value> must be parsed from NodeSet2.xml"

      # NamespaceUri (i=15958) has <Value><String>http://opcfoundation.org/UA/</String></Value>
      {:ok, str_var} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 15_958})

      assert str_var.node_class == :variable

      assert str_var.attrs.value == "http://opcfoundation.org/UA/",
             "String <Value> must be parsed from NodeSet2.xml"

      # StateNumber (i=15816) has <Value><UInt32>1</UInt32></Value>
      {:ok, uint_var} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 15_816})

      assert uint_var.node_class == :variable

      assert uint_var.attrs.value == 1,
             "UInt32 <Value> must be parsed from NodeSet2.xml"
    end

    test "AS4: ServiceLevel (i=2267) has runtime value after populate_runtime_values", %{as: as} do
      # ServiceLevel (i=2267) should have nil value after NodeSet loading
      {:ok, sl_before} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2267})

      assert sl_before.node_class == :variable

      # After populating runtime values, ServiceLevel should have value 255 (fully operational)
      server_config = %{
        application_name: "Test Server",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840"
      }

      as = AddressSpace.populate_runtime_values(as, server_config)

      {:ok, sl_after} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2267})

      assert sl_after.attrs.value == 255,
             "ServiceLevel (i=2267) must be 255 (fully operational) after runtime population"
    end

    test "AS4: ServerState (i=2259) has running state after populate_runtime_values", %{as: as} do
      server_config = %{
        application_name: "Test Server",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840"
      }

      as = AddressSpace.populate_runtime_values(as, server_config)

      # ServerState (i=2259) is a sub-variable of ServerStatus
      {:ok, state_node} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2259})

      assert state_node.node_class == :variable
      # 0 = Running per Part 5
      assert state_node.attrs.value == 0,
             "ServerState must be 0 (Running) after runtime population"
    end

    test "AS4: StartTime (i=2257) has a DateTime value after populate_runtime_values", %{
      as: as
    } do
      server_config = %{
        application_name: "Test Server",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840"
      }

      as = AddressSpace.populate_runtime_values(as, server_config)

      {:ok, start_time} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2257})

      assert start_time.node_class == :variable

      assert %DateTime{} = start_time.attrs.value,
             "StartTime (i=2257) must be populated with the server start DateTime"
    end

    test "AS4: BuildInfo ProductUri (i=2262) has value from config", %{as: as} do
      server_config = %{
        application_name: "Test Server",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840"
      }

      as = AddressSpace.populate_runtime_values(as, server_config)

      {:ok, product_uri} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 2262})

      assert product_uri.node_class == :variable

      assert product_uri.attrs.value == "urn:test:product",
             "BuildInfo ProductUri (i=2262) must be populated from server config"
    end

    test "CG4: encoding ID map built from HasEncoding references", %{as: as} do
      # HasEncoding (i=38) references connect DataType nodes to their encoding nodes.
      # AddressSpace should provide a lookup from encoding NodeId -> DataType NodeId.
      encoding_map = AddressSpace.encoding_id_map(as)

      assert is_map(encoding_map), "encoding_id_map must return a map"
      assert map_size(encoding_map) > 50, "Standard namespace must have many encoding IDs"

      # Verify a known encoding: Argument (data type i=296, binary encoding i=298)
      arg_encoding_id = %NodeId{namespace: 0, type: :numeric, value: 298}
      arg_type_id = %NodeId{namespace: 0, type: :numeric, value: 296}

      assert Map.get(encoding_map, arg_encoding_id) == arg_type_id,
             "Encoding ID i=298 must map to DataType i=296 (Argument)"

      # Verify another: Range (data type i=884, binary encoding i=886)
      range_encoding_id = %NodeId{namespace: 0, type: :numeric, value: 886}
      range_type_id = %NodeId{namespace: 0, type: :numeric, value: 884}

      assert Map.get(encoding_map, range_encoding_id) == range_type_id,
             "Encoding ID i=886 must map to DataType i=884 (Range)"
    end

    test "AS8: ReferenceType InverseName loaded from XML", %{as: as} do
      # Organizes (i=35) has InverseName "OrganizedBy" in the NodeSet2.xml
      {:ok, organizes} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 35})

      assert organizes.node_class == :reference_type

      assert organizes.attrs.inverse_name != nil,
             "Organizes (i=35) must have InverseName loaded from XML"

      assert organizes.attrs.inverse_name == "OrganizedBy",
             "Organizes InverseName must be 'OrganizedBy'"

      # HasComponent (i=47) has InverseName "ComponentOf"
      {:ok, has_component} =
        AddressSpace.get_node(as, %NodeId{namespace: 0, type: :numeric, value: 47})

      assert has_component.attrs.inverse_name == "ComponentOf",
             "HasComponent InverseName must be 'ComponentOf'"
    end

    test "HasSubtype hierarchy is traversable", %{as: as} do
      # HierarchicalReferences (i=33) should have subtypes
      hier_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
      has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}

      {:ok, refs} =
        AddressSpace.browse(as, hier_refs,
          direction: :forward,
          reference_type: has_subtype,
          include_subtypes: false
        )

      subtypes = Enum.map(refs, & &1.target_id.value)
      # HasChild (i=34), HasEventSource (i=36), Organizes (i=35)
      assert 34 in subtypes
      assert 36 in subtypes
      assert 35 in subtypes
    end
  end
end
