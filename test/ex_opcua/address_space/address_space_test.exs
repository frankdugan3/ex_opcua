defmodule ExOpcua.AddressSpaceTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Types.NodeId

  setup do
    as = AddressSpace.new()
    %{as: as}
  end

  describe "node CRUD" do
    test "add and get a node", %{as: as} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      node = Node.object(node_id, {0, "Objects"})
      AddressSpace.add_node(as, node)

      assert {:ok, ^node} = AddressSpace.get_node(as, node_id)
    end

    test "get nonexistent node returns error", %{as: as} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 99_999}
      assert {:error, :node_not_found} = AddressSpace.get_node(as, node_id)
    end

    test "node_exists?", %{as: as} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      refute AddressSpace.node_exists?(as, node_id)

      AddressSpace.add_node(as, Node.object(node_id, {0, "Objects"}))
      assert AddressSpace.node_exists?(as, node_id)
    end

    test "remove_node", %{as: as} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      AddressSpace.add_node(as, Node.object(node_id, {0, "Objects"}))
      AddressSpace.remove_node(as, node_id)

      refute AddressSpace.node_exists?(as, node_id)
    end

    test "update_node replaces existing", %{as: as} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      node1 = Node.object(node_id, {0, "Objects"}, display_name: "Old")
      node2 = Node.object(node_id, {0, "Objects"}, display_name: "New")

      AddressSpace.add_node(as, node1)
      AddressSpace.update_node(as, node2)

      {:ok, node} = AddressSpace.get_node(as, node_id)
      assert node.display_name == {nil, "New"}
    end

    test "node_count", %{as: as} do
      assert AddressSpace.node_count(as) == 0

      AddressSpace.add_node(
        as,
        Node.object(%NodeId{namespace: 0, type: :numeric, value: 1}, {0, "A"})
      )

      AddressSpace.add_node(
        as,
        Node.object(%NodeId{namespace: 0, type: :numeric, value: 2}, {0, "B"})
      )

      assert AddressSpace.node_count(as) == 2
    end
  end

  describe "node classes" do
    test "all 8 node classes can be created", %{as: as} do
      nid = fn v -> %NodeId{namespace: 0, type: :numeric, value: v} end

      nodes = [
        Node.object(nid.(1), {0, "Obj"}),
        Node.variable(nid.(2), {0, "Var"}, data_type: nid.(6)),
        Node.method(nid.(3), {0, "Meth"}),
        Node.object_type(nid.(4), {0, "ObjType"}, is_abstract: true),
        Node.variable_type(nid.(5), {0, "VarType"}),
        Node.reference_type(nid.(6), {0, "RefType"}, symmetric: true, inverse_name: "InverseRef"),
        Node.data_type(nid.(7), {0, "DataType"}, is_abstract: false),
        Node.view(nid.(8), {0, "View"}, contains_no_loops: true)
      ]

      for node <- nodes do
        AddressSpace.add_node(as, node)
      end

      assert AddressSpace.node_count(as) == 8

      {:ok, ref_type} = AddressSpace.get_node(as, nid.(6))
      assert ref_type.node_class == :reference_type
      assert ref_type.attrs.symmetric == true
      assert ref_type.attrs.inverse_name == "InverseRef"

      {:ok, var} = AddressSpace.get_node(as, nid.(2))
      assert var.node_class == :variable
      assert var.attrs.data_type == nid.(6)
    end
  end

  describe "references" do
    setup %{as: as} do
      root = %NodeId{namespace: 0, type: :numeric, value: 84}
      objects = %NodeId{namespace: 0, type: :numeric, value: 85}
      types = %NodeId{namespace: 0, type: :numeric, value: 86}
      organizes = %NodeId{namespace: 0, type: :numeric, value: 35}

      AddressSpace.add_node(as, Node.object(root, {0, "Root"}))
      AddressSpace.add_node(as, Node.object(objects, {0, "Objects"}))
      AddressSpace.add_node(as, Node.object(types, {0, "Types"}))

      AddressSpace.add_reference(as, root, organizes, objects)
      AddressSpace.add_reference(as, root, organizes, types)

      %{as: as, root: root, objects: objects, types: types, organizes: organizes}
    end

    test "browse forward references", ctx do
      {:ok, refs} = AddressSpace.browse(ctx.as, ctx.root, direction: :forward)
      assert length(refs) == 2
      assert Enum.all?(refs, & &1.is_forward)

      target_ids = Enum.map(refs, & &1.target_id)
      assert ctx.objects in target_ids
      assert ctx.types in target_ids
    end

    test "browse inverse references", ctx do
      {:ok, refs} = AddressSpace.browse(ctx.as, ctx.objects, direction: :inverse)
      assert length(refs) == 1
      [ref] = refs
      refute ref.is_forward
      assert ref.target_id == ctx.root
    end

    test "browse both directions", ctx do
      {:ok, refs} = AddressSpace.browse(ctx.as, ctx.objects, direction: :both)
      assert length(refs) == 1
      # Objects has 1 inverse ref (from Root)
    end

    test "browse with reference type filter", ctx do
      # Add a different reference type
      has_component = %NodeId{namespace: 0, type: :numeric, value: 47}
      child = %NodeId{namespace: 0, type: :numeric, value: 1000}
      AddressSpace.add_node(ctx.as, Node.object(child, {0, "Child"}))
      AddressSpace.add_reference(ctx.as, ctx.root, has_component, child)

      # Browse only Organizes
      {:ok, refs} =
        AddressSpace.browse(ctx.as, ctx.root,
          direction: :forward,
          reference_type: ctx.organizes,
          include_subtypes: false
        )

      assert length(refs) == 2
      refute Enum.any?(refs, &(&1.target_id == child))

      # Browse all forward
      {:ok, all_refs} = AddressSpace.browse(ctx.as, ctx.root, direction: :forward)
      assert length(all_refs) == 3
    end

    test "remove_reference", ctx do
      AddressSpace.remove_reference(ctx.as, ctx.root, ctx.organizes, ctx.objects)

      {:ok, refs} = AddressSpace.browse(ctx.as, ctx.root, direction: :forward)
      assert length(refs) == 1
      assert hd(refs).target_id == ctx.types

      # Inverse should also be gone
      {:ok, inv} = AddressSpace.browse(ctx.as, ctx.objects, direction: :inverse)
      assert Enum.empty?(inv)
    end

    test "remove_node removes its references", ctx do
      AddressSpace.remove_node(ctx.as, ctx.objects)

      {:ok, refs} = AddressSpace.browse(ctx.as, ctx.root, direction: :forward)
      assert length(refs) == 1
      assert hd(refs).target_id == ctx.types
    end

    test "reference_count", ctx do
      assert AddressSpace.reference_count(ctx.as) == 2
    end
  end

  describe "namespace management" do
    test "default namespace is OPC UA", %{as: as} do
      assert AddressSpace.namespaces(as) == ["http://opcfoundation.org/UA/"]
    end

    test "add_namespace", %{as: as} do
      {1, as} = AddressSpace.add_namespace(as, "http://example.com/")

      assert AddressSpace.namespaces(as) == [
               "http://opcfoundation.org/UA/",
               "http://example.com/"
             ]
    end

    test "add_namespace returns existing index for duplicate", %{as: as} do
      {1, as} = AddressSpace.add_namespace(as, "http://example.com/")
      {1, _as} = AddressSpace.add_namespace(as, "http://example.com/")
    end

    test "namespace_index", %{as: as} do
      assert AddressSpace.namespace_index(as, "http://opcfoundation.org/UA/") == 0
      assert AddressSpace.namespace_index(as, "http://unknown/") == nil
    end
  end
end
