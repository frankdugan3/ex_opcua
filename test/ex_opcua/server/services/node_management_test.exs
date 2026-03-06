defmodule ExOpcua.Server.Services.NodeManagementTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.Services.NodeManagement
  alias ExOpcua.Types.NodeId

  @parent_id %NodeId{namespace: 0, type: :numeric, value: 100}
  @organizes %NodeId{namespace: 0, type: :numeric, value: 35}

  setup do
    as = AddressSpace.new()
    AddressSpace.add_node(as, Node.object(@parent_id, {0, "Parent"}))

    context = %{address_space: as}

    %{as: as, context: context}
  end

  describe "add_nodes/2" do
    test "creates a new node", %{as: as, context: context} do
      new_id = %NodeId{namespace: 0, type: :numeric, value: 200}

      results =
        NodeManagement.add_nodes(
          [
            %{
              requested_new_node_id: new_id,
              parent_node_id: @parent_id,
              reference_type_id: @organizes,
              browse_name: {0, "NewNode"},
              node_class: :object
            }
          ],
          context
        )

      assert [%{status_code: 0, added_node_id: ^new_id}] = results
      assert AddressSpace.node_exists?(as, new_id)
    end

    test "rejects duplicate node_id", %{context: context} do
      results =
        NodeManagement.add_nodes(
          [
            %{
              requested_new_node_id: @parent_id,
              parent_node_id: nil,
              reference_type_id: nil,
              browse_name: {0, "Duplicate"},
              node_class: :object
            }
          ],
          context
        )

      assert [%{status_code: 0x805E0000}] = results
    end

    test "with parent creates reference", %{as: as, context: context} do
      new_id = %NodeId{namespace: 0, type: :numeric, value: 201}

      NodeManagement.add_nodes(
        [
          %{
            requested_new_node_id: new_id,
            parent_node_id: @parent_id,
            reference_type_id: @organizes,
            browse_name: {0, "NewNode"},
            node_class: :object
          }
        ],
        context
      )

      {:ok, refs} = AddressSpace.browse(as, @parent_id, direction: :forward)
      target_ids = Enum.map(refs, & &1.target_id)
      assert new_id in target_ids
    end
  end

  describe "add_references/2" do
    test "creates bidirectional references", %{as: as, context: context} do
      node_a = %NodeId{namespace: 0, type: :numeric, value: 300}
      node_b = %NodeId{namespace: 0, type: :numeric, value: 301}
      ref_type = %NodeId{namespace: 0, type: :numeric, value: 35}

      AddressSpace.add_node(as, Node.object(node_a, {0, "A"}))
      AddressSpace.add_node(as, Node.object(node_b, {0, "B"}))

      results =
        NodeManagement.add_references(
          [
            %{
              source_node_id: node_a,
              reference_type_id: ref_type,
              target_node_id: node_b,
              is_forward: true
            }
          ],
          context
        )

      assert results == [0]

      {:ok, forward_refs} = AddressSpace.browse(as, node_a, direction: :forward)
      assert Enum.any?(forward_refs, fn r -> r.target_id == node_b end)

      {:ok, inverse_refs} = AddressSpace.browse(as, node_b, direction: :inverse)
      assert Enum.any?(inverse_refs, fn r -> r.target_id == node_a end)
    end
  end

  describe "delete_nodes/2" do
    test "removes node", %{as: as, context: context} do
      node_id = %NodeId{namespace: 0, type: :numeric, value: 400}
      AddressSpace.add_node(as, Node.object(node_id, {0, "ToDelete"}))

      assert AddressSpace.node_exists?(as, node_id)

      results = NodeManagement.delete_nodes([%{node_id: node_id}], context)

      assert results == [0]
      refute AddressSpace.node_exists?(as, node_id)
    end

    test "for nonexistent returns Bad_NodeIdUnknown", %{context: context} do
      missing_id = %NodeId{namespace: 0, type: :numeric, value: 9999}

      results = NodeManagement.delete_nodes([%{node_id: missing_id}], context)

      assert results == [0x80340000]
    end
  end

  describe "delete_references/2" do
    test "removes reference", %{as: as, context: context} do
      node_a = %NodeId{namespace: 0, type: :numeric, value: 500}
      node_b = %NodeId{namespace: 0, type: :numeric, value: 501}
      ref_type = %NodeId{namespace: 0, type: :numeric, value: 35}

      AddressSpace.add_node(as, Node.object(node_a, {0, "A"}))
      AddressSpace.add_node(as, Node.object(node_b, {0, "B"}))
      AddressSpace.add_reference(as, node_a, ref_type, node_b)

      # Verify reference exists
      {:ok, refs_before} = AddressSpace.browse(as, node_a, direction: :forward)
      assert Enum.any?(refs_before, fn r -> r.target_id == node_b end)

      results =
        NodeManagement.delete_references(
          [%{source_node_id: node_a, reference_type_id: ref_type, target_node_id: node_b}],
          context
        )

      assert results == [0]

      {:ok, refs_after} = AddressSpace.browse(as, node_a, direction: :forward)
      refute Enum.any?(refs_after, fn r -> r.target_id == node_b end)
    end
  end
end
