defmodule ExOpcua.Server.Services.NodeManagement do
  @moduledoc """
  Server-side Node Management service handlers:
  AddNodes, AddReferences, DeleteNodes, DeleteReferences.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node

  @good 0
  @bad_node_id_unknown 0x80340000
  @bad_node_id_exists 0x805E0000
  @bad_parent_node_id_invalid 0x805B0000

  # These are not yet routed through the dispatcher since they don't have
  # standard encoding IDs in our service map. They can be called directly
  # for programmatic server use.

  def add_nodes(node_items, context) do
    as = context.address_space

    Enum.map(node_items, fn item -> add_single_node(as, item) end)
  end

  def add_references(ref_items, context) do
    as = context.address_space

    Enum.map(ref_items, fn item ->
      source_id = item.source_node_id
      ref_type_id = item.reference_type_id
      target_id = item.target_node_id
      is_forward = Map.get(item, :is_forward, true)

      if is_forward do
        AddressSpace.add_reference(as, source_id, ref_type_id, target_id)
      else
        AddressSpace.add_reference(as, target_id, ref_type_id, source_id)
      end

      @good
    end)
  end

  def delete_nodes(node_items, context) do
    as = context.address_space

    Enum.map(node_items, fn item ->
      node_id = item.node_id

      case AddressSpace.get_node(as, node_id) do
        {:ok, _node} ->
          AddressSpace.remove_node(as, node_id)
          @good

        {:error, :node_not_found} ->
          @bad_node_id_unknown
      end
    end)
  end

  def delete_references(ref_items, context) do
    as = context.address_space

    Enum.map(ref_items, fn item ->
      AddressSpace.remove_reference(
        as,
        item.source_node_id,
        item.reference_type_id,
        item.target_node_id
      )

      @good
    end)
  end

  defp add_single_node(as, item) do
    node_id = item.requested_new_node_id
    parent_id = item.parent_node_id

    cond do
      AddressSpace.node_exists?(as, node_id) ->
        %{status_code: @bad_node_id_exists, added_node_id: node_id}

      parent_id && not AddressSpace.node_exists?(as, parent_id) ->
        %{status_code: @bad_parent_node_id_invalid, added_node_id: node_id}

      true ->
        insert_node(as, item, node_id, parent_id)
    end
  end

  defp insert_node(as, item, node_id, parent_id) do
    node = build_node(item.node_class, node_id, item.browse_name)
    AddressSpace.add_node(as, node)

    if parent_id && item.reference_type_id do
      AddressSpace.add_reference(as, parent_id, item.reference_type_id, node_id)
    end

    %{status_code: @good, added_node_id: node_id}
  end

  defp build_node(1, id, bn), do: Node.object(id, bn)
  defp build_node(2, id, bn), do: Node.variable(id, bn)
  defp build_node(4, id, bn), do: Node.method(id, bn)
  defp build_node(8, id, bn), do: Node.object_type(id, bn)
  defp build_node(16, id, bn), do: Node.variable_type(id, bn)
  defp build_node(32, id, bn), do: Node.reference_type(id, bn)
  defp build_node(64, id, bn), do: Node.data_type(id, bn)
  defp build_node(128, id, bn), do: Node.view(id, bn)
  defp build_node(:object, id, bn), do: Node.object(id, bn)
  defp build_node(:variable, id, bn), do: Node.variable(id, bn)
  defp build_node(:method, id, bn), do: Node.method(id, bn)
  defp build_node(_, id, bn), do: Node.object(id, bn)
end
