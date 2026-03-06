defmodule ExOpcua.Server.Services.View do
  @moduledoc """
  Server-side View service handlers: Browse, BrowseNext,
  TranslateBrowsePathsToNodeIds, RegisterNodes, UnregisterNodes.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.{ExpandedNodeId, NodeId}
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.QualifiedName

  @good 0
  @bad_node_id_unknown 0x80340000
  @bad_view_id_unknown 0x80350000
  @bad_continuation_point_invalid 0x804A0000
  @bad_no_match 0x806F0000

  def browse(request, context) do
    as = context.address_space
    max_refs = request.requested_max_references_per_node || 0

    case validate_view(as, request.view) do
      :ok ->
        results =
          (request.nodes_to_browse || [])
          |> Enum.map(fn desc -> browse_node(as, desc, max_refs) end)

        %G.BrowseResponse{
          response_header: ServiceDispatcher.response_header(request),
          results: results,
          diagnostic_infos: nil
        }

      {:error, status} ->
        # Return error status for each node in the request
        results =
          (request.nodes_to_browse || [])
          |> Enum.map(fn _desc ->
            %G.BrowseResult{
              status_code: status,
              continuation_point: nil,
              references: nil
            }
          end)

        %G.BrowseResponse{
          response_header: ServiceDispatcher.response_header(request),
          results: results,
          diagnostic_infos: nil
        }
    end
  end

  def browse_next(request, _context) do
    release = request.release_continuation_points == true

    results =
      (request.continuation_points || [])
      |> Enum.map(fn cp -> process_continuation_point(cp, release) end)

    %G.BrowseNextResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  def translate_browse_paths(request, context) do
    as = context.address_space

    results =
      (request.browse_paths || [])
      |> Enum.map(fn path -> translate_path(as, path) end)

    %G.TranslateBrowsePathsToNodeIdsResponse{
      response_header: ServiceDispatcher.response_header(request),
      results: results,
      diagnostic_infos: nil
    }
  end

  def register_nodes(request, _context) do
    # Pass-through — no optimization needed for ETS
    %G.RegisterNodesResponse{
      response_header: ServiceDispatcher.response_header(request),
      registered_node_ids: request.nodes_to_register || []
    }
  end

  def unregister_nodes(request, _context) do
    %G.UnregisterNodesResponse{
      response_header: ServiceDispatcher.response_header(request)
    }
  end

  defp process_continuation_point(_cp, true) do
    %G.BrowseResult{
      status_code: @good,
      continuation_point: nil,
      references: nil
    }
  end

  defp process_continuation_point(cp, false) do
    case decode_continuation_point(cp) do
      {:ok, remaining_refs} ->
        %G.BrowseResult{
          status_code: @good,
          continuation_point: nil,
          references: remaining_refs
        }

      :error ->
        %G.BrowseResult{
          status_code: @bad_continuation_point_invalid,
          continuation_point: nil,
          references: nil
        }
    end
  end

  # --- Browse helpers ---

  defp browse_node(as, desc, max_refs) do
    node_id = desc.node_id

    case AddressSpace.get_node(as, node_id) do
      {:ok, _node} ->
        direction = browse_direction(desc.browse_direction)

        ref_type =
          if desc.reference_type_id && desc.reference_type_id.value != 0,
            do: desc.reference_type_id

        include_subtypes = desc.include_subtypes || false

        opts = [
          direction: direction,
          reference_type: ref_type,
          include_subtypes: include_subtypes
        ]

        {:ok, refs} = AddressSpace.browse(as, node_id, opts)

        # Apply node class mask filter
        refs = filter_by_class_mask(refs, desc.node_class_mask, as)

        # Convert to ReferenceDescription
        ref_descs =
          Enum.map(refs, fn ref -> to_reference_description(ref, as, desc.result_mask) end)

        # Per Part 4, §5.9.2: Apply requestedMaxReferencesPerNode (0 = no limit)
        if max_refs > 0 and length(ref_descs) > max_refs do
          {returned, remaining} = Enum.split(ref_descs, max_refs)
          cp = encode_continuation_point(remaining)

          %G.BrowseResult{
            status_code: @good,
            continuation_point: cp,
            references: returned
          }
        else
          %G.BrowseResult{
            status_code: @good,
            continuation_point: nil,
            references: ref_descs
          }
        end

      {:error, :node_not_found} ->
        %G.BrowseResult{
          status_code: @bad_node_id_unknown,
          continuation_point: nil,
          references: nil
        }
    end
  end

  defp browse_direction(0), do: :forward
  defp browse_direction(1), do: :inverse
  defp browse_direction(2), do: :both
  defp browse_direction(:forward), do: :forward
  defp browse_direction(:inverse), do: :inverse
  defp browse_direction(:both), do: :both
  defp browse_direction(_), do: :both

  defp filter_by_class_mask(refs, 0, _as), do: refs
  defp filter_by_class_mask(refs, nil, _as), do: refs

  defp filter_by_class_mask(refs, mask, as) do
    Enum.filter(refs, fn ref ->
      case AddressSpace.get_node(as, ref.target_id) do
        {:ok, node} ->
          class_bit = node_class_bit(node.node_class)
          Bitwise.band(mask, class_bit) != 0

        {:error, _} ->
          true
      end
    end)
  end

  # Part 4, §5.9.2, Table 10: ResultMask bits
  # Bit 0: ReferenceType (0x01)
  # Bit 1: IsForward (0x02)
  # Bit 2: BrowseName (0x04)
  # Bit 3: DisplayName (0x08)
  # Bit 4: NodeClass (0x10)
  # Bit 5: TypeDefinition (0x20)

  defp to_reference_description(ref, as, result_mask) do
    import Bitwise

    result_mask = result_mask || 63

    target_node =
      case AddressSpace.get_node(as, ref.target_id) do
        {:ok, node} -> node
        {:error, _} -> nil
      end

    %G.ReferenceDescription{
      reference_type_id: masked_ref_type(result_mask, ref),
      is_forward: masked_is_forward(result_mask, ref),
      node_id: to_expanded_node_id(ref.target_id),
      browse_name: masked_browse_name(result_mask, target_node),
      display_name: masked_display_name(result_mask, target_node),
      node_class: masked_node_class(result_mask, target_node),
      type_definition: masked_type_definition(result_mask, target_node, as, ref.target_id)
    }
  end

  defp masked_ref_type(mask, ref) do
    import Bitwise

    if band(mask, 0x01) == 0, do: %NodeId{}, else: ref.reference_type_id
  end

  defp masked_is_forward(mask, ref) do
    import Bitwise

    if band(mask, 0x02) == 0, do: true, else: ref.is_forward
  end

  defp masked_browse_name(mask, target_node) do
    import Bitwise

    if band(mask, 0x04) != 0 && target_node, do: target_node.browse_name, else: {0, ""}
  end

  defp masked_display_name(mask, target_node) do
    import Bitwise

    if band(mask, 0x08) != 0 && target_node,
      do: target_node.display_name || {nil, ""},
      else: {nil, ""}
  end

  defp masked_node_class(mask, target_node) do
    import Bitwise

    if band(mask, 0x10) != 0 && target_node, do: node_class_to_int(target_node.node_class), else: 0
  end

  defp masked_type_definition(mask, target_node, as, target_id) do
    import Bitwise

    type_def =
      if band(mask, 0x20) != 0 && target_node, do: get_type_definition(as, target_id)

    type_def || to_expanded_node_id(%NodeId{})
  end

  defp get_type_definition(as, node_id) do
    # HasTypeDefinition is i=40
    type_def_ref = %NodeId{namespace: 0, type: :numeric, value: 40}

    case AddressSpace.browse(as, node_id,
           direction: :forward,
           reference_type: type_def_ref,
           include_subtypes: false
         ) do
      {:ok, [ref | _]} -> to_expanded_node_id(ref.target_id)
      _ -> nil
    end
  end

  defp to_expanded_node_id(%NodeId{} = nid) do
    %ExpandedNodeId{node_id: nid, namespace_uri: nil, server_index: 0}
  end

  # --- Translate helpers ---

  defp translate_path(as, %{starting_node: start_node, relative_path: rel_path}) do
    elements = get_path_elements(rel_path)

    case walk_path(as, start_node, elements) do
      {:ok, target_id} ->
        %G.BrowsePathResult{
          status_code: @good,
          targets: [
            %G.BrowsePathTarget{
              target_id: to_expanded_node_id(target_id),
              remaining_path_index: 4_294_967_295
            }
          ]
        }

      {:error, status} ->
        %G.BrowsePathResult{
          status_code: status,
          targets: nil
        }
    end
  end

  defp get_path_elements(nil), do: []
  defp get_path_elements(%{elements: elements}) when is_list(elements), do: elements
  defp get_path_elements(_), do: []

  defp walk_path(_as, current, []), do: {:ok, current}

  defp walk_path(as, current, [element | rest]) do
    opts = walk_path_opts(element)

    with {:ok, refs} <- AddressSpace.browse(as, current, opts),
         {:ok, next_id} <- find_by_browse_name(refs, element.target_name, as) do
      walk_path(as, next_id, rest)
    else
      :error -> {:error, @bad_no_match}
      _ -> {:error, @bad_node_id_unknown}
    end
  end

  defp walk_path_opts(element) do
    direction = if element.is_inverse, do: :inverse, else: :forward
    include_subtypes = element.include_subtypes || false
    ref_type = element.reference_type_id

    [direction: direction, include_subtypes: include_subtypes] ++
      if(ref_type && ref_type.value != 0, do: [reference_type: ref_type], else: [])
  end

  defp find_by_browse_name(refs, target_name, as) do
    Enum.find_value(refs, :error, fn ref ->
      match_ref_browse_name(as, ref, target_name)
    end)
  end

  defp match_ref_browse_name(as, ref, target_name) do
    case AddressSpace.get_node(as, ref.target_id) do
      {:ok, node} ->
        if browse_name_matches?(node.browse_name, target_name), do: {:ok, ref.target_id}

      _ ->
        nil
    end
  end

  defp browse_name_matches?({ns, name}, {tns, tname}), do: ns == tns and name == tname

  defp browse_name_matches?({ns, name}, %QualifiedName{namespace_index: tns, name: tname}),
    do: ns == tns and name == tname

  defp browse_name_matches?({_ns, name}, name) when is_binary(name), do: true
  defp browse_name_matches?(_, _), do: false

  defp node_class_bit(:object), do: 1
  defp node_class_bit(:variable), do: 2
  defp node_class_bit(:method), do: 4
  defp node_class_bit(:object_type), do: 8
  defp node_class_bit(:variable_type), do: 16
  defp node_class_bit(:reference_type), do: 32
  defp node_class_bit(:data_type), do: 64
  defp node_class_bit(:view), do: 128

  defp node_class_to_int(:object), do: 1
  defp node_class_to_int(:variable), do: 2
  defp node_class_to_int(:method), do: 4
  defp node_class_to_int(:object_type), do: 8
  defp node_class_to_int(:variable_type), do: 16
  defp node_class_to_int(:reference_type), do: 32
  defp node_class_to_int(:data_type), do: 64
  defp node_class_to_int(:view), do: 128

  # --- Continuation point encoding ---
  # Self-contained: the CP binary contains the remaining references.
  # Prefixed with a magic byte to detect invalid/tampered CPs.
  @cp_magic 0xCB

  defp encode_continuation_point(remaining_refs) do
    <<@cp_magic, :erlang.term_to_binary(remaining_refs)::binary>>
  end

  defp decode_continuation_point(<<@cp_magic, data::binary>>) do
    {:ok, :erlang.binary_to_term(data, [:safe])}
  rescue
    _ -> :error
  end

  defp decode_continuation_point(_), do: :error

  # Part 4, §5.8.2: Validate ViewDescription
  defp validate_view(_as, nil), do: :ok

  defp validate_view(_as, %{view_id: nil}), do: :ok

  defp validate_view(_as, %{view_id: %NodeId{value: 0}}), do: :ok

  defp validate_view(as, %{view_id: %NodeId{} = view_id}) do
    case AddressSpace.get_node(as, view_id) do
      {:ok, node} ->
        if node.node_class == :view, do: :ok, else: {:error, @bad_view_id_unknown}

      {:error, _} ->
        {:error, @bad_view_id_unknown}
    end
  end

  defp validate_view(_as, _), do: :ok
end
