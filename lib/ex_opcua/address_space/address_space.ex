defmodule ExOpcua.AddressSpace do
  @moduledoc """
  ETS-backed OPC UA Address Space.

  Stores nodes and references with bidirectional traversal support.
  Uses two ETS tables:
  - `:nodes` — maps NodeId -> Node struct
  - `:refs` — stores references as `{source_id, ref_type_id, target_id, is_forward}` tuples

  Thread-safe for concurrent reads; writes should be serialized.
  """

  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Types.NodeId

  defstruct [:nodes_table, :refs_table, namespaces: ["http://opcfoundation.org/UA/"]]

  @doc """
  Create a new address space with empty ETS tables.
  """
  def new(opts \\ []) do
    nodes = :ets.new(:as_nodes, [:set, :public, read_concurrency: true])
    refs = :ets.new(:as_refs, [:bag, :public, read_concurrency: true])

    %__MODULE__{
      nodes_table: nodes,
      refs_table: refs,
      namespaces: Keyword.get(opts, :namespaces, ["http://opcfoundation.org/UA/"])
    }
  end

  @doc "Add a node to the address space."
  def add_node(%__MODULE__{} = as, %Node{} = node) do
    key = node_key(node.node_id)
    :ets.insert(as.nodes_table, {key, node})
    as
  end

  @doc "Get a node by NodeId."
  def get_node(%__MODULE__{} = as, %NodeId{} = node_id) do
    key = node_key(node_id)

    case :ets.lookup(as.nodes_table, key) do
      [{^key, node}] -> {:ok, node}
      [] -> {:error, :node_not_found}
    end
  end

  @doc "Check if a node exists."
  def node_exists?(%__MODULE__{} = as, %NodeId{} = node_id) do
    :ets.member(as.nodes_table, node_key(node_id))
  end

  @doc "Remove a node and all its references."
  def remove_node(%__MODULE__{} = as, %NodeId{} = node_id) do
    key = node_key(node_id)
    :ets.delete(as.nodes_table, key)
    # Remove all references involving this node
    remove_references_for(as, node_id)
    as
  end

  @doc "Update a node in the address space."
  def update_node(%__MODULE__{} = as, %Node{} = node) do
    add_node(as, node)
  end

  @doc """
  Add a reference between two nodes.

  `ref_type_id` is the NodeId of the ReferenceType.
  The reverse reference is automatically stored for bidirectional traversal.
  """
  def add_reference(%__MODULE__{} = as, source_id, ref_type_id, target_id) do
    src_key = node_key(source_id)
    tgt_key = node_key(target_id)
    ref_key = node_key(ref_type_id)

    # Forward reference: source -> target
    :ets.insert(as.refs_table, {src_key, ref_key, tgt_key, true})
    # Inverse reference: target -> source
    :ets.insert(as.refs_table, {tgt_key, ref_key, src_key, false})

    as
  end

  @doc """
  Remove a specific reference.
  """
  def remove_reference(%__MODULE__{} = as, source_id, ref_type_id, target_id) do
    src_key = node_key(source_id)
    tgt_key = node_key(target_id)
    ref_key = node_key(ref_type_id)

    :ets.delete_object(as.refs_table, {src_key, ref_key, tgt_key, true})
    :ets.delete_object(as.refs_table, {tgt_key, ref_key, src_key, false})

    as
  end

  @doc """
  Browse references from a node.

  Options:
  - `:direction` — `:forward`, `:inverse`, or `:both` (default: `:both`)
  - `:reference_type` — filter by reference type NodeId (default: nil = all)
  - `:include_subtypes` — include subtypes of the reference type (default: true)
  """
  def browse(%__MODULE__{} = as, %NodeId{} = node_id, opts \\ []) do
    direction = Keyword.get(opts, :direction, :both)
    ref_type_filter = Keyword.get(opts, :reference_type)
    include_subtypes = Keyword.get(opts, :include_subtypes, true)

    key = node_key(node_id)
    all_refs = :ets.lookup(as.refs_table, key)

    refs =
      all_refs
      |> filter_direction(direction)
      |> filter_ref_type(ref_type_filter, include_subtypes, as)
      |> Enum.map(fn {_src, ref_type, target, is_forward} ->
        %{
          reference_type_id: key_to_node_id(ref_type),
          target_id: key_to_node_id(target),
          is_forward: is_forward
        }
      end)

    {:ok, refs}
  end

  @doc "Get the total node count."
  def node_count(%__MODULE__{} = as) do
    :ets.info(as.nodes_table, :size)
  end

  @doc "Get the total reference count (forward only, to avoid double-counting)."
  def reference_count(%__MODULE__{} = as) do
    :ets.select_count(as.refs_table, [{{:_, :_, :_, true}, [], [true]}])
  end

  @doc "Get or set the namespace table."
  def namespaces(%__MODULE__{} = as), do: as.namespaces

  def add_namespace(%__MODULE__{} = as, uri) do
    if uri in as.namespaces do
      {Enum.find_index(as.namespaces, &(&1 == uri)), as}
    else
      idx = length(as.namespaces)
      {idx, %{as | namespaces: as.namespaces ++ [uri]}}
    end
  end

  def namespace_index(%__MODULE__{} = as, uri) do
    Enum.find_index(as.namespaces, &(&1 == uri))
  end

  @doc """
  Build a mapping from binary encoding NodeIds to DataType NodeIds.

  Traverses all HasEncoding (i=38) references in the address space.
  The encoding node is the source and the data type is the target of
  an inverse HasEncoding reference (i.e., data_type -HasEncoding-> encoding_node).

  Returns `%{encoding_node_id => data_type_node_id}`.
  """
  def encoding_id_map(%__MODULE__{} = as) do
    # HasEncoding reference type: i=38
    has_encoding_key = {0, 38}

    # Scan all references for HasEncoding (forward: DataType -> EncodingNode)
    :ets.tab2list(as.refs_table)
    |> Enum.reduce(%{}, fn
      {src_key, ^has_encoding_key, tgt_key, true}, acc ->
        # Forward HasEncoding: src=DataType, tgt=EncodingNode
        encoding_id = key_to_node_id(tgt_key)
        type_id = key_to_node_id(src_key)
        Map.put(acc, encoding_id, type_id)

      _, acc ->
        acc
    end)
  end

  @doc "Get all nodes (for debugging/testing)."
  def all_nodes(%__MODULE__{} = as) do
    :ets.tab2list(as.nodes_table)
    |> Enum.map(fn {_key, node} -> node end)
  end

  @doc """
  Populate server runtime values (Part 5, §6.3.1, Table 9).

  Sets initial values for ServerStatus sub-variables, ServiceLevel, BuildInfo, etc.
  Should be called after loading NodeSet2.xml and before the server starts accepting connections.
  """
  def populate_runtime_values(%__MODULE__{} = as, server_config) do
    now = DateTime.utc_now()

    # ServiceLevel (i=2267): 255 = fully operational (Part 5, §6.3.7)
    as = set_variable_value(as, 2267, 255)

    # ServerStatus sub-variables
    # StartTime (i=2257)
    as = set_variable_value(as, 2257, now)

    # CurrentTime (i=2258)
    as = set_variable_value(as, 2258, now)

    # State (i=2259): 0 = Running (Part 5, §12.6)
    as = set_variable_value(as, 2259, 0)

    # BuildInfo sub-variables
    # ProductUri (i=2262)
    as = set_variable_value(as, 2262, Map.get(server_config, :product_uri, ""))

    # ManufacturerName (i=2263)
    as = set_variable_value(as, 2263, Map.get(server_config, :manufacturer_name, "ExOpcua"))

    # ProductName (i=2264)
    as = set_variable_value(as, 2264, Map.get(server_config, :application_name, "ExOpcua Server"))

    # SoftwareVersion (i=2265)
    as = set_variable_value(as, 2265, Map.get(server_config, :software_version, "0.1.0"))

    # BuildNumber (i=2266)
    as = set_variable_value(as, 2266, Map.get(server_config, :build_number, ""))

    # BuildDate (i=2261)
    as = set_variable_value(as, 2261, Map.get(server_config, :build_date, now))

    as
  end

  defp set_variable_value(as, numeric_id, value) do
    node_id = %NodeId{namespace: 0, type: :numeric, value: numeric_id}

    case get_node(as, node_id) do
      {:ok, node} ->
        updated_attrs = Map.put(node.attrs, :value, value)
        update_node(as, %{node | attrs: updated_attrs})

      {:error, _} ->
        as
    end
  end

  # --- Private ---

  defp node_key(%NodeId{namespace: ns, value: v}), do: {ns, v}
  defp node_key({ns, v}), do: {ns, v}
  defp node_key(nil), do: {0, 0}

  defp key_to_node_id({ns, v}) when is_integer(v), do: %NodeId{namespace: ns, type: :numeric, value: v}

  defp key_to_node_id({ns, v}) when is_binary(v), do: %NodeId{namespace: ns, type: :string, value: v}

  defp key_to_node_id({ns, v}), do: %NodeId{namespace: ns, type: :numeric, value: v}

  defp filter_direction(refs, :both), do: refs
  defp filter_direction(refs, :forward), do: Enum.filter(refs, fn {_, _, _, fwd} -> fwd end)
  defp filter_direction(refs, :inverse), do: Enum.filter(refs, fn {_, _, _, fwd} -> !fwd end)

  defp filter_ref_type(refs, nil, _include_subtypes, _as), do: refs

  defp filter_ref_type(refs, ref_type, false, _as) do
    ref_key = node_key(ref_type)
    Enum.filter(refs, fn {_, rt, _, _} -> rt == ref_key end)
  end

  defp filter_ref_type(refs, ref_type, true, as) do
    subtypes = collect_subtypes(as, ref_type)
    keys = MapSet.new([node_key(ref_type) | Enum.map(subtypes, &node_key/1)])
    Enum.filter(refs, fn {_, rt, _, _} -> MapSet.member?(keys, rt) end)
  end

  defp collect_subtypes(as, ref_type_id) do
    # HasSubtype reference type is i=45
    has_subtype_key = {0, 45}
    key = node_key(ref_type_id)

    # Find forward HasSubtype references from this type
    :ets.lookup(as.refs_table, key)
    |> Enum.filter(fn {_, rt, _, fwd} -> rt == has_subtype_key and fwd end)
    |> Enum.flat_map(fn {_, _, tgt, _} ->
      child_id = key_to_node_id(tgt)
      [child_id | collect_subtypes(as, child_id)]
    end)
  end

  defp remove_references_for(as, node_id) do
    key = node_key(node_id)
    # Get all refs where this node is source
    refs = :ets.lookup(as.refs_table, key)
    :ets.delete(as.refs_table, key)

    # Also remove inverse entries from target nodes
    Enum.each(refs, fn {_src, ref_type, target, is_forward} ->
      inverse = {target, ref_type, key, !is_forward}
      :ets.delete_object(as.refs_table, inverse)
    end)
  end
end
