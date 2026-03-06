defmodule ExOpcua.AddressSpace.NodesetLoader do
  @moduledoc """
  Loads OPC UA NodeSet2.xml files into an AddressSpace.

  Parses the XML using Erlang's :xmerl and creates Node structs
  with references for each element.
  """

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Types.NodeId

  @node_class_tags %{
    "UAObject" => :object,
    "UAVariable" => :variable,
    "UAMethod" => :method,
    "UAObjectType" => :object_type,
    "UAVariableType" => :variable_type,
    "UAReferenceType" => :reference_type,
    "UADataType" => :data_type,
    "UAView" => :view
  }

  @doc """
  Load a NodeSet2.xml file into the given address space.
  Returns `{:ok, address_space}` or `{:error, reason}`.
  """
  def load(as, path) do
    xml = File.read!(path)
    {doc, _} = :xmerl_scan.string(to_charlist(xml), quiet: true)

    # Parse aliases first
    aliases = parse_aliases(doc)

    # Parse namespace URIs
    as = parse_namespaces(doc, as)

    # Parse all node elements
    node_elements = extract_node_elements(doc)

    as =
      Enum.reduce(node_elements, as, fn elem, acc ->
        load_node_element(elem, acc, aliases)
      end)

    # Part 3, §8.2.4: Populate NamespaceArray (i=2255) with the namespace table
    as = populate_namespace_array(as)

    {:ok, as}
  end

  # --- Private ---

  defp parse_aliases(doc) do
    :xmerl_xpath.string(~c"//Alias", doc)
    |> Enum.reduce(%{}, fn elem, acc ->
      alias_name = get_attr(elem, ~c"Alias")
      text = get_text(elem)
      Map.put(acc, alias_name, text)
    end)
  end

  defp parse_namespaces(doc, as) do
    uris =
      :xmerl_xpath.string(~c"//NamespaceUris/Uri", doc)
      |> Enum.map(&get_text/1)

    Enum.reduce(uris, as, fn uri, acc ->
      {_idx, acc} = AddressSpace.add_namespace(acc, uri)
      acc
    end)
  end

  defp extract_node_elements(doc) do
    Map.keys(@node_class_tags)
    |> Enum.flat_map(fn tag ->
      :xmerl_xpath.string(to_charlist("//#{tag}"), doc)
    end)
  end

  defp load_node_element(elem, as, aliases) do
    tag = elem_name(elem)
    node_class = Map.fetch!(@node_class_tags, tag)

    node_id = get_attr(elem, ~c"NodeId") |> resolve_alias(aliases) |> parse_node_id()
    browse_name = get_attr(elem, ~c"BrowseName") |> parse_browse_name()
    display_name = get_child_text(elem, ~c"DisplayName")
    description = get_child_text(elem, ~c"Description")

    opts = [
      display_name: display_name || elem(browse_name, 1),
      description: description
    ]

    # Node-class-specific attributes
    opts = parse_class_attrs(node_class, elem, aliases, opts)

    node = build_node(node_class, node_id, browse_name, opts)
    as = AddressSpace.add_node(as, node)

    # Parse and add references
    parse_references(elem, node_id, as, aliases)
  end

  defp build_node(:object, id, bn, opts), do: Node.object(id, bn, opts)
  defp build_node(:variable, id, bn, opts), do: Node.variable(id, bn, opts)
  defp build_node(:method, id, bn, opts), do: Node.method(id, bn, opts)
  defp build_node(:object_type, id, bn, opts), do: Node.object_type(id, bn, opts)
  defp build_node(:variable_type, id, bn, opts), do: Node.variable_type(id, bn, opts)
  defp build_node(:reference_type, id, bn, opts), do: Node.reference_type(id, bn, opts)
  defp build_node(:data_type, id, bn, opts), do: Node.data_type(id, bn, opts)
  defp build_node(:view, id, bn, opts), do: Node.view(id, bn, opts)

  defp parse_class_attrs(:reference_type, elem, _aliases, opts) do
    is_abstract = get_attr(elem, ~c"IsAbstract") == "true"
    symmetric = get_attr(elem, ~c"Symmetric") == "true"
    inverse_name = get_child_text(elem, ~c"InverseName")

    opts
    |> Keyword.put(:is_abstract, is_abstract)
    |> Keyword.put(:symmetric, symmetric)
    |> Keyword.put(:inverse_name, inverse_name)
  end

  defp parse_class_attrs(:object_type, elem, _aliases, opts) do
    is_abstract = get_attr(elem, ~c"IsAbstract") == "true"
    Keyword.put(opts, :is_abstract, is_abstract)
  end

  defp parse_class_attrs(:variable_type, elem, aliases, opts) do
    is_abstract = get_attr(elem, ~c"IsAbstract") == "true"
    data_type = parse_optional_node_id(get_attr(elem, ~c"DataType"), aliases)
    value_rank = parse_optional_int(get_attr(elem, ~c"ValueRank"), -1)

    opts
    |> Keyword.put(:is_abstract, is_abstract)
    |> maybe_put(:data_type, data_type)
    |> Keyword.put(:value_rank, value_rank)
  end

  defp parse_class_attrs(:variable, elem, aliases, opts) do
    data_type = parse_optional_node_id(get_attr(elem, ~c"DataType"), aliases)
    value_rank = parse_optional_int(get_attr(elem, ~c"ValueRank"), -1)
    access_level = parse_optional_int(get_attr(elem, ~c"AccessLevel"), 1)
    historizing = get_attr(elem, ~c"Historizing") == "true"
    min_sampling = parse_optional_float(get_attr(elem, ~c"MinimumSamplingInterval"), 0.0)
    value = parse_value_element(elem)

    opts
    |> maybe_put(:data_type, data_type)
    |> Keyword.put(:value_rank, value_rank)
    |> Keyword.put(:access_level, access_level)
    |> Keyword.put(:historizing, historizing)
    |> Keyword.put(:minimum_sampling_interval, min_sampling)
    |> maybe_put(:value, value)
  end

  defp parse_class_attrs(:data_type, elem, _aliases, opts) do
    is_abstract = get_attr(elem, ~c"IsAbstract") == "true"
    Keyword.put(opts, :is_abstract, is_abstract)
  end

  defp parse_class_attrs(:method, elem, _aliases, opts) do
    executable = get_attr(elem, ~c"Executable") != "false"
    Keyword.put(opts, :executable, executable)
  end

  defp parse_class_attrs(_class, _elem, _aliases, opts), do: opts

  defp parse_references(elem, source_id, as, aliases) do
    ref_elements = :xmerl_xpath.string(~c"References/Reference", elem)

    Enum.reduce(ref_elements, as, fn ref_elem, acc ->
      ref_type_str = get_attr(ref_elem, ~c"ReferenceType") |> resolve_alias(aliases)
      ref_type_id = parse_node_id(ref_type_str)
      is_forward = get_attr(ref_elem, ~c"IsForward") != "false"
      target_str = get_text(ref_elem) |> resolve_alias(aliases)
      target_id = parse_node_id(target_str)

      if is_forward do
        AddressSpace.add_reference(acc, source_id, ref_type_id, target_id)
      else
        AddressSpace.add_reference(acc, target_id, ref_type_id, source_id)
      end
    end)
  end

  # --- XML Helpers ---

  defp elem_name({:xmlElement, name, _, _, _, _, _, _, _, _, _, _}), do: to_string(name)

  defp get_attr({:xmlElement, _, _, _, _, _, _, attrs, _, _, _, _}, name) do
    # xmerl stores attribute names as atoms, so convert charlist to atom for matching
    atom_name = List.to_atom(name)

    Enum.find_value(attrs, fn
      {:xmlAttribute, ^atom_name, _, _, _, _, _, _, value, _} -> to_string(value)
      _ -> nil
    end)
  end

  defp get_text({:xmlElement, _, _, _, _, _, _, _, content, _, _, _}) do
    Enum.find_value(content, fn
      {:xmlText, _, _, _, value, _} -> String.trim(to_string(value))
      _ -> nil
    end)
  end

  defp get_child_text(elem, xpath) do
    case :xmerl_xpath.string(xpath, elem) do
      [child | _] -> get_text(child)
      [] -> nil
    end
  end

  # --- Parsing Helpers ---

  defp resolve_alias(nil, _aliases), do: nil

  defp resolve_alias(value, aliases) do
    Map.get(aliases, value, value)
  end

  defp parse_node_id(nil), do: nil

  defp parse_node_id("i=" <> rest) do
    %NodeId{namespace: 0, type: :numeric, value: String.to_integer(rest)}
  end

  defp parse_node_id("ns=" <> rest) do
    case String.split(rest, ";", parts: 2) do
      [ns, "i=" <> id] ->
        %NodeId{namespace: String.to_integer(ns), type: :numeric, value: String.to_integer(id)}

      [ns, "s=" <> id] ->
        %NodeId{namespace: String.to_integer(ns), type: :string, value: id}

      [ns, "g=" <> id] ->
        %NodeId{namespace: String.to_integer(ns), type: :guid, value: id}

      [ns, "b=" <> id] ->
        %NodeId{namespace: String.to_integer(ns), type: :opaque, value: Base.decode64!(id)}

      _ ->
        %NodeId{namespace: 0, type: :string, value: rest}
    end
  end

  defp parse_node_id(str) when is_binary(str) do
    # Try numeric
    case Integer.parse(str) do
      {n, ""} -> %NodeId{namespace: 0, type: :numeric, value: n}
      _ -> %NodeId{namespace: 0, type: :string, value: str}
    end
  end

  defp parse_browse_name(nil), do: {0, ""}

  defp parse_browse_name(name) do
    case String.split(name, ":", parts: 2) do
      [ns, n] ->
        case Integer.parse(ns) do
          {idx, ""} -> {idx, n}
          _ -> {0, name}
        end

      [n] ->
        {0, n}
    end
  end

  defp parse_optional_node_id(nil, _aliases), do: nil

  defp parse_optional_node_id(str, aliases) do
    str |> resolve_alias(aliases) |> parse_node_id()
  end

  defp parse_optional_int(nil, default), do: default

  defp parse_optional_int(str, default) do
    case Integer.parse(str) do
      {n, _} -> n
      :error -> default
    end
  end

  defp parse_optional_float(nil, default), do: default

  defp parse_optional_float(str, default) do
    case Float.parse(str) do
      {f, _} -> f
      :error -> default
    end
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)

  # --- Value parsing (Part 5, Annex F) ---

  defp parse_value_element(elem) do
    case :xmerl_xpath.string(~c"Value", elem) do
      [value_elem | _] -> parse_typed_value(value_elem)
      [] -> nil
    end
  end

  defp parse_typed_value(value_elem) do
    # The Value element contains a single typed child element
    {:xmlElement, _, _, _, _, _, _, _, content, _, _, _} = value_elem

    Enum.find_value(content, fn
      {:xmlElement, tag_name, _, _, _, _, _, _, _, _, _, _} = child ->
        case parse_scalar_value(to_string(tag_name), get_text(child)) do
          nil -> nil
          value -> {:parsed, value}
        end

      _ ->
        nil
    end)
    |> case do
      {:parsed, value} -> value
      nil -> nil
    end
  end

  defp parse_scalar_value("Boolean", text), do: parse_boolean_value(text)
  defp parse_scalar_value("String", text), do: parse_string_value(text)
  defp parse_scalar_value("DateTime", text), do: parse_string_value(text)
  defp parse_scalar_value("ByteString", text), do: parse_string_value(text)

  defp parse_scalar_value(int_type, text) when int_type in ~w(Int16 Int32 Int64 UInt16 UInt32 UInt64),
    do: parse_integer_value(text)

  defp parse_scalar_value(float_type, text) when float_type in ~w(Float Double), do: parse_float_value(text)
  defp parse_scalar_value(_, _), do: nil

  defp parse_boolean_value("true"), do: true
  defp parse_boolean_value("false"), do: false
  defp parse_boolean_value(_), do: nil

  defp parse_string_value(nil), do: nil
  defp parse_string_value(str), do: str

  defp parse_integer_value(nil), do: nil

  defp parse_integer_value(str) do
    case Integer.parse(str) do
      {n, _} -> n
      :error -> nil
    end
  end

  defp parse_float_value(nil), do: nil

  defp parse_float_value(str) do
    case Float.parse(str) do
      {f, _} -> f
      :error -> nil
    end
  end

  # Part 3, §8.2.4: NamespaceArray (i=2255) must contain the namespace table
  defp populate_namespace_array(as) do
    ns_array_id = %NodeId{namespace: 0, type: :numeric, value: 2255}

    case AddressSpace.get_node(as, ns_array_id) do
      {:ok, node} ->
        updated_attrs = Map.put(node.attrs, :value, as.namespaces)
        AddressSpace.update_node(as, %{node | attrs: updated_attrs})

      {:error, _} ->
        as
    end
  end
end
