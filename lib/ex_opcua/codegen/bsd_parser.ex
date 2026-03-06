defmodule ExOpcua.Codegen.BsdParser do
  @moduledoc """
  Parses OPC UA Binary Schema Dictionary (BSD) XML files.
  Extracts StructuredType and EnumeratedType definitions for code generation.

  Only processes types with BaseType="ua:ExtensionObject" (service types
  and data structures), skipping built-in types that are hand-coded.
  """

  @doc """
  Parses a BSD XML file and returns `{structured_types, enumerated_types}`.

  structured_types: list of `%{name: String, fields: [field], doc: String | nil}`
  enumerated_types: list of `%{name: String, values: [{name, int}], doc: String | nil}`
  """
  def parse(path) do
    {:ok, xml} = File.read(path)
    {:ok, parsed} = parse_xml(xml)
    {extract_structured_types(parsed), extract_enumerated_types(parsed)}
  end

  # Hand-coded built-in types we skip during generation
  @builtin_types ~w(
    XmlElement NodeIdType TwoByteNodeId FourByteNodeId NumericNodeId
    StringNodeId GuidNodeId ByteStringNodeId NodeId ExpandedNodeId
    DiagnosticInfo QualifiedName LocalizedText DataValue ExtensionObject
    Variant Union
  )

  defp parse_xml(xml) do
    {doc, _rest} = :xmerl_scan.string(String.to_charlist(xml), quiet: true)
    {:ok, doc}
  rescue
    e -> {:error, e}
  end

  defp extract_structured_types(doc) do
    :xmerl_xpath.string(~c"//opc:StructuredType", doc)
    |> Enum.map(&parse_structured_type/1)
    |> Enum.reject(&is_nil/1)
  end

  defp extract_enumerated_types(doc) do
    :xmerl_xpath.string(~c"//opc:EnumeratedType", doc)
    |> Enum.map(&parse_enumerated_type/1)
    |> Enum.reject(&is_nil/1)
  end

  defp parse_structured_type(element) do
    name = get_attr(element, :Name)
    base_type = get_attr(element, :BaseType)

    # Skip built-in types (hand-coded) and types without BaseType
    if !(name in @builtin_types or base_type == nil) do
      fields =
        :xmerl_xpath.string(~c"opc:Field", element)
        |> Enum.map(&parse_field/1)
        |> resolve_array_fields()

      doc = get_documentation(element)

      %{name: name, fields: fields, doc: doc, base_type: base_type}
    end
  end

  defp parse_enumerated_type(element) do
    name = get_attr(element, :Name)

    # Skip built-in type enumerations
    if name not in @builtin_types do
      values =
        :xmerl_xpath.string(~c"opc:EnumeratedValue", element)
        |> Enum.map(fn val ->
          {get_attr(val, :Name), String.to_integer(get_attr(val, :Value))}
        end)

      doc = get_documentation(element)

      %{name: name, values: values, doc: doc}
    end
  end

  defp parse_field(element) do
    name = get_attr(element, :Name)
    type_name = get_attr(element, :TypeName)
    length_field = get_attr(element, :LengthField)

    %{
      name: name,
      type_name: type_name,
      length_field: length_field
    }
  end

  # Convert NoOfXxx + Xxx(LengthField=NoOfXxx) pairs into a single array field
  defp resolve_array_fields(fields) do
    length_fields =
      fields
      |> Enum.filter(& &1.length_field)
      |> MapSet.new(& &1.length_field)

    fields
    |> Enum.reject(fn f -> f.name in length_fields end)
    |> Enum.map(fn f ->
      if f.length_field do
        Map.put(f, :is_array, true) |> Map.delete(:length_field)
      else
        Map.put(f, :is_array, false) |> Map.delete(:length_field)
      end
    end)
  end

  defp get_attr({:xmlElement, _, _, _, _, _, _, attrs, _, _, _, _}, attr_name) do
    attrs
    |> Enum.find_value(fn
      {:xmlAttribute, ^attr_name, _, _, _, _, _, _, value, _} ->
        List.to_string(value)

      _ ->
        nil
    end)
  end

  defp get_documentation(element) do
    case :xmerl_xpath.string(~c"opc:Documentation/text()", element) do
      [{:xmlText, _, _, _, text, _} | _] -> List.to_string(text)
      _ -> nil
    end
  end
end
