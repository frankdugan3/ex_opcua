defmodule ExOpcua.Types.Variant do
  @moduledoc """
  OPC UA Variant — a tagged union of all built-in types.
  Per Part 6, Section 5.2.2.16, Table 25.

  EncodingMask byte:
  - Bits 0:5 — Built-in Type Id (Table 1)
  - Bit 6    — ArrayDimensions flag
  - Bit 7    — Array flag
  """

  defstruct type: nil, value: nil, dimensions: nil

  @type t :: %__MODULE__{
          type: type_id(),
          value: term(),
          dimensions: [non_neg_integer()] | nil
        }

  @type type_id ::
          :null
          | :boolean
          | :sbyte
          | :byte
          | :int16
          | :uint16
          | :int32
          | :uint32
          | :int64
          | :uint64
          | :float
          | :double
          | :string
          | :date_time
          | :guid
          | :byte_string
          | :xml_element
          | :node_id
          | :expanded_node_id
          | :status_code
          | :qualified_name
          | :localized_text
          | :extension_object
          | :data_value
          | :variant
          | :diagnostic_info

  # Built-in type ID mapping (Table 1)
  @type_ids %{
    null: 0,
    boolean: 1,
    sbyte: 2,
    byte: 3,
    int16: 4,
    uint16: 5,
    int32: 6,
    uint32: 7,
    int64: 8,
    uint64: 9,
    float: 10,
    double: 11,
    string: 12,
    date_time: 13,
    guid: 14,
    byte_string: 15,
    xml_element: 16,
    node_id: 17,
    expanded_node_id: 18,
    status_code: 19,
    qualified_name: 20,
    localized_text: 21,
    extension_object: 22,
    data_value: 23,
    variant: 24,
    diagnostic_info: 25
  }

  @id_to_type Map.new(@type_ids, fn {k, v} -> {v, k} end)

  def type_id(type), do: Map.fetch!(@type_ids, type)
  def type_from_id(id), do: Map.fetch!(@id_to_type, id)
end
