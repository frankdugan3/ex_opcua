defmodule ExOpcua.Codegen.Runtime do
  @moduledoc """
  Runtime dispatch for encode/decode of generated OPC UA types.
  Generated struct and enum modules delegate to this module
  to avoid complex AST generation in the code generator.
  """

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Encoding.Complex
  alias ExOpcua.Encoding.NodeId, as: NodeIdEncoding
  alias ExOpcua.Encoding.Variant, as: VariantEncoding

  def encode_struct(val, field_defs) do
    Enum.map(field_defs, fn {atom, type, is_array} ->
      encode_field(Map.fetch!(val, atom), type, is_array)
    end)
  end

  def decode_struct(data, field_defs, module) do
    result =
      Enum.reduce_while(field_defs, {:ok, %{}, data}, fn {atom, type, is_array}, {:ok, acc, rest} ->
        case decode_field(rest, type, is_array) do
          {:ok, value, new_rest} ->
            {:cont, {:ok, Map.put(acc, atom, value), new_rest}}

          {:error, _} = err ->
            {:halt, err}
        end
      end)

    case result do
      {:ok, fields, rest} -> {:ok, struct!(module, fields), rest}
      {:error, _} = err -> err
    end
  end

  defp encode_field(value, type, true), do: encode_array(value, type)
  defp encode_field(value, type, false), do: encode_value(value, type)

  defp decode_field(data, type, true), do: decode_array(data, type)
  defp decode_field(data, type, false), do: decode_value(data, type)

  defp encode_array(nil, _type), do: Binary.encode_array(nil)
  defp encode_array(list, type), do: Binary.encode_array(list, &encode_value(&1, type))

  defp decode_array(data, type), do: Binary.decode_array(data, &decode_value(&1, type))

  # --- Primitive encode/decode ---

  defp encode_value(val, {:primitive, :boolean}), do: Binary.encode_boolean(val)
  defp encode_value(val, {:primitive, :sbyte}), do: Binary.encode_sbyte(val)
  defp encode_value(val, {:primitive, :byte}), do: Binary.encode_byte(val)
  defp encode_value(val, {:primitive, :int16}), do: Binary.encode_int16(val)
  defp encode_value(val, {:primitive, :uint16}), do: Binary.encode_uint16(val)
  defp encode_value(val, {:primitive, :int32}), do: Binary.encode_int32(val)
  defp encode_value(val, {:primitive, :uint32}), do: Binary.encode_uint32(val)
  defp encode_value(val, {:primitive, :int64}), do: Binary.encode_int64(val)
  defp encode_value(val, {:primitive, :uint64}), do: Binary.encode_uint64(val)
  defp encode_value(val, {:primitive, :float}), do: Binary.encode_float(val)
  defp encode_value(val, {:primitive, :double}), do: Binary.encode_double(val)
  defp encode_value(val, {:primitive, :string}), do: Binary.encode_string(val)
  defp encode_value(val, {:primitive, :date_time}), do: Binary.encode_date_time(val)
  defp encode_value(val, {:primitive, :guid}), do: Binary.encode_guid(val)
  defp encode_value(val, {:primitive, :byte_string}), do: Binary.encode_byte_string(val)
  defp encode_value(val, {:primitive, :status_code}), do: Binary.encode_status_code(val)

  # --- Builtin complex encode/decode ---

  defp encode_value(val, {:builtin, :node_id}), do: NodeIdEncoding.encode(val)
  defp encode_value(val, {:builtin, :expanded_node_id}), do: NodeIdEncoding.encode_expanded(val)
  defp encode_value(val, {:builtin, :qualified_name}), do: Complex.encode_qualified_name(val)
  defp encode_value(val, {:builtin, :localized_text}), do: Complex.encode_localized_text(val)
  defp encode_value(val, {:builtin, :extension_object}), do: Complex.encode_extension_object(val)
  defp encode_value(val, {:builtin, :diagnostic_info}), do: Complex.encode_diagnostic_info(val)
  defp encode_value(val, {:builtin, :data_value}), do: VariantEncoding.encode_data_value(val)
  defp encode_value(val, {:builtin, :variant}), do: VariantEncoding.encode_variant(val)

  # --- Generated type encode/decode ---

  defp encode_value(val, {:generated, mod}) when is_atom(mod), do: mod.encode(val)

  defp decode_value(data, {:primitive, :boolean}), do: Binary.decode_boolean(data)
  defp decode_value(data, {:primitive, :sbyte}), do: Binary.decode_sbyte(data)
  defp decode_value(data, {:primitive, :byte}), do: Binary.decode_byte(data)
  defp decode_value(data, {:primitive, :int16}), do: Binary.decode_int16(data)
  defp decode_value(data, {:primitive, :uint16}), do: Binary.decode_uint16(data)
  defp decode_value(data, {:primitive, :int32}), do: Binary.decode_int32(data)
  defp decode_value(data, {:primitive, :uint32}), do: Binary.decode_uint32(data)
  defp decode_value(data, {:primitive, :int64}), do: Binary.decode_int64(data)
  defp decode_value(data, {:primitive, :uint64}), do: Binary.decode_uint64(data)
  defp decode_value(data, {:primitive, :float}), do: Binary.decode_float(data)
  defp decode_value(data, {:primitive, :double}), do: Binary.decode_double(data)
  defp decode_value(data, {:primitive, :string}), do: Binary.decode_string(data)
  defp decode_value(data, {:primitive, :date_time}), do: Binary.decode_date_time(data)
  defp decode_value(data, {:primitive, :guid}), do: Binary.decode_guid(data)
  defp decode_value(data, {:primitive, :byte_string}), do: Binary.decode_byte_string(data)
  defp decode_value(data, {:primitive, :status_code}), do: Binary.decode_status_code(data)

  defp decode_value(data, {:builtin, :node_id}), do: NodeIdEncoding.decode(data)
  defp decode_value(data, {:builtin, :expanded_node_id}), do: NodeIdEncoding.decode_expanded(data)
  defp decode_value(data, {:builtin, :qualified_name}), do: Complex.decode_qualified_name(data)
  defp decode_value(data, {:builtin, :localized_text}), do: Complex.decode_localized_text(data)

  defp decode_value(data, {:builtin, :extension_object}), do: Complex.decode_extension_object(data)

  defp decode_value(data, {:builtin, :diagnostic_info}), do: Complex.decode_diagnostic_info(data)
  defp decode_value(data, {:builtin, :data_value}), do: VariantEncoding.decode_data_value(data)
  defp decode_value(data, {:builtin, :variant}), do: VariantEncoding.decode_variant(data)

  defp decode_value(data, {:generated, mod}) when is_atom(mod), do: mod.decode(data)
end
