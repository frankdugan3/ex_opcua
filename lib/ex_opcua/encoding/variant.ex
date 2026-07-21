defmodule ExOpcua.Encoding.Variant do
  @moduledoc """
  Binary encoding/decoding for Variant and DataValue.
  Per Part 6, Section 5.2.2.16-17, Tables 25-26.
  """

  import Bitwise

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Encoding.Complex
  alias ExOpcua.Encoding.NodeId, as: NodeIdEncoding
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Variant

  # Variant encoding mask bits
  @array_flag 0x80
  @dimensions_flag 0x40
  @type_mask 0x3F

  # --- Variant (Table 25) ---

  def encode_variant(%Variant{type: :null}), do: <<0x00>>
  def encode_variant(%Variant{type: nil}), do: <<0x00>>

  def encode_variant(%Variant{type: :variant, value: value}) when not is_list(value) do
    raise ArgumentError,
          "Scalar Variant-in-Variant is forbidden per Part 6, §5.1.9. Use an array of Variants instead."
  end

  def encode_variant(%Variant{type: :diagnostic_info}) do
    raise ArgumentError,
          "DiagnosticInfo is forbidden in Variants per Part 6, §5.1.9."
  end

  def encode_variant(%Variant{type: type, value: value, dimensions: nil}) when not is_list(value) do
    type_id = Variant.type_id(type)
    [<<type_id::8>>, encode_value(type, value)]
  end

  def encode_variant(%Variant{type: type, value: values, dimensions: nil}) when is_list(values) do
    type_id = Variant.type_id(type) ||| @array_flag
    len = length(values)
    encoded_values = Enum.map(values, &encode_value(type, &1))
    [<<type_id::8>>, <<len::little-signed-32>> | encoded_values]
  end

  def encode_variant(%Variant{type: type, value: values, dimensions: dims}) when is_list(values) and is_list(dims) do
    type_id = Variant.type_id(type) ||| @array_flag ||| @dimensions_flag
    len = length(values)
    encoded_values = Enum.map(values, &encode_value(type, &1))
    dims_len = length(dims)
    encoded_dims = Enum.map(dims, &Binary.encode_int32/1)

    [<<type_id::8>>, <<len::little-signed-32>> | encoded_values] ++
      [<<dims_len::little-signed-32>> | encoded_dims]
  end

  def decode_variant(<<0x00, rest::binary>>), do: {:ok, %Variant{type: :null, value: nil}, rest}

  def decode_variant(<<encoding_mask::8, rest::binary>>) do
    type_id = encoding_mask &&& @type_mask
    is_array = (encoding_mask &&& @array_flag) != 0
    has_dims = (encoding_mask &&& @dimensions_flag) != 0

    type = Variant.type_from_id(type_id)

    if is_array do
      with {:ok, values, rest} <- decode_array(rest, type),
           {:ok, dims, rest} <- maybe_decode_dims(rest, has_dims) do
        {:ok, %Variant{type: type, value: values, dimensions: dims}, rest}
      end
    else
      with {:ok, value, rest} <- decode_value(type, rest) do
        {:ok, %Variant{type: type, value: value}, rest}
      end
    end
  end

  def decode_variant(_), do: {:error, :insufficient_data}

  # --- DataValue (Table 26) ---

  @dv_value 0x01
  @dv_status 0x02
  @dv_source_ts 0x04
  @dv_server_ts 0x08
  @dv_source_pico 0x10
  @dv_server_pico 0x20

  def encode_data_value(%DataValue{} = dv) do
    mask = data_value_mask(dv)

    [<<mask::8>>]
    |> append_if(mask, @dv_value, fn -> encode_variant(dv.value) end)
    |> append_if(mask, @dv_status, fn -> Binary.encode_status_code(dv.status) end)
    |> append_if(mask, @dv_source_ts, fn -> Binary.encode_date_time(dv.source_timestamp) end)
    |> append_if(mask, @dv_server_ts, fn -> Binary.encode_date_time(dv.server_timestamp) end)
    |> append_if(mask, @dv_source_pico, fn -> Binary.encode_uint16(dv.source_picoseconds) end)
    |> append_if(mask, @dv_server_pico, fn -> Binary.encode_uint16(dv.server_picoseconds) end)
  end

  defp data_value_mask(%DataValue{} = dv) do
    import Bitwise

    0
    |> set_if(dv.value != nil, @dv_value)
    |> set_if(dv.status != 0 and dv.status != nil, @dv_status)
    |> set_if(dv.source_timestamp != nil, @dv_source_ts)
    |> set_if(dv.server_timestamp != nil, @dv_server_ts)
    |> set_if(
      dv.source_timestamp != nil and dv.source_picoseconds != 0 and dv.source_picoseconds != nil,
      @dv_source_pico
    )
    |> set_if(
      dv.server_timestamp != nil and dv.server_picoseconds != 0 and dv.server_picoseconds != nil,
      @dv_server_pico
    )
  end

  defp append_if(parts, mask, flag, encode_fn) do
    import Bitwise

    if (mask &&& flag) == 0, do: parts, else: parts ++ [encode_fn.()]
  end

  def decode_data_value(<<mask::8, rest::binary>>) do
    with {:ok, value, rest} <- maybe_decode_variant(rest, (mask &&& @dv_value) != 0),
         {:ok, status, rest} <- maybe_decode_uint32(rest, (mask &&& @dv_status) != 0),
         {:ok, source_ts, rest} <- maybe_decode_datetime(rest, (mask &&& @dv_source_ts) != 0),
         {:ok, server_ts, rest} <- maybe_decode_datetime(rest, (mask &&& @dv_server_ts) != 0),
         {:ok, source_pico, rest} <- maybe_decode_uint16(rest, (mask &&& @dv_source_pico) != 0),
         {:ok, server_pico, rest} <- maybe_decode_uint16(rest, (mask &&& @dv_server_pico) != 0) do
      {:ok,
       %DataValue{
         value: value,
         status: status || 0,
         source_timestamp: source_ts,
         server_timestamp: server_ts,
         source_picoseconds: clamp_picoseconds(source_pico || 0),
         server_picoseconds: clamp_picoseconds(server_pico || 0)
       }, rest}
    end
  end

  def decode_data_value(_), do: {:error, :insufficient_data}

  # --- Value encode/decode by type ---

  defp encode_value(:boolean, val), do: Binary.encode_boolean(val)
  defp encode_value(:sbyte, val), do: Binary.encode_sbyte(val)
  defp encode_value(:byte, val), do: Binary.encode_byte(val)
  defp encode_value(:int16, val), do: Binary.encode_int16(val)
  defp encode_value(:uint16, val), do: Binary.encode_uint16(val)
  defp encode_value(:int32, val), do: Binary.encode_int32(val)
  defp encode_value(:uint32, val), do: Binary.encode_uint32(val)
  defp encode_value(:int64, val), do: Binary.encode_int64(val)
  defp encode_value(:uint64, val), do: Binary.encode_uint64(val)
  defp encode_value(:float, val), do: Binary.encode_float(val)
  defp encode_value(:double, val), do: Binary.encode_double(val)
  defp encode_value(:string, val), do: Binary.encode_string(val)
  defp encode_value(:date_time, val), do: Binary.encode_date_time(val)
  defp encode_value(:guid, val), do: Binary.encode_guid(val)
  defp encode_value(:byte_string, val), do: Binary.encode_byte_string(val)
  defp encode_value(:xml_element, val), do: Binary.encode_string(val)
  defp encode_value(:node_id, val), do: NodeIdEncoding.encode(val)
  defp encode_value(:expanded_node_id, val), do: NodeIdEncoding.encode_expanded(val)
  defp encode_value(:status_code, val), do: Binary.encode_status_code(val)
  defp encode_value(:qualified_name, val), do: Complex.encode_qualified_name(val)
  defp encode_value(:localized_text, val), do: Complex.encode_localized_text(val)
  defp encode_value(:extension_object, val), do: Complex.encode_extension_object(val)
  defp encode_value(:data_value, val), do: encode_data_value(val)
  defp encode_value(:variant, val), do: encode_variant(val)
  # Note: :diagnostic_info is forbidden in Variants (Part 6, §5.1.9) and is
  # rejected in encode_variant/1 before reaching here, so no clause is needed.

  defp decode_value(:boolean, data), do: Binary.decode_boolean(data)
  defp decode_value(:sbyte, data), do: Binary.decode_sbyte(data)
  defp decode_value(:byte, data), do: Binary.decode_byte(data)
  defp decode_value(:int16, data), do: Binary.decode_int16(data)
  defp decode_value(:uint16, data), do: Binary.decode_uint16(data)
  defp decode_value(:int32, data), do: Binary.decode_int32(data)
  defp decode_value(:uint32, data), do: Binary.decode_uint32(data)
  defp decode_value(:int64, data), do: Binary.decode_int64(data)
  defp decode_value(:uint64, data), do: Binary.decode_uint64(data)
  defp decode_value(:float, data), do: Binary.decode_float(data)
  defp decode_value(:double, data), do: Binary.decode_double(data)
  defp decode_value(:string, data), do: Binary.decode_string(data)
  defp decode_value(:date_time, data), do: Binary.decode_date_time(data)
  defp decode_value(:guid, data), do: Binary.decode_guid(data)
  defp decode_value(:byte_string, data), do: Binary.decode_byte_string(data)
  defp decode_value(:xml_element, data), do: Binary.decode_string(data)
  defp decode_value(:node_id, data), do: NodeIdEncoding.decode(data)
  defp decode_value(:expanded_node_id, data), do: NodeIdEncoding.decode_expanded(data)
  defp decode_value(:status_code, data), do: Binary.decode_status_code(data)
  defp decode_value(:qualified_name, data), do: Complex.decode_qualified_name(data)
  defp decode_value(:localized_text, data), do: Complex.decode_localized_text(data)
  defp decode_value(:extension_object, data), do: Complex.decode_extension_object(data)
  defp decode_value(:data_value, data), do: decode_data_value(data)
  defp decode_value(:variant, data), do: decode_variant(data)
  defp decode_value(:diagnostic_info, data), do: Complex.decode_diagnostic_info(data)

  defp decode_array(<<-1::little-signed-32, rest::binary>>, _type), do: {:ok, nil, rest}

  defp decode_array(<<len::little-signed-32, rest::binary>>, type) when len >= 0 do
    decode_n_values(rest, len, [], type)
  end

  defp decode_array(_, _), do: {:error, :insufficient_data}

  defp decode_n_values(rest, 0, acc, _type), do: {:ok, Enum.reverse(acc), rest}

  defp decode_n_values(data, n, acc, type) do
    case decode_value(type, data) do
      {:ok, val, rest} -> decode_n_values(rest, n - 1, [val | acc], type)
      {:error, _} = err -> err
    end
  end

  defp maybe_decode_dims(rest, false), do: {:ok, nil, rest}

  defp maybe_decode_dims(<<len::little-signed-32, rest::binary>>, true) when len >= 0 do
    decode_int32_list(rest, len, [])
  end

  defp decode_int32_list(rest, 0, acc), do: {:ok, Enum.reverse(acc), rest}

  defp decode_int32_list(<<val::little-signed-32, rest::binary>>, n, acc) do
    decode_int32_list(rest, n - 1, [val | acc])
  end

  defp decode_int32_list(_, _, _), do: {:error, :insufficient_data}

  defp set_if(mask, true, bit), do: mask ||| bit
  defp set_if(mask, false, _bit), do: mask

  # Part 6, §5.2.2.17: picoseconds must be < 10000; clamp on decode
  defp clamp_picoseconds(pico) when pico >= 10_000, do: 9999
  defp clamp_picoseconds(pico), do: pico

  defp maybe_decode_variant(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_variant(rest, true), do: decode_variant(rest)

  defp maybe_decode_uint32(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_uint32(rest, true), do: Binary.decode_uint32(rest)

  defp maybe_decode_uint16(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_uint16(rest, true), do: Binary.decode_uint16(rest)

  defp maybe_decode_datetime(rest, false), do: {:ok, nil, rest}
  defp maybe_decode_datetime(rest, true), do: Binary.decode_date_time(rest)
end
