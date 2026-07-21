defmodule ExOpcua.Encoding.Binary do
  @moduledoc """
  OPC UA Binary encoding and decoding per Part 6, Section 5.2.

  All values are little-endian. Strings and ByteStrings are length-prefixed
  with an Int32 (-1 indicates null).
  """

  # Primitives encode to iodata, decode from binary returning {value, rest}

  # 5.2.2.1 Boolean — single byte, 0 = false, non-zero = true
  def encode_boolean(true), do: <<1>>
  def encode_boolean(false), do: <<0>>

  def decode_boolean(<<0, rest::binary>>), do: {:ok, false, rest}
  def decode_boolean(<<_non_zero, rest::binary>>), do: {:ok, true, rest}
  def decode_boolean(<<>>), do: {:error, :insufficient_data}

  # 5.2.2.2 Integer types — little-endian
  def encode_sbyte(val) when val >= -128 and val <= 127, do: <<val::signed-8>>
  def encode_byte(val) when val >= 0 and val <= 255, do: <<val::unsigned-8>>
  def encode_int16(val), do: <<val::little-signed-16>>
  def encode_uint16(val), do: <<val::little-unsigned-16>>
  def encode_int32(val), do: <<val::little-signed-32>>
  def encode_uint32(val), do: <<val::little-unsigned-32>>
  def encode_int64(val), do: <<val::little-signed-64>>
  def encode_uint64(val), do: <<val::little-unsigned-64>>

  def decode_sbyte(<<val::signed-8, rest::binary>>), do: {:ok, val, rest}
  def decode_sbyte(_), do: {:error, :insufficient_data}

  def decode_byte(<<val::unsigned-8, rest::binary>>), do: {:ok, val, rest}
  def decode_byte(_), do: {:error, :insufficient_data}

  def decode_int16(<<val::little-signed-16, rest::binary>>), do: {:ok, val, rest}
  def decode_int16(_), do: {:error, :insufficient_data}

  def decode_uint16(<<val::little-unsigned-16, rest::binary>>), do: {:ok, val, rest}
  def decode_uint16(_), do: {:error, :insufficient_data}

  def decode_int32(<<val::little-signed-32, rest::binary>>), do: {:ok, val, rest}
  def decode_int32(_), do: {:error, :insufficient_data}

  def decode_uint32(<<val::little-unsigned-32, rest::binary>>), do: {:ok, val, rest}
  def decode_uint32(_), do: {:error, :insufficient_data}

  def decode_int64(<<val::little-signed-64, rest::binary>>), do: {:ok, val, rest}
  def decode_int64(_), do: {:error, :insufficient_data}

  def decode_uint64(<<val::little-unsigned-64, rest::binary>>), do: {:ok, val, rest}
  def decode_uint64(_), do: {:error, :insufficient_data}

  # 5.2.2.3 Floating Point — IEEE 754, little-endian
  # Per spec: encoders shall encode NaN as IEEE quiet-NaN.
  # Decoders must handle NaN/Infinity without crashing.

  # Float32 special values
  @float32_quiet_nan <<0x00, 0x00, 0xC0, 0xFF>>
  @float32_pos_inf <<0x00, 0x00, 0x80, 0x7F>>
  @float32_neg_inf <<0x00, 0x00, 0x80, 0xFF>>

  # Float64 special values
  @float64_quiet_nan <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0xFF>>
  @float64_pos_inf <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x7F>>
  @float64_neg_inf <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xFF>>

  def encode_float(:nan), do: @float32_quiet_nan
  def encode_float(:positive_infinity), do: @float32_pos_inf
  def encode_float(:negative_infinity), do: @float32_neg_inf
  def encode_float(val) when is_number(val), do: <<val::little-float-32>>

  def encode_double(:nan), do: @float64_quiet_nan
  def encode_double(:positive_infinity), do: @float64_pos_inf
  def encode_double(:negative_infinity), do: @float64_neg_inf
  def encode_double(val) when is_number(val), do: <<val::little-float-64>>

  # Decode float32 — check for NaN/Infinity before BEAM float matching
  def decode_float(<<b0, b1, b2, b3, rest::binary>>) do
    import Bitwise

    exp = (b3 &&& 0x7F) <<< 1 ||| b2 >>> 7

    if exp == 0xFF do
      mantissa = (b2 &&& 0x7F) <<< 16 ||| b1 <<< 8 ||| b0
      {:ok, classify_special_float(mantissa, b3), rest}
    else
      <<val::little-float-32>> = <<b0, b1, b2, b3>>
      {:ok, val, rest}
    end
  end

  def decode_float(_), do: {:error, :insufficient_data}

  # Decode float64 — check for NaN/Infinity before BEAM float matching
  def decode_double(<<b0, b1, b2, b3, b4, b5, b6, b7, rest::binary>>) do
    import Bitwise

    exp = (b7 &&& 0x7F) <<< 4 ||| b6 >>> 4

    if exp == 0x7FF do
      mantissa =
        (b6 &&& 0x0F) <<< 48 ||| b5 <<< 40 ||| b4 <<< 32 ||| b3 <<< 24 |||
          b2 <<< 16 ||| b1 <<< 8 ||| b0

      {:ok, classify_special_float(mantissa, b7), rest}
    else
      <<val::little-float-64>> = <<b0, b1, b2, b3, b4, b5, b6, b7>>
      {:ok, val, rest}
    end
  end

  def decode_double(_), do: {:error, :insufficient_data}

  defp classify_special_float(0, sign_byte) do
    import Bitwise

    if (sign_byte &&& 0x80) == 0, do: :positive_infinity, else: :negative_infinity
  end

  defp classify_special_float(_mantissa, _sign_byte), do: :nan

  # 5.2.2.4 String — Int32 length + UTF-8 bytes, -1 = null
  def encode_string(nil), do: <<0xFF, 0xFF, 0xFF, 0xFF>>

  def encode_string(str) when is_binary(str) do
    len = byte_size(str)
    [<<len::little-signed-32>>, str]
  end

  def decode_string(<<-1::little-signed-32, rest::binary>>), do: {:ok, nil, rest}

  def decode_string(<<len::little-signed-32, rest::binary>>) when len >= 0 do
    case rest do
      <<str::binary-size(^len), remaining::binary>> -> {:ok, str, remaining}
      _ -> {:error, :insufficient_data}
    end
  end

  def decode_string(_), do: {:error, :insufficient_data}

  # 5.2.2.5 DateTime — Int64, 100ns intervals since Jan 1, 1601 UTC
  # Epoch offset: number of 100ns ticks between 1601-01-01 and 1970-01-01
  @epoch_offset 116_444_736_000_000_000

  # Part 6, §5.2.2.5: DateTime.MaxValue ticks
  @max_date_time_ticks 0x7FFFFFFFFFFFFFFF

  def encode_date_time(nil), do: <<0::little-signed-64>>

  def encode_date_time(%DateTime{} = dt) do
    unix_us = DateTime.to_unix(dt, :microsecond)
    ticks = unix_us * 10 + @epoch_offset

    # Part 6, §5.2.2.5: dates >= 9999-12-31 encode as Int64.MaxValue
    ticks = if ticks >= @max_date_time_ticks, do: @max_date_time_ticks, else: ticks
    <<ticks::little-signed-64>>
  end

  def decode_date_time(<<0::little-signed-64, rest::binary>>), do: {:ok, nil, rest}

  # Part 6, §5.2.2.5: max valid ticks = 9999-12-31T23:59:59.9999999Z
  @max_valid_ticks 2_650_467_743_999_999_999

  def decode_date_time(<<ticks::little-signed-64, rest::binary>>) when ticks > 0 do
    # Clamp to max representable date to avoid DateTime overflow
    clamped = min(ticks, @max_valid_ticks)
    unix_us = div(clamped - @epoch_offset, 10)
    {:ok, DateTime.from_unix!(unix_us, :microsecond), rest}
  end

  # Negative ticks represent dates before 1601-01-01, which are invalid per spec.
  # Treat as DateTime.MinValue (1601-01-01T00:00:00Z).
  def decode_date_time(<<_ticks::little-signed-64, rest::binary>>) do
    {:ok, datetime_min_value(), rest}
  end

  def decode_date_time(_), do: {:error, :insufficient_data}

  # Part 6, §5.2.2.5: DateTime.MinValue = 1601-01-01T00:00:00Z (tick 0 is nil; tick 1+ is valid)
  defp datetime_min_value do
    # 1601-01-01 is before Unix epoch, so compute from epoch offset
    unix_us = div(0 - @epoch_offset, 10)
    DateTime.from_unix!(unix_us, :microsecond)
  end

  # 5.2.2.6 Guid — Data1(UInt32) + Data2(UInt16) + Data3(UInt16) + Data4(8 bytes)
  # Stored as raw 16 bytes with fields in little-endian per their types
  # GUID string format: Data1(8hex)-Data2(4hex)-Data3(4hex)-Data4[0:1](4hex)-Data4[2:7](12hex)
  # Nullable=Yes, default=all zeros (Table 1)
  def encode_guid(nil), do: <<0::128>>

  def encode_guid(<<d1::binary-8, ?-, d2::binary-4, ?-, d3::binary-4, ?-, d4a::binary-4, ?-, d4b::binary-12>>) do
    encode_guid_from_string(d1, d2, d3, d4a, d4b)
  end

  def encode_guid(%{data1: d1, data2: d2, data3: d3, data4: d4}) do
    <<d1::little-unsigned-32, d2::little-unsigned-16, d3::little-unsigned-16, d4::binary-8>>
  end

  defp encode_guid_from_string(d1_hex, d2_hex, d3_hex, d4a_hex, d4b_hex) do
    d1 = String.to_integer(d1_hex, 16)
    d2 = String.to_integer(d2_hex, 16)
    d3 = String.to_integer(d3_hex, 16)
    d4a = Base.decode16!(String.upcase(d4a_hex))
    d4b = Base.decode16!(String.upcase(d4b_hex))

    <<d1::little-unsigned-32, d2::little-unsigned-16, d3::little-unsigned-16, d4a::binary, d4b::binary>>
  end

  def decode_guid(
        <<d1::little-unsigned-32, d2::little-unsigned-16, d3::little-unsigned-16, d4::binary-8, rest::binary>>
      ) do
    <<d4a::binary-2, d4b::binary-6>> = d4

    guid_str =
      hex(d1, 8) <>
        "-" <>
        hex(d2, 4) <>
        "-" <>
        hex(d3, 4) <>
        "-" <>
        Base.encode16(d4a, case: :upper) <> "-" <> Base.encode16(d4b, case: :upper)

    {:ok, guid_str, rest}
  end

  def decode_guid(_), do: {:error, :insufficient_data}

  defp hex(val, width) do
    val
    |> Integer.to_string(16)
    |> String.pad_leading(width, "0")
    |> String.upcase()
  end

  # 5.2.2.7 ByteString — Int32 length + bytes, -1 = null
  def encode_byte_string(nil), do: <<0xFF, 0xFF, 0xFF, 0xFF>>

  def encode_byte_string(bytes) when is_binary(bytes) do
    len = byte_size(bytes)
    [<<len::little-signed-32>>, bytes]
  end

  def decode_byte_string(<<-1::little-signed-32, rest::binary>>), do: {:ok, nil, rest}

  def decode_byte_string(<<len::little-signed-32, rest::binary>>) when len >= 0 do
    case rest do
      <<bytes::binary-size(^len), remaining::binary>> -> {:ok, bytes, remaining}
      _ -> {:error, :insufficient_data}
    end
  end

  def decode_byte_string(_), do: {:error, :insufficient_data}

  # 5.2.2.11 StatusCode — UInt32
  def encode_status_code(val) when is_integer(val), do: <<val::little-unsigned-32>>

  def decode_status_code(<<val::little-unsigned-32, rest::binary>>), do: {:ok, val, rest}
  def decode_status_code(_), do: {:error, :insufficient_data}

  # 5.2.5 Arrays — Int32 length prefix + elements
  def encode_array(nil), do: <<-1::little-signed-32>>

  def encode_array(list, encode_fn) when is_list(list) do
    len = length(list)
    encoded = Enum.map(list, encode_fn)
    [<<len::little-signed-32>> | encoded]
  end

  def decode_array(<<-1::little-signed-32, rest::binary>>, _decode_fn), do: {:ok, nil, rest}

  def decode_array(<<len::little-signed-32, rest::binary>>, decode_fn) when len >= 0 do
    decode_array_elements(rest, len, [], decode_fn)
  end

  def decode_array(_, _), do: {:error, :insufficient_data}

  defp decode_array_elements(rest, 0, acc, _decode_fn), do: {:ok, Enum.reverse(acc), rest}

  defp decode_array_elements(data, remaining, acc, decode_fn) do
    case decode_fn.(data) do
      {:ok, val, rest} -> decode_array_elements(rest, remaining - 1, [val | acc], decode_fn)
      {:error, _} = err -> err
    end
  end
end
