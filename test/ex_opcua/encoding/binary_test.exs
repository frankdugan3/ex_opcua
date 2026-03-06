defmodule ExOpcua.Encoding.BinaryTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias ExOpcua.Encoding.Binary

  # === Boolean (5.2.2.1) ===

  describe "boolean" do
    test "encodes true as <<1>>" do
      assert Binary.encode_boolean(true) == <<1>>
    end

    test "encodes false as <<0>>" do
      assert Binary.encode_boolean(false) == <<0>>
    end

    test "decodes 0 as false" do
      assert Binary.decode_boolean(<<0, 0xFF>>) == {:ok, false, <<0xFF>>}
    end

    test "decodes any non-zero as true" do
      assert Binary.decode_boolean(<<1, 0xFF>>) == {:ok, true, <<0xFF>>}
      assert Binary.decode_boolean(<<42>>) == {:ok, true, <<>>}
    end

    test "decode fails on empty" do
      assert Binary.decode_boolean(<<>>) == {:error, :insufficient_data}
    end

    property "round-trip" do
      check all(val <- boolean()) do
        encoded = Binary.encode_boolean(val)
        assert {:ok, ^val, <<>>} = Binary.decode_boolean(encoded)
      end
    end
  end

  # === Integer Types (5.2.2.2) ===

  describe "sbyte" do
    test "encodes known values" do
      assert Binary.encode_sbyte(0) == <<0>>
      assert Binary.encode_sbyte(-128) == <<128>>
      assert Binary.encode_sbyte(127) == <<127>>
    end

    property "round-trip" do
      check all(val <- integer(-128..127)) do
        encoded = Binary.encode_sbyte(val)
        assert {:ok, ^val, <<>>} = Binary.decode_sbyte(encoded)
      end
    end
  end

  describe "byte" do
    test "encodes known values" do
      assert Binary.encode_byte(0) == <<0>>
      assert Binary.encode_byte(255) == <<255>>
    end

    property "round-trip" do
      check all(val <- integer(0..255)) do
        encoded = Binary.encode_byte(val)
        assert {:ok, ^val, <<>>} = Binary.decode_byte(encoded)
      end
    end
  end

  describe "int16" do
    test "encodes known values" do
      assert Binary.encode_int16(0) == <<0, 0>>
      assert Binary.encode_int16(256) == <<0, 1>>
      assert Binary.encode_int16(-1) == <<0xFF, 0xFF>>
    end

    property "round-trip" do
      check all(val <- integer(-32_768..32_767)) do
        encoded = Binary.encode_int16(val)
        assert {:ok, ^val, <<>>} = Binary.decode_int16(encoded)
      end
    end
  end

  describe "uint16" do
    property "round-trip" do
      check all(val <- integer(0..65_535)) do
        encoded = Binary.encode_uint16(val)
        assert {:ok, ^val, <<>>} = Binary.decode_uint16(encoded)
      end
    end
  end

  describe "int32" do
    test "encodes 1_000_000_000 as per Figure 2 in spec" do
      # 1,000,000,000 = 0x3B9ACA00, little-endian = <<0x00, 0xCA, 0x9A, 0x3B>>
      assert Binary.encode_int32(1_000_000_000) == <<0x00, 0xCA, 0x9A, 0x3B>>
    end

    property "round-trip" do
      check all(val <- integer(-2_147_483_648..2_147_483_647)) do
        encoded = Binary.encode_int32(val)
        assert {:ok, ^val, <<>>} = Binary.decode_int32(encoded)
      end
    end
  end

  describe "uint32" do
    property "round-trip" do
      check all(val <- integer(0..4_294_967_295)) do
        encoded = Binary.encode_uint32(val)
        assert {:ok, ^val, <<>>} = Binary.decode_uint32(encoded)
      end
    end
  end

  describe "int64" do
    property "round-trip" do
      check all(val <- integer(-9_223_372_036_854_775_808..9_223_372_036_854_775_807)) do
        encoded = Binary.encode_int64(val)
        assert {:ok, ^val, <<>>} = Binary.decode_int64(encoded)
      end
    end
  end

  describe "uint64" do
    property "round-trip" do
      check all(val <- integer(0..18_446_744_073_709_551_615)) do
        encoded = Binary.encode_uint64(val)
        assert {:ok, ^val, <<>>} = Binary.decode_uint64(encoded)
      end
    end
  end

  # === Floating Point (5.2.2.3) ===

  describe "float" do
    test "encodes -6.5 as per Figure 3 in spec" do
      # -6.5 = 0xC0D00000, little-endian = <<0x00, 0x00, 0xD0, 0xC0>>
      assert Binary.encode_float(-6.5) == <<0x00, 0x00, 0xD0, 0xC0>>
    end

    property "round-trip" do
      check all(val <- float(min: -1.0e30, max: 1.0e30)) do
        encoded = Binary.encode_float(val)
        {:ok, decoded, <<>>} = Binary.decode_float(encoded)
        # Float32 has limited precision
        assert_in_delta val, decoded, abs(val) * 1.0e-6 + 1.0e-38
      end
    end
  end

  describe "double" do
    property "round-trip" do
      check all(val <- float(min: -1.0e100, max: 1.0e100)) do
        encoded = Binary.encode_double(val)
        assert {:ok, ^val, <<>>} = Binary.decode_double(encoded)
      end
    end
  end

  # === String (5.2.2.4) ===

  describe "string" do
    test "encodes '水Boy' as per Figure 4 in spec" do
      # "水Boy" in UTF-8: 水 = E6 B0 B4, B = 42, o = 6F, y = 79 = 6 bytes
      encoded = IO.iodata_to_binary(Binary.encode_string("水Boy"))
      assert encoded == <<6, 0, 0, 0, 0xE6, 0xB0, 0xB4, 0x42, 0x6F, 0x79>>
    end

    test "encodes null string" do
      assert Binary.encode_string(nil) == <<0xFF, 0xFF, 0xFF, 0xFF>>
    end

    test "encodes empty string" do
      encoded = IO.iodata_to_binary(Binary.encode_string(""))
      assert encoded == <<0, 0, 0, 0>>
    end

    test "decodes null string" do
      assert Binary.decode_string(<<0xFF, 0xFF, 0xFF, 0xFF>>) == {:ok, nil, <<>>}
    end

    property "round-trip" do
      check all(str <- string(:printable)) do
        encoded = IO.iodata_to_binary(Binary.encode_string(str))
        assert {:ok, ^str, <<>>} = Binary.decode_string(encoded)
      end
    end
  end

  # === DateTime (5.2.2.5) ===

  describe "date_time" do
    test "encodes nil as zero" do
      assert Binary.encode_date_time(nil) == <<0, 0, 0, 0, 0, 0, 0, 0>>
    end

    test "round-trip with known date" do
      {:ok, dt, _} = DateTime.from_iso8601("2024-01-15T10:30:00Z")
      encoded = Binary.encode_date_time(dt)
      assert {:ok, decoded, <<>>} = Binary.decode_date_time(encoded)
      # DateTime precision is microseconds
      assert DateTime.diff(decoded, dt, :microsecond) == 0
    end

    test "decodes zero ticks as nil" do
      assert {:ok, nil, <<>>} = Binary.decode_date_time(<<0, 0, 0, 0, 0, 0, 0, 0>>)
    end

    # E1: DateTime.MinValue (1601-01-01) must NOT be conflated with nil
    test "E1: DateTime.MinValue (1 tick) round-trips as a DateTime, not nil" do
      # 1 tick = 100ns after 1601-01-01T00:00:00Z — a valid DateTime, not nil
      min_value_ticks = 1
      encoded = <<min_value_ticks::little-signed-64>>
      assert {:ok, decoded, <<>>} = Binary.decode_date_time(encoded)
      # Must decode to a DateTime, not nil
      assert %DateTime{} = decoded
    end

    test "E1: epoch offset ticks (1970-01-01) round-trips correctly" do
      # The epoch offset is 116_444_736_000_000_000 ticks = 1970-01-01T00:00:00Z
      epoch = ~U[1970-01-01 00:00:00Z]
      encoded = Binary.encode_date_time(epoch)
      assert {:ok, decoded, <<>>} = Binary.decode_date_time(encoded)
      assert DateTime.diff(decoded, epoch, :microsecond) == 0
    end

    test "E5: DateTime 9999-12-31 round-trips without overflow" do
      # Part 6, §5.2.2.5: max representable date is 9999-12-31T23:59:59Z
      far_future = ~U[9999-12-31 23:59:59Z]
      encoded = Binary.encode_date_time(far_future)
      assert {:ok, decoded, <<>>} = Binary.decode_date_time(encoded)
      assert %DateTime{} = decoded
      assert DateTime.diff(decoded, far_future, :second) == 0
    end

    test "E5: ticks at Int64.MaxValue decode as DateTime, not crash" do
      # Part 6, §5.2.2.5: Int64.MaxValue is a valid tick value
      max_int64 = 0x7FFFFFFFFFFFFFFF
      encoded = <<max_int64::little-signed-64>>
      assert {:ok, decoded, <<>>} = Binary.decode_date_time(encoded)
      assert %DateTime{} = decoded
    end
  end

  # === Guid (5.2.2.6) ===

  describe "guid" do
    test "encodes GUID from spec Figure 5" do
      # "72962B91-FA75-4AE6-8D28-B404DC7DAF63"
      # Data1 = 72962B91 -> little-endian: 91 2B 96 72
      # Data2 = FA75 -> little-endian: 75 FA
      # Data3 = 4AE6 -> little-endian: E6 4A
      # Data4 = 8D28B404DC7DAF63 -> raw bytes
      encoded = Binary.encode_guid("72962B91-FA75-4AE6-8D28-B404DC7DAF63")

      assert encoded ==
               <<0x91, 0x2B, 0x96, 0x72, 0x75, 0xFA, 0xE6, 0x4A, 0x8D, 0x28, 0xB4, 0x04, 0xDC, 0x7D, 0xAF, 0x63>>
    end

    test "round-trip" do
      guid = "C496578A-0DFE-4B8F-870A-745238C6AEAE"
      encoded = Binary.encode_guid(guid)
      assert {:ok, decoded, <<>>} = Binary.decode_guid(encoded)
      assert String.upcase(decoded) == String.upcase(guid)
    end
  end

  # === ByteString (5.2.2.7) ===

  describe "byte_string" do
    test "encodes null" do
      assert Binary.encode_byte_string(nil) == <<0xFF, 0xFF, 0xFF, 0xFF>>
    end

    test "decodes null" do
      assert Binary.decode_byte_string(<<0xFF, 0xFF, 0xFF, 0xFF>>) == {:ok, nil, <<>>}
    end

    property "round-trip" do
      check all(bytes <- binary()) do
        encoded = IO.iodata_to_binary(Binary.encode_byte_string(bytes))
        assert {:ok, ^bytes, <<>>} = Binary.decode_byte_string(encoded)
      end
    end
  end

  # === StatusCode (5.2.2.11) ===

  describe "status_code" do
    test "encodes Good (0x00000000)" do
      assert Binary.encode_status_code(0) == <<0, 0, 0, 0>>
    end

    test "round-trip" do
      # Bad_NodeIdUnknown = 0x80340000
      val = 0x80340000
      encoded = Binary.encode_status_code(val)
      assert {:ok, ^val, <<>>} = Binary.decode_status_code(encoded)
    end
  end

  # === Arrays (5.2.5) ===

  describe "arrays" do
    test "encodes null array" do
      assert Binary.encode_array(nil) == <<0xFF, 0xFF, 0xFF, 0xFF>>
    end

    test "encodes empty array" do
      encoded = IO.iodata_to_binary(Binary.encode_array([], &Binary.encode_int32/1))
      assert encoded == <<0, 0, 0, 0>>
    end

    test "round-trip int32 array" do
      list = [1, 2, 3, -4]
      encoded = IO.iodata_to_binary(Binary.encode_array(list, &Binary.encode_int32/1))
      assert {:ok, ^list, <<>>} = Binary.decode_array(encoded, &Binary.decode_int32/1)
    end

    test "decodes null array" do
      assert {:ok, nil, <<>>} =
               Binary.decode_array(<<0xFF, 0xFF, 0xFF, 0xFF>>, &Binary.decode_int32/1)
    end
  end

  # === Float/Double NaN and Infinity (5.2.2.3, E2) ===

  describe "float NaN/Infinity (Part 6, 5.2.2.3)" do
    test "encode :nan produces IEEE quiet NaN" do
      encoded = Binary.encode_float(:nan)
      # quiet NaN: 0xFFC00000 little-endian = <<0x00, 0x00, 0xC0, 0xFF>>
      assert encoded == <<0x00, 0x00, 0xC0, 0xFF>>
    end

    test "encode :positive_infinity" do
      encoded = Binary.encode_float(:positive_infinity)
      assert encoded == <<0x00, 0x00, 0x80, 0x7F>>
    end

    test "encode :negative_infinity" do
      encoded = Binary.encode_float(:negative_infinity)
      assert encoded == <<0x00, 0x00, 0x80, 0xFF>>
    end

    test "decode NaN bytes does not crash" do
      nan_bytes = <<0x00, 0x00, 0xC0, 0xFF>>
      assert {:ok, :nan, <<>>} = Binary.decode_float(nan_bytes)
    end

    test "decode +Infinity bytes" do
      inf_bytes = <<0x00, 0x00, 0x80, 0x7F>>
      assert {:ok, :positive_infinity, <<>>} = Binary.decode_float(inf_bytes)
    end

    test "decode -Infinity bytes" do
      neg_inf_bytes = <<0x00, 0x00, 0x80, 0xFF>>
      assert {:ok, :negative_infinity, <<>>} = Binary.decode_float(neg_inf_bytes)
    end
  end

  describe "double NaN/Infinity" do
    test "encode :nan produces IEEE quiet NaN" do
      encoded = Binary.encode_double(:nan)
      assert encoded == <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0xFF>>
    end

    test "decode NaN bytes does not crash" do
      nan_bytes = <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0xFF>>
      assert {:ok, :nan, <<>>} = Binary.decode_double(nan_bytes)
    end

    test "decode +Infinity bytes" do
      inf_bytes = <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x7F>>
      assert {:ok, :positive_infinity, <<>>} = Binary.decode_double(inf_bytes)
    end

    test "decode -Infinity bytes" do
      neg_inf_bytes = <<0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0xFF>>
      assert {:ok, :negative_infinity, <<>>} = Binary.decode_double(neg_inf_bytes)
    end
  end

  # === Guid nil encoding (E11) ===

  describe "guid nil encoding" do
    test "encodes nil guid as 16 zero bytes" do
      encoded = Binary.encode_guid(nil)
      assert encoded == <<0::128>>
    end

    test "round-trips nil guid" do
      encoded = Binary.encode_guid(nil)
      {:ok, decoded, <<>>} = Binary.decode_guid(encoded)
      assert decoded == "00000000-0000-0000-0000-000000000000"
    end
  end

  # === Decode error handling ===

  describe "insufficient data" do
    test "all decoders return error on empty binary" do
      assert Binary.decode_sbyte(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_byte(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_int16(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_uint16(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_int32(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_uint32(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_int64(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_uint64(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_float(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_double(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_string(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_guid(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_byte_string(<<>>) == {:error, :insufficient_data}
      assert Binary.decode_status_code(<<>>) == {:error, :insufficient_data}
    end

    test "decoders preserve trailing data" do
      {:ok, 42, rest} = Binary.decode_int32(<<42, 0, 0, 0, 0xFF>>)
      assert rest == <<0xFF>>
    end
  end
end
