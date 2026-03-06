defmodule ExOpcua.Encoding.VariantTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias ExOpcua.Encoding.Variant, as: VariantEncoding
  alias ExOpcua.Types.{DataValue, LocalizedText, NodeId, QualifiedName, Variant}
  # === Variant (5.2.2.16, Table 25) ===
  alias ExOpcua.Types.DiagnosticInfo

  describe "variant - null" do
    test "encodes null variant" do
      v = %Variant{type: :null}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      assert encoded == <<0x00>>
    end

    test "decodes null variant" do
      {:ok, v, <<>>} = VariantEncoding.decode_variant(<<0x00>>)
      assert v.type == :null
      assert v.value == nil
    end
  end

  describe "variant - scalar primitives" do
    test "boolean true" do
      v = %Variant{type: :boolean, value: true}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      # type_id=1, value=1
      assert encoded == <<1, 1>>
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :boolean
      assert decoded.value == true
    end

    test "int32" do
      v = %Variant{type: :int32, value: 42}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :int32
      assert decoded.value == 42
    end

    test "double" do
      v = %Variant{type: :double, value: 3.14}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :double
      assert_in_delta decoded.value, 3.14, 1.0e-15
    end

    test "string" do
      v = %Variant{type: :string, value: "Hello OPC UA"}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == "Hello OPC UA"
    end

    test "null string" do
      v = %Variant{type: :string, value: nil}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :string
      assert decoded.value == nil
    end

    test "byte_string" do
      v = %Variant{type: :byte_string, value: <<1, 2, 3>>}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == <<1, 2, 3>>
    end

    test "node_id" do
      node_id = NodeId.numeric(2255, 0)
      v = %Variant{type: :node_id, value: node_id}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == node_id
    end

    test "status_code" do
      v = %Variant{type: :status_code, value: 0x80010000}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == 0x80010000
    end

    test "qualified_name" do
      qn = %QualifiedName{namespace_index: 2, name: "Temperature"}
      v = %Variant{type: :qualified_name, value: qn}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == qn
    end

    test "localized_text" do
      lt = %LocalizedText{locale: "en", text: "Hello"}
      v = %Variant{type: :localized_text, value: lt}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value.locale == "en"
      assert decoded.value.text == "Hello"
    end
  end

  describe "variant - arrays" do
    test "int32 array" do
      v = %Variant{type: :int32, value: [1, 2, 3, -4]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :int32
      assert decoded.value == [1, 2, 3, -4]
      assert decoded.dimensions == nil
    end

    test "string array" do
      v = %Variant{type: :string, value: ["a", "b", nil, "c"]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == ["a", "b", nil, "c"]
    end

    test "empty array" do
      v = %Variant{type: :int32, value: []}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == []
    end

    test "encoding mask has array bit set" do
      v = %Variant{type: :int32, value: [1, 2]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      <<mask, _rest::binary>> = encoded
      assert Bitwise.band(mask, 0x80) != 0
      # int32 type id
      assert Bitwise.band(mask, 0x3F) == 6
    end
  end

  describe "variant - forbidden types (Part 6, §5.1.9)" do
    test "E6: scalar Variant-in-Variant is forbidden" do
      inner = %Variant{type: :int32, value: 42}
      outer = %Variant{type: :variant, value: inner}

      assert_raise ArgumentError, fn ->
        IO.iodata_to_binary(VariantEncoding.encode_variant(outer))
      end
    end

    test "E6: array of Variants is allowed" do
      v1 = %Variant{type: :int32, value: 42}
      v2 = %Variant{type: :string, value: "hello"}
      outer = %Variant{type: :variant, value: [v1, v2]}

      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(outer))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :variant
      assert is_list(decoded.value)
    end
  end

  describe "variant - forbidden DiagnosticInfo (E7)" do
    test "scalar DiagnosticInfo in Variant is forbidden" do
      di = %DiagnosticInfo{
        symbolic_id: 1,
        namespace_uri: nil,
        locale: nil,
        localized_text: nil,
        additional_info: nil,
        inner_status_code: nil,
        inner_diagnostic_info: nil
      }

      v = %Variant{type: :diagnostic_info, value: di}

      assert_raise ArgumentError, fn ->
        IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      end
    end
  end

  describe "variant - 1D array dimensions (E8)" do
    test "1D array does not set dimensions flag" do
      v = %Variant{type: :int32, value: [1, 2, 3]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      <<mask, _rest::binary>> = encoded
      # Array flag should be set
      assert Bitwise.band(mask, 0x80) != 0
      # Dimensions flag should NOT be set for 1D
      assert Bitwise.band(mask, 0x40) == 0,
             "1D arrays must not have ArrayDimensions flag set"
    end
  end

  describe "variant - multi-dimensional arrays" do
    test "2x2 matrix of int32" do
      # [2,2,2] written in order: [0,0,0], [0,0,1], [0,1,0], [0,1,1], [1,0,0], [1,0,1], [1,1,0], [1,1,1]
      v = %Variant{type: :int32, value: [1, 2, 3, 4], dimensions: [2, 2]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == [1, 2, 3, 4]
      assert decoded.dimensions == [2, 2]
    end

    test "encoding mask has both array and dimensions bits" do
      v = %Variant{type: :int32, value: [1, 2, 3, 4, 5, 6], dimensions: [2, 3]}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      <<mask, _rest::binary>> = encoded
      # array flag
      assert Bitwise.band(mask, 0x80) != 0
      # dimensions flag
      assert Bitwise.band(mask, 0x40) != 0
    end
  end

  # === DataValue (5.2.2.17, Table 26) ===

  describe "data_value" do
    test "empty (all defaults)" do
      dv = %DataValue{}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      # mask should be 0 (no value, status=0, no timestamps)
      assert encoded == <<0x00>>
      {:ok, decoded, <<>>} = VariantEncoding.decode_data_value(encoded)
      assert decoded.value == nil
      assert decoded.status == 0
    end

    test "value only" do
      variant = %Variant{type: :int32, value: 42}
      dv = %DataValue{value: variant}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      {:ok, decoded, <<>>} = VariantEncoding.decode_data_value(encoded)
      assert decoded.value.type == :int32
      assert decoded.value.value == 42
      assert decoded.status == 0
    end

    test "value with bad status" do
      variant = %Variant{type: :int32, value: 0}
      dv = %DataValue{value: variant, status: 0x80010000}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      {:ok, decoded, <<>>} = VariantEncoding.decode_data_value(encoded)
      assert decoded.value.value == 0
      assert decoded.status == 0x80010000
    end

    test "full data value with timestamps" do
      {:ok, src_ts, _} = DateTime.from_iso8601("2024-06-15T10:30:00Z")
      {:ok, srv_ts, _} = DateTime.from_iso8601("2024-06-15T10:30:01Z")

      dv = %DataValue{
        value: %Variant{type: :double, value: 98.6},
        status: 0,
        source_timestamp: src_ts,
        server_timestamp: srv_ts,
        source_picoseconds: 500,
        server_picoseconds: 100
      }

      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      {:ok, decoded, <<>>} = VariantEncoding.decode_data_value(encoded)
      assert_in_delta decoded.value.value, 98.6, 1.0e-10
      assert DateTime.diff(decoded.source_timestamp, src_ts, :second) == 0
      assert DateTime.diff(decoded.server_timestamp, srv_ts, :second) == 0
      assert decoded.source_picoseconds == 500
      assert decoded.server_picoseconds == 100
    end

    test "encoding mask bits" do
      # Value only -> 0x01
      dv = %DataValue{value: %Variant{type: :boolean, value: true}}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      <<mask, _rest::binary>> = encoded
      assert mask == 0x01

      # Value + status -> 0x03
      dv = %DataValue{value: %Variant{type: :boolean, value: true}, status: 0x80000000}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      <<mask, _rest::binary>> = encoded
      assert mask == 0x03
    end

    test "E9: picoseconds not encoded when corresponding timestamp is nil" do
      # Part 6, §5.2.2.17: picoseconds should only be present when timestamp is present
      dv = %DataValue{
        value: %Variant{type: :int32, value: 1},
        source_timestamp: nil,
        source_picoseconds: 500,
        server_timestamp: ~U[2024-01-01 00:00:00Z],
        server_picoseconds: 100
      }

      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      <<mask, _rest::binary>> = encoded

      # source_timestamp is nil, so source_picoseconds bit should NOT be set
      assert Bitwise.band(mask, 0x10) == 0,
             "Source picoseconds must not be encoded when source_timestamp is nil"

      # server_timestamp is set, so server_picoseconds bit SHOULD be set
      assert Bitwise.band(mask, 0x20) != 0,
             "Server picoseconds should be encoded when server_timestamp is present"
    end

    test "E10: picoseconds >= 10000 clamped to 9999 on decode" do
      # Part 6, §5.2.2.17: picoseconds must be < 10000, decoder must clamp
      dv = %DataValue{
        value: %Variant{type: :int32, value: 1},
        source_timestamp: ~U[2024-01-01 00:00:00Z],
        source_picoseconds: 15_000,
        server_timestamp: ~U[2024-01-01 00:00:00Z],
        server_picoseconds: 99_999
      }

      encoded = IO.iodata_to_binary(VariantEncoding.encode_data_value(dv))
      {:ok, decoded, <<>>} = VariantEncoding.decode_data_value(encoded)

      assert decoded.source_picoseconds <= 9999,
             "Source picoseconds >= 10000 must be clamped to 9999"

      assert decoded.server_picoseconds <= 9999,
             "Server picoseconds >= 10000 must be clamped to 9999"
    end
  end

  # === Property-based ===

  property "variant round-trip for int32 scalars" do
    check all(val <- integer(-2_147_483_648..2_147_483_647)) do
      v = %Variant{type: :int32, value: val}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.type == :int32
      assert decoded.value == val
    end
  end

  property "variant round-trip for string scalars" do
    check all(str <- one_of([constant(nil), string(:printable)])) do
      v = %Variant{type: :string, value: str}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == str
    end
  end

  property "variant round-trip for int32 arrays" do
    check all(vals <- list_of(integer(-2_147_483_648..2_147_483_647), max_length: 20)) do
      v = %Variant{type: :int32, value: vals}
      encoded = IO.iodata_to_binary(VariantEncoding.encode_variant(v))
      {:ok, decoded, <<>>} = VariantEncoding.decode_variant(encoded)
      assert decoded.value == vals
    end
  end
end
