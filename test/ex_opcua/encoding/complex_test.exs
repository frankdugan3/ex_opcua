defmodule ExOpcua.Encoding.ComplexTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise

  alias ExOpcua.Encoding.Complex
  alias ExOpcua.Types.{DiagnosticInfo, ExtensionObject, LocalizedText, QualifiedName}
  alias ExOpcua.Types.NodeId

  # === QualifiedName (5.2.2.13, Table 22) ===

  describe "qualified_name" do
    test "encodes ns=0, name='BrowseName'" do
      qn = %QualifiedName{namespace_index: 0, name: "BrowseName"}
      encoded = IO.iodata_to_binary(Complex.encode_qualified_name(qn))
      {:ok, decoded, <<>>} = Complex.decode_qualified_name(encoded)
      assert decoded.namespace_index == 0
      assert decoded.name == "BrowseName"
    end

    test "encodes null name" do
      qn = %QualifiedName{namespace_index: 2, name: nil}
      encoded = IO.iodata_to_binary(Complex.encode_qualified_name(qn))
      {:ok, decoded, <<>>} = Complex.decode_qualified_name(encoded)
      assert decoded.namespace_index == 2
      assert decoded.name == nil
    end

    property "round-trip" do
      check all(
              ns <- integer(0..65_535),
              name <- one_of([constant(nil), string(:printable)])
            ) do
        qn = %QualifiedName{namespace_index: ns, name: name}
        encoded = IO.iodata_to_binary(Complex.encode_qualified_name(qn))
        {:ok, decoded, <<>>} = Complex.decode_qualified_name(encoded)
        assert decoded == qn
      end
    end
  end

  # === LocalizedText (5.2.2.14, Table 23) ===

  describe "localized_text" do
    test "both locale and text present" do
      lt = %LocalizedText{locale: "en-US", text: "Hello World"}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      {:ok, decoded, <<>>} = Complex.decode_localized_text(encoded)
      assert decoded.locale == "en-US"
      assert decoded.text == "Hello World"
    end

    test "only text present" do
      lt = %LocalizedText{locale: nil, text: "Hello"}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      {:ok, decoded, <<>>} = Complex.decode_localized_text(encoded)
      assert decoded.locale == nil
      assert decoded.text == "Hello"
    end

    test "neither present" do
      lt = %LocalizedText{locale: nil, text: nil}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      # Should be just the mask byte 0x00
      assert encoded == <<0x00>>
      {:ok, decoded, <<>>} = Complex.decode_localized_text(encoded)
      assert decoded.locale == nil
      assert decoded.text == nil
    end

    test "encoding mask bits are correct" do
      # locale only = 0x01
      lt = %LocalizedText{locale: "en", text: nil}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      <<mask, _rest::binary>> = encoded
      assert mask == 0x01

      # text only = 0x02
      lt = %LocalizedText{locale: nil, text: "Hello"}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      <<mask, _rest::binary>> = encoded
      assert mask == 0x02

      # both = 0x03
      lt = %LocalizedText{locale: "en", text: "Hello"}
      encoded = IO.iodata_to_binary(Complex.encode_localized_text(lt))
      <<mask, _rest::binary>> = encoded
      assert mask == 0x03
    end
  end

  # === DiagnosticInfo (5.2.2.12, Table 21) ===

  describe "diagnostic_info" do
    test "empty (all nil)" do
      di = %DiagnosticInfo{}
      encoded = IO.iodata_to_binary(Complex.encode_diagnostic_info(di))
      assert encoded == <<0x00>>
      {:ok, decoded, <<>>} = Complex.decode_diagnostic_info(encoded)
      assert decoded == di
    end

    test "with symbolic_id only" do
      di = %DiagnosticInfo{symbolic_id: 42}
      encoded = IO.iodata_to_binary(Complex.encode_diagnostic_info(di))
      <<mask, _rest::binary>> = encoded
      assert (mask &&& 0x01) != 0
      {:ok, decoded, <<>>} = Complex.decode_diagnostic_info(encoded)
      assert decoded.symbolic_id == 42
    end

    test "with all scalar fields" do
      di = %DiagnosticInfo{
        symbolic_id: 1,
        namespace_uri: 2,
        localized_text: 3,
        locale: 4,
        additional_info: "some detail",
        inner_status_code: 0x80010000
      }

      encoded = IO.iodata_to_binary(Complex.encode_diagnostic_info(di))
      {:ok, decoded, <<>>} = Complex.decode_diagnostic_info(encoded)
      assert decoded.symbolic_id == 1
      assert decoded.namespace_uri == 2
      assert decoded.localized_text == 3
      assert decoded.locale == 4
      assert decoded.additional_info == "some detail"
      assert decoded.inner_status_code == 0x80010000
      assert decoded.inner_diagnostic_info == nil
    end

    test "with nested inner diagnostic info" do
      inner = %DiagnosticInfo{symbolic_id: 99, additional_info: "inner detail"}

      di = %DiagnosticInfo{
        symbolic_id: 1,
        inner_status_code: 0x80020000,
        inner_diagnostic_info: inner
      }

      encoded = IO.iodata_to_binary(Complex.encode_diagnostic_info(di))
      {:ok, decoded, <<>>} = Complex.decode_diagnostic_info(encoded)
      assert decoded.symbolic_id == 1
      assert decoded.inner_diagnostic_info.symbolic_id == 99
      assert decoded.inner_diagnostic_info.additional_info == "inner detail"
    end
  end

  describe "DiagnosticInfo nesting depth limit (Part 6, 5.2.2.12, E4)" do
    test "rejects deeply nested DiagnosticInfo" do
      # Part 6, 5.2.2.12: "Decoders shall support at least 4 recursion levels
      # and are not expected to support more than 10."
      # Build a binary with 20 levels of nesting
      inner_most = <<0x00>>

      deeply_nested =
        Enum.reduce(1..20, inner_most, fn _, inner ->
          # encoding mask 0x40 = inner_diagnostic_info present
          <<0x40>> <> inner
        end)

      assert {:error, :max_nesting_exceeded} = Complex.decode_diagnostic_info(deeply_nested)
    end

    test "accepts 4 levels of nesting" do
      inner = %DiagnosticInfo{symbolic_id: 4}

      di =
        Enum.reduce(3..1//-1, inner, fn i, inner_di ->
          %DiagnosticInfo{symbolic_id: i, inner_diagnostic_info: inner_di}
        end)

      encoded = IO.iodata_to_binary(Complex.encode_diagnostic_info(di))
      assert {:ok, decoded, <<>>} = Complex.decode_diagnostic_info(encoded)
      assert decoded.symbolic_id == 1
      assert decoded.inner_diagnostic_info.inner_diagnostic_info.inner_diagnostic_info.symbolic_id == 4
    end
  end

  # === ExtensionObject (5.2.2.15, Table 24) ===

  describe "extension_object" do
    test "no body" do
      ext = %ExtensionObject{type_id: NodeId.numeric(0), encoding: :none}
      encoded = IO.iodata_to_binary(Complex.encode_extension_object(ext))
      {:ok, decoded, <<>>} = Complex.decode_extension_object(encoded)
      assert decoded.encoding == :none
      assert decoded.body == nil
    end

    test "binary body" do
      body = <<1, 2, 3, 4, 5>>

      ext = %ExtensionObject{
        type_id: NodeId.numeric(339, 0),
        encoding: :binary,
        body: body
      }

      encoded = IO.iodata_to_binary(Complex.encode_extension_object(ext))
      {:ok, decoded, <<>>} = Complex.decode_extension_object(encoded)
      assert decoded.type_id.value == 339
      assert decoded.encoding == :binary
      assert decoded.body == body
    end

    test "xml body" do
      body = "<Value>42</Value>"

      ext = %ExtensionObject{
        type_id: NodeId.numeric(340, 0),
        encoding: :xml,
        body: body
      }

      encoded = IO.iodata_to_binary(Complex.encode_extension_object(ext))
      {:ok, decoded, <<>>} = Complex.decode_extension_object(encoded)
      assert decoded.encoding == :xml
      assert decoded.body == body
    end

    test "preserves trailing data" do
      ext = %ExtensionObject{type_id: NodeId.numeric(1), encoding: :none}
      encoded = IO.iodata_to_binary(Complex.encode_extension_object(ext)) <> <<0xFF>>
      {:ok, _decoded, rest} = Complex.decode_extension_object(encoded)
      assert rest == <<0xFF>>
    end
  end
end
