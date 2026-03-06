defmodule ExOpcua.Codegen.GeneratedTypesRoundtripTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Types.{DataValue, LocalizedText, QualifiedName, Variant}
  alias ExOpcua.Types.{DiagnosticInfo, ExpandedNodeId, ExtensionObject, NodeId}
  alias ExOpcua.Types.Generated

  # Builds a valid default value for a given field type descriptor
  defp default_value({:primitive, :boolean}, _array), do: false
  defp default_value({:primitive, :sbyte}, _array), do: 0
  defp default_value({:primitive, :byte}, _array), do: 0
  defp default_value({:primitive, :int16}, _array), do: 0
  defp default_value({:primitive, :uint16}, _array), do: 0
  defp default_value({:primitive, :int32}, _array), do: 0
  defp default_value({:primitive, :uint32}, _array), do: 0
  defp default_value({:primitive, :int64}, _array), do: 0
  defp default_value({:primitive, :uint64}, _array), do: 0
  defp default_value({:primitive, :float}, _array), do: 0.0
  defp default_value({:primitive, :double}, _array), do: 0.0
  defp default_value({:primitive, :string}, _array), do: nil
  defp default_value({:primitive, :date_time}, _array), do: ~U[2024-01-01 00:00:00Z]
  defp default_value({:primitive, :guid}, _array), do: "00000000-0000-0000-0000-000000000000"
  defp default_value({:primitive, :byte_string}, _array), do: nil
  defp default_value({:primitive, :status_code}, _array), do: 0
  defp default_value({:builtin, :node_id}, _array), do: NodeId.numeric(0, 0)
  defp default_value({:builtin, :expanded_node_id}, _array), do: %ExpandedNodeId{node_id: NodeId.numeric(0, 0)}
  defp default_value({:builtin, :qualified_name}, _array), do: %QualifiedName{namespace_index: 0, name: nil}
  defp default_value({:builtin, :localized_text}, _array), do: %LocalizedText{}

  defp default_value({:builtin, :extension_object}, _array),
    do: %ExtensionObject{type_id: NodeId.numeric(0, 0), encoding: :none}

  defp default_value({:builtin, :diagnostic_info}, _array), do: %DiagnosticInfo{}
  defp default_value({:builtin, :data_value}, _array), do: %DataValue{}
  defp default_value({:builtin, :variant}, _array), do: %Variant{type: nil, value: nil}

  defp default_value({:generated, mod}, _array) do
    Code.ensure_loaded(mod)

    if function_exported?(mod, :field_defs, 0) do
      build_struct(mod)
    else
      [{first_atom, _} | _] = mod.values()
      first_atom
    end
  end

  defp build_struct(mod) do
    field_defs = mod.field_defs()

    fields =
      Enum.map(field_defs, fn {atom, type, is_array} ->
        value =
          if !is_array do
            default_value(type, false)
          end

        {atom, value}
      end)

    struct!(mod, fields)
  end

  describe "generated struct round-trips" do
    for mod <- Generated.struct_modules() do
      mod_name = mod |> Module.split() |> List.last()

      @tag :generated_roundtrip
      test "#{mod_name} encode/decode round-trip" do
        mod = unquote(mod)

        instance = build_struct(mod)
        encoded = IO.iodata_to_binary(mod.encode(instance))
        assert {:ok, decoded, ""} = mod.decode(encoded)
        assert decoded.__struct__ == mod

        # Re-encode to verify stability
        re_encoded = IO.iodata_to_binary(mod.encode(decoded))
        assert re_encoded == encoded
      end
    end
  end

  describe "generated enum round-trips" do
    for mod <- Generated.enum_modules() do
      mod_name = mod |> Module.split() |> List.last()

      @tag :generated_roundtrip
      test "#{mod_name} encode/decode all values" do
        mod = unquote(mod)
        values = mod.values()

        for {atom, _int_val} <- values do
          encoded = IO.iodata_to_binary(mod.encode(atom))
          assert {:ok, ^atom, ""} = mod.decode(encoded)
        end
      end
    end
  end
end
