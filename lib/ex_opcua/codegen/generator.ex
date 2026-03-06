defmodule ExOpcua.Codegen.Generator do
  @moduledoc """
  Generates Elixir modules from parsed BSD type definitions.

  For each StructuredType, generates a module under ExOpcua.Types.Generated
  with a defstruct matching the fields and encode/decode functions.

  For each EnumeratedType, generates a module with atom<->int32 mapping.
  """

  alias ExOpcua.Codegen.BsdParser
  alias ExOpcua.Types.Generated

  @bsd_path Path.join([__DIR__, "..", "..", "..", "priv", "schemas", "Opc.Ua.Types.bsd"])

  # Maps BSD type names to Elixir encoding primitives
  @primitive_types %{
    "opc:Boolean" => :boolean,
    "opc:SByte" => :sbyte,
    "opc:Byte" => :byte,
    "opc:Int16" => :int16,
    "opc:UInt16" => :uint16,
    "opc:Int32" => :int32,
    "opc:UInt32" => :uint32,
    "opc:Int64" => :int64,
    "opc:UInt64" => :uint64,
    "opc:Float" => :float,
    "opc:Double" => :double,
    "opc:String" => :string,
    "opc:CharArray" => :string,
    "opc:DateTime" => :date_time,
    "opc:Guid" => :guid,
    "opc:ByteString" => :byte_string,
    "ua:StatusCode" => :status_code,
    "ua:XmlElement" => :string
  }

  @builtin_complex_types %{
    "ua:NodeId" => :node_id,
    "ua:ExpandedNodeId" => :expanded_node_id,
    "ua:QualifiedName" => :qualified_name,
    "ua:LocalizedText" => :localized_text,
    "ua:ExtensionObject" => :extension_object,
    "ua:DiagnosticInfo" => :diagnostic_info,
    "ua:DataValue" => :data_value,
    "ua:Variant" => :variant
  }

  def generate_all(path \\ @bsd_path) do
    {structured, enums} = BsdParser.parse(path)

    enum_modules = Enum.map(enums, &create_enum_module/1)
    struct_modules = Enum.map(structured, &create_struct_module/1)

    {struct_modules, enum_modules}
  end

  def resolve_type(type_name) do
    cond do
      Map.has_key?(@primitive_types, type_name) ->
        {:primitive, Map.fetch!(@primitive_types, type_name)}

      Map.has_key?(@builtin_complex_types, type_name) ->
        {:builtin, Map.fetch!(@builtin_complex_types, type_name)}

      String.starts_with?(type_name, "tns:") ->
        {:generated, String.trim_leading(type_name, "tns:")}

      String.starts_with?(type_name, "ua:") ->
        {:generated, String.trim_leading(type_name, "ua:")}

      true ->
        {:unknown, type_name}
    end
  end

  def module_name(type_name) do
    Module.concat(Generated, type_name)
  end

  def field_atom(name) do
    name
    |> Macro.underscore()
    |> String.to_atom()
  end

  # --- Enum module creation ---

  defp create_enum_module(%{name: name, values: values, doc: doc}) do
    mod = module_name(name)

    value_pairs =
      Enum.map(values, fn {val_name, val_int} ->
        {val_name |> Macro.underscore() |> String.to_atom(), val_int}
      end)

    escaped_pairs = Macro.escape(value_pairs)

    contents =
      quote do
        @moduledoc unquote(doc)
        alias ExOpcua.Encoding.Binary

        @value_pairs unquote(escaped_pairs)

        def values, do: unquote(escaped_pairs)

        for {atom, int_val} <- @value_pairs do
          @atom atom
          @int_val int_val
          def encode(@atom), do: Binary.encode_int32(@int_val)
        end

        def encode(val) when is_integer(val), do: Binary.encode_int32(val)

        def decode(data) do
          with {:ok, val, rest} <- Binary.decode_int32(data) do
            {:ok, from_int(val), rest}
          end
        end

        for {atom, int_val} <- @value_pairs do
          @atom atom
          @int_val int_val
          defp from_int(@int_val), do: @atom
        end

        defp from_int(val), do: val
      end

    Module.create(mod, contents, Macro.Env.location(__ENV__))
    mod
  end

  # --- Struct module creation ---

  defp create_struct_module(%{name: name, fields: fields, doc: doc}) do
    mod = module_name(name)

    field_defs =
      fields
      |> Enum.reject(fn f -> f.type_name == nil end)
      |> Enum.map(fn f ->
        atom = field_atom(f.name)

        type =
          case resolve_type(f.type_name) do
            {:generated, gen_name} -> {:generated, module_name(gen_name)}
            other -> other
          end

        {atom, type, f.is_array}
      end)

    struct_fields = Enum.map(field_defs, &elem(&1, 0))

    escaped_field_defs = Macro.escape(field_defs)

    contents =
      quote do
        @moduledoc unquote(doc)
        alias ExOpcua.Codegen.Runtime

        defstruct unquote(struct_fields)

        @field_defs unquote(escaped_field_defs)

        def field_defs, do: unquote(escaped_field_defs)

        def encode(%__MODULE__{} = val) do
          Runtime.encode_struct(val, @field_defs)
        end

        def decode(data) do
          Runtime.decode_struct(data, @field_defs, __MODULE__)
        end
      end

    Module.create(mod, contents, Macro.Env.location(__ENV__))
    mod
  end
end
