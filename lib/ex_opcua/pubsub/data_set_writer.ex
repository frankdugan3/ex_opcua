defmodule ExOpcua.PubSub.DataSetWriter do
  @moduledoc """
  DataSetWriter produces DataSetMessages from current variable values.

  Values are provided as `%{NodeId => %Variant{}}`. Each field definition
  maps a name and NodeId; values are looked up by NodeId and encoded as
  Variant fields in a KeyFrame DataSetMessage.
  """

  alias ExOpcua.PubSub.UADP
  alias ExOpcua.Types.Variant

  defstruct [
    :id,
    :name,
    fields: [],
    sequence_number: 1
  ]

  def new(opts) do
    %__MODULE__{
      id: Keyword.fetch!(opts, :id),
      name: Keyword.fetch!(opts, :name),
      fields: Keyword.get(opts, :fields, [])
    }
  end

  @doc """
  Produce a DataSetMessage from current values.

  `values` is a map of `%NodeId{} => %Variant{}`.
  Returns `{updated_writer, %DataSetMessage{}}`.
  The writer's `id` is NOT embedded in the DataSetMessage — it belongs
  in the NetworkMessage PayloadHeader (per Part 14, Table 160).
  """
  def publish(%__MODULE__{} = writer, values) do
    fields =
      Enum.map(writer.fields, fn field_def ->
        case Map.get(values, field_def.node_id) do
          nil -> %Variant{type: :null, value: nil}
          %Variant{} = v -> v
        end
      end)

    ds_msg = %UADP.DataSetMessage{
      sequence_number: writer.sequence_number,
      message_type: :key_frame,
      field_encoding: :variant,
      valid: true,
      fields: fields
    }

    {%{writer | sequence_number: writer.sequence_number + 1}, ds_msg}
  end
end
