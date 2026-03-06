defmodule ExOpcua.PubSub.DataSetReader do
  @moduledoc """
  DataSetReader processes incoming DataSetMessages and maps field values
  to target nodes in the address space.

  Field mapping is positional: field 0 in the DataSetMessage maps to
  field 0 in the reader's field list (for KeyFrame messages).
  """

  alias ExOpcua.PubSub.UADP

  defstruct [
    :name,
    :publisher_id,
    :writer_group_id,
    :data_set_writer_id,
    fields: []
  ]

  def new(opts) do
    %__MODULE__{
      name: Keyword.fetch!(opts, :name),
      publisher_id: Keyword.fetch!(opts, :publisher_id),
      writer_group_id: Keyword.fetch!(opts, :writer_group_id),
      data_set_writer_id: Keyword.fetch!(opts, :data_set_writer_id),
      fields: Keyword.get(opts, :fields, [])
    }
  end

  @doc """
  Process an incoming DataSetMessage paired with its writer_id
  (from the NetworkMessage PayloadHeader).

  Returns `{:ok, updates}` where updates is a list of
  `{target_node_id, %Variant{}}` tuples, or `{:error, reason}`.
  """
  def process(%__MODULE__{data_set_writer_id: id} = reader, id, %UADP.DataSetMessage{} = ds_msg) do
    updates =
      ds_msg.fields
      |> Enum.zip(reader.fields)
      |> Enum.map(fn {variant, field_def} -> {field_def.target_node_id, variant} end)

    {:ok, updates}
  end

  def process(%__MODULE__{}, _writer_id, %UADP.DataSetMessage{}) do
    {:error, :writer_mismatch}
  end
end
