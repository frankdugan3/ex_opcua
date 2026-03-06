defmodule ExOpcua.PubSub.WriterGroup do
  @moduledoc """
  WriterGroup aggregates DataSetWriters and produces NetworkMessages.

  Per Part 14, the PayloadHeader contains the DataSetWriterIds, and
  the Payload contains the corresponding DataSetMessages in order.
  """

  alias ExOpcua.PubSub.{DataSetWriter, UADP}

  defstruct [
    :id,
    :name,
    :publisher_id,
    publishing_interval: 1000.0,
    writers: [],
    sequence_number: 1
  ]

  def new(opts) do
    %__MODULE__{
      id: Keyword.fetch!(opts, :id),
      name: Keyword.fetch!(opts, :name),
      publishing_interval: Keyword.get(opts, :publishing_interval, 1000.0),
      publisher_id: Keyword.get(opts, :publisher_id, {:uint16, 0}),
      writers: Keyword.get(opts, :writers, [])
    }
  end

  @doc """
  Publish all writers and produce a NetworkMessage.

  `values` is a map of `%NodeId{} => %Variant{}`.
  """
  def publish(%__MODULE__{} = group, values) do
    {updated_writers, results} =
      Enum.map_reduce(group.writers, [], fn writer, acc ->
        {updated_writer, ds_msg} = DataSetWriter.publish(writer, values)
        {updated_writer, [{writer.id, ds_msg} | acc]}
      end)

    results = Enum.reverse(results)
    writer_ids = Enum.map(results, &elem(&1, 0))
    ds_messages = Enum.map(results, &elem(&1, 1))

    net_msg = %UADP.NetworkMessage{
      version: 1,
      publisher_id: group.publisher_id,
      group_header: %UADP.GroupHeader{
        writer_group_id: group.id,
        group_version: 0,
        network_message_number: 1,
        sequence_number: group.sequence_number
      },
      payload_header: writer_ids,
      dataset_messages: ds_messages
    }

    {%{group | writers: updated_writers, sequence_number: group.sequence_number + 1}, net_msg}
  end
end
