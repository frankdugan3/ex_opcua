defmodule ExOpcua.PubSub.ReaderGroup do
  @moduledoc """
  ReaderGroup manages DataSetReaders and dispatches incoming
  NetworkMessages to matching readers.

  Writer IDs come from the PayloadHeader, matched positionally
  to the DataSetMessages in the Payload.
  """

  alias ExOpcua.PubSub.{DataSetReader, UADP}

  defstruct [
    :name,
    readers: []
  ]

  def new(opts) do
    %__MODULE__{
      name: Keyword.fetch!(opts, :name),
      readers: Keyword.get(opts, :readers, [])
    }
  end

  @doc """
  Process an incoming NetworkMessage and dispatch to matching readers.

  Returns `{:ok, all_updates}` where all_updates is a list of
  `{target_node_id, %Variant{}}` tuples from all matching readers.
  """
  def process_network_message(%__MODULE__{} = group, %UADP.NetworkMessage{} = net_msg) do
    # Pair each DataSetMessage with its writer_id from the PayloadHeader.
    # If no PayloadHeader, writer_id defaults to 0 per spec.
    paired =
      if net_msg.payload_header do
        Enum.zip(net_msg.payload_header, net_msg.dataset_messages)
      else
        Enum.map(net_msg.dataset_messages, fn ds -> {0, ds} end)
      end

    all_updates =
      Enum.flat_map(paired, fn {writer_id, ds_msg} ->
        group.readers
        |> matching_readers(writer_id, net_msg.publisher_id)
        |> Enum.flat_map(&process_reader(&1, writer_id, ds_msg))
      end)

    {:ok, all_updates}
  end

  defp matching_readers(readers, writer_id, publisher_id) do
    Enum.filter(readers, fn reader ->
      reader.data_set_writer_id == writer_id and
        reader.publisher_id == publisher_id
    end)
  end

  defp process_reader(reader, writer_id, ds_msg) do
    case DataSetReader.process(reader, writer_id, ds_msg) do
      {:ok, updates} -> updates
      {:error, _} -> []
    end
  end
end
