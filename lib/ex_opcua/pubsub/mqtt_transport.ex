defmodule ExOpcua.PubSub.MQTTTransport do
  @moduledoc """
  MQTT transport for OPC UA PubSub (Part 14).

  Uses an adapter behaviour so any MQTT client library can be plugged in.
  Messages are UADP-encoded and published/subscribed via MQTT topics
  following the OPC UA PubSub topic structure.
  """

  alias ExOpcua.PubSub.UADP

  defmodule Adapter do
    @moduledoc "Behaviour for pluggable MQTT client adapters."

    @callback connect(opts :: keyword()) :: {:ok, term()} | {:error, term()}
    @callback publish(connection :: term(), topic :: String.t(), payload :: binary()) ::
                :ok | {:error, term()}
    @callback subscribe(connection :: term(), topic :: String.t(), callback :: function()) ::
                :ok | {:error, term()}
    @callback disconnect(connection :: term()) :: :ok
  end

  defstruct [
    :broker_url,
    :topic_prefix,
    :client_id,
    :adapter,
    :connection
  ]

  def new(opts) do
    %__MODULE__{
      broker_url: Keyword.fetch!(opts, :broker_url),
      topic_prefix: Keyword.fetch!(opts, :topic_prefix),
      client_id: Keyword.fetch!(opts, :client_id),
      adapter: Keyword.get(opts, :adapter)
    }
  end

  def build_topic(%__MODULE__{topic_prefix: prefix}, publisher_id, writer_group_id) do
    pub_id_str = extract_publisher_id(publisher_id)
    "#{prefix}/#{pub_id_str}/#{writer_group_id}"
  end

  def encode_payload(%UADP.NetworkMessage{} = msg) do
    {:ok, UADP.encode_network_message(msg)}
  end

  def connect(%__MODULE__{adapter: adapter} = config) do
    case adapter.connect(broker_url: config.broker_url, client_id: config.client_id) do
      {:ok, conn} ->
        {:ok, %{config | connection: conn}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  def publish_message(%__MODULE__{} = transport, %UADP.NetworkMessage{} = msg, writer_group_id) do
    topic = build_topic(transport, msg.publisher_id, writer_group_id)
    {:ok, payload} = encode_payload(msg)
    transport.adapter.publish(transport.connection, topic, payload)
  end

  def subscribe_topic(%__MODULE__{} = transport, publisher_id, writer_group_id, callback) do
    topic = build_topic(transport, publisher_id, writer_group_id)
    transport.adapter.subscribe(transport.connection, topic, callback)
  end

  def disconnect(%__MODULE__{adapter: adapter, connection: conn}) do
    adapter.disconnect(conn)
  end

  defp extract_publisher_id({_type, value}), do: to_string(value)
  defp extract_publisher_id(value), do: to_string(value)
end
