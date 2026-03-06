defmodule ExOpcua.Protocol.Connection do
  @moduledoc """
  OPC UA TCP connection state machine using :gen_statem.
  Per Part 6, Section 7.1.3.

  Manages the connection lifecycle:
  1. :connecting — TCP socket opened, sending HEL
  2. :awaiting_ack — HEL sent, waiting for ACK/ERR
  3. :open — ACK received, connection ready for secure channel messages
  4. :error — ERR received or connection failed

  The connection handles buffering of incoming TCP data and
  reassembly of complete UACP messages.
  """

  @behaviour :gen_statem

  alias ExOpcua.Protocol.Transport

  @default_receive_buffer_size 65_535
  @default_send_buffer_size 65_535
  @default_max_message_size 0
  @default_max_chunk_count 0
  @connect_timeout 10_000
  @handshake_timeout 10_000

  defstruct [
    :socket,
    :host,
    :port,
    :endpoint_url,
    :caller,
    :last_error,
    buffer: <<>>,
    receive_buffer_size: @default_receive_buffer_size,
    send_buffer_size: @default_send_buffer_size,
    max_message_size: @default_max_message_size,
    max_chunk_count: @default_max_chunk_count,
    connect_timeout: @connect_timeout,
    handshake_timeout: @handshake_timeout
  ]

  # --- Public API ---

  def start_link(opts) do
    host = Keyword.fetch!(opts, :host)
    port = Keyword.fetch!(opts, :port)
    endpoint_url = Keyword.fetch!(opts, :endpoint_url)

    data = %__MODULE__{
      host: host,
      port: port,
      endpoint_url: endpoint_url,
      connect_timeout: Keyword.get(opts, :connect_timeout, @connect_timeout),
      handshake_timeout: Keyword.get(opts, :handshake_timeout, @handshake_timeout)
    }

    case :gen_statem.start_link(__MODULE__, data, []) do
      {:ok, pid} -> {:ok, pid}
      {:error, {:shutdown, reason}} -> {:error, reason}
      {:error, _} = err -> err
    end
  end

  def get_state(conn) do
    :gen_statem.call(conn, :get_state)
  end

  def send_data(conn, data) do
    :gen_statem.call(conn, {:send_data, data})
  end

  def stop(conn) do
    :gen_statem.stop(conn, :normal, 5000)
  catch
    :exit, _ -> :ok
  end

  # --- gen_statem callbacks ---

  @impl true
  def callback_mode, do: :state_functions

  @impl true
  def init(%__MODULE__{} = data) do
    tcp_opts = [:binary, active: :once, packet: :raw, nodelay: true]

    case :gen_tcp.connect(data.host, data.port, tcp_opts, data.connect_timeout) do
      {:ok, socket} ->
        data = %{data | socket: socket}
        {:ok, :connecting, data, [{:next_event, :internal, :send_hello}]}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  # --- :connecting state ---

  def connecting(:internal, :send_hello, data) do
    hello = %Transport.Hello{
      protocol_version: 0,
      receive_buffer_size: data.receive_buffer_size,
      send_buffer_size: data.send_buffer_size,
      max_message_size: data.max_message_size,
      max_chunk_count: data.max_chunk_count,
      endpoint_url: data.endpoint_url
    }

    binary = IO.iodata_to_binary(Transport.encode(hello))

    case :gen_tcp.send(data.socket, binary) do
      :ok ->
        {:next_state, :awaiting_ack, data, [{:state_timeout, data.handshake_timeout, :handshake_timeout}]}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  def connecting(:info, {:tcp_closed, _socket}, _data) do
    {:stop, {:shutdown, :tcp_closed}}
  end

  def connecting(:info, {:tcp_error, _socket, reason}, _data) do
    {:stop, {:shutdown, reason}}
  end

  # --- :awaiting_ack state ---

  def awaiting_ack(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    process_handshake_buffer(data)
  end

  def awaiting_ack(:state_timeout, :handshake_timeout, data) do
    :gen_tcp.close(data.socket)
    {:stop, {:shutdown, :handshake_timeout}}
  end

  def awaiting_ack(:info, {:tcp_closed, _socket}, _data) do
    {:stop, {:shutdown, :tcp_closed}}
  end

  def awaiting_ack(:info, {:tcp_error, _socket, reason}, _data) do
    {:stop, {:shutdown, reason}}
  end

  def awaiting_ack({:call, from}, :get_state, data) do
    {:keep_state, data, [{:reply, from, {:awaiting_ack, data}}]}
  end

  # --- :open state ---

  def open(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    # In the open state, buffered data is available for higher layers
    {:keep_state, data}
  end

  def open(:info, {:tcp_closed, _socket}, data) do
    {:stop, {:shutdown, :tcp_closed}, data}
  end

  def open(:info, {:tcp_error, _socket, reason}, _data) do
    {:stop, {:shutdown, reason}}
  end

  def open({:call, from}, :get_state, data) do
    {:keep_state, data, [{:reply, from, {:open, data}}]}
  end

  def open({:call, from}, {:send_data, payload}, data) do
    case :gen_tcp.send(data.socket, payload) do
      :ok -> {:keep_state, data, [{:reply, from, :ok}]}
      {:error, reason} -> {:keep_state, data, [{:reply, from, {:error, reason}}]}
    end
  end

  # --- :error state ---

  def error({:call, from}, :get_state, data) do
    {:keep_state, data, [{:reply, from, {:error, data}}]}
  end

  def error({:call, from}, {:send_data, _payload}, data) do
    {:keep_state, data, [{:reply, from, {:error, :connection_error}}]}
  end

  # --- Private helpers ---

  defp process_handshake_buffer(data) do
    case Transport.decode(data.buffer) do
      {:ok, %Transport.Acknowledge{} = ack, rest} ->
        data = %{
          data
          | buffer: rest,
            receive_buffer_size: ack.receive_buffer_size,
            send_buffer_size: ack.send_buffer_size,
            max_message_size: ack.max_message_size,
            max_chunk_count: ack.max_chunk_count
        }

        {:next_state, :open, data}

      {:ok, %Transport.Error{} = err, rest} ->
        :gen_tcp.close(data.socket)
        data = %{data | buffer: rest, last_error: err}
        {:next_state, :error, data}

      {:error, :insufficient_data} ->
        {:keep_state, data}

      {:error, reason} ->
        :gen_tcp.close(data.socket)
        data = %{data | last_error: %{error: 0, reason: to_string(reason)}}
        {:next_state, :error, data}
    end
  end
end
