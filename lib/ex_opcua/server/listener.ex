defmodule ExOpcua.Server.Listener do
  @moduledoc """
  OPC UA TCP Listener using ThousandIsland.

  Accepts incoming TCP connections, performs HEL/ACK handshake,
  and spawns per-connection handler processes.
  """

  alias ExOpcua.Server.ConnectionHandler

  @default_buffer_size 65_535
  @default_max_message_size 16_777_216
  @default_max_chunk_count 0

  def start_link(opts) do
    port = Keyword.get(opts, :port, 4840)
    endpoint_url = Keyword.get(opts, :endpoint_url, "opc.tcp://localhost:4840")
    server_config = Keyword.get(opts, :server_config, %{})

    handler_opts = %{
      endpoint_url: endpoint_url,
      server_config: server_config,
      receive_buffer_size: Keyword.get(opts, :receive_buffer_size, @default_buffer_size),
      send_buffer_size: Keyword.get(opts, :send_buffer_size, @default_buffer_size),
      max_message_size: Keyword.get(opts, :max_message_size, @default_max_message_size),
      max_chunk_count: Keyword.get(opts, :max_chunk_count, @default_max_chunk_count),
      address_space: Keyword.get(opts, :address_space),
      callback_module: Keyword.get(opts, :callback_module),
      server_certificate: Keyword.get(opts, :server_certificate),
      server_private_key: Keyword.get(opts, :server_private_key),
      trust_list: Keyword.get(opts, :trust_list)
    }

    ThousandIsland.start_link(
      port: port,
      handler_module: ConnectionHandler,
      handler_options: handler_opts,
      transport_options: [nodelay: true]
    )
  end

  def port(listener) do
    case ThousandIsland.listener_info(listener) do
      {:ok, {_address, port}} -> port
      _ -> nil
    end
  end

  def stop(listener) do
    ThousandIsland.stop(listener)
  end
end
