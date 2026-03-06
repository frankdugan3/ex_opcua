defmodule ExOpcua.PubSub.UDPTransport do
  @moduledoc """
  UDP multicast transport for OPC UA PubSub (Part 14).

  Uses Erlang's `:gen_udp` for sending and receiving UADP-encoded
  NetworkMessages over UDP multicast.
  """

  alias ExOpcua.PubSub.UADP

  defstruct [
    :multicast_address,
    :port,
    :interface,
    :socket
  ]

  def new(opts) do
    %__MODULE__{
      multicast_address: Keyword.fetch!(opts, :multicast_address),
      port: Keyword.fetch!(opts, :port),
      interface: Keyword.get(opts, :interface, {0, 0, 0, 0})
    }
  end

  def open(%__MODULE__{} = config) do
    udp_opts = [
      :binary,
      active: false,
      reuseaddr: true,
      multicast_if: config.interface,
      multicast_loop: true,
      add_membership: {config.multicast_address, config.interface}
    ]

    case :gen_udp.open(config.port, udp_opts) do
      {:ok, socket} ->
        {:ok, %{config | socket: socket}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  def send(%__MODULE__{socket: socket}, %UADP.NetworkMessage{} = msg, {address, port}) do
    binary = UADP.encode_network_message(msg)
    :gen_udp.send(socket, address, port, binary)
  end

  def receive(%__MODULE__{socket: socket}, timeout \\ 5000) do
    case :gen_udp.recv(socket, 0, timeout) do
      {:ok, {_address, _port, data}} ->
        case UADP.decode_network_message(data) do
          {:ok, msg, _rest} -> {:ok, msg}
          {:error, _} = err -> err
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  def close(%__MODULE__{socket: socket}) do
    :gen_udp.close(socket)
  end
end
