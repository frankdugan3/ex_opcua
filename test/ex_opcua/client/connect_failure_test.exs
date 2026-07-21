defmodule ExOpcua.Client.ConnectFailureTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Client.Client

  # The test process deliberately does NOT trap exits: connect/2 must neither
  # raise an exit in the caller nor deliver one through a link when the
  # handshake fails.

  test "returns an error when the server closes the socket mid-handshake" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false])
    {:ok, port} = :inet.port(listen)

    parent = self()

    spawn(fn ->
      {:ok, socket} = :gen_tcp.accept(listen)
      :gen_tcp.close(socket)
      send(parent, :closed)
    end)

    assert {:error, reason} = Client.connect("opc.tcp://127.0.0.1:#{port}")
    assert reason in [:tcp_closed, :closed, :noproc]
    assert_receive :closed, 5_000
    :gen_tcp.close(listen)
  end

  test "returns an error when nothing is listening" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false])
    {:ok, port} = :inet.port(listen)
    :gen_tcp.close(listen)

    assert {:error, _reason} = Client.connect("opc.tcp://127.0.0.1:#{port}")
  end
end
