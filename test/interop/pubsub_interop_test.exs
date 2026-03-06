defmodule ExOpcua.Interop.PubSubTest do
  @moduledoc """
  PubSub UADP interop tests against open62541 v1.5.2.

  Tests both directions:
  1. open62541 publisher -> ExOpcua decoder (we receive and decode raw UDP)
  2. ExOpcua encoder -> open62541 subscriber (we send UADP, open62541 decodes)

  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.PubSub.UADP
  alias ExOpcua.PubSub.UADP.{DataSetMessage, NetworkMessage}
  alias ExOpcua.Types.Variant

  @moduletag :interop

  @docker_image "ex_opcua_interop"
  @multicast_addr {224, 0, 0, 22}

  # Must match pubsub_interop.c defines
  @pub_id 2234
  @wg_id 100
  @dsw_id 62_541

  setup_all do
    ensure_docker_image!()
    :ok
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  @tag timeout: 30_000
  test "open62541 publisher -> ExOpcua decoder" do
    # Pick a random port for multicast
    port = 14_000 + :rand.uniform(1000)

    # Open UDP socket to receive multicast
    udp_opts = [
      :binary,
      active: false,
      reuseaddr: true,
      multicast_if: {0, 0, 0, 0},
      multicast_loop: true,
      add_membership: {@multicast_addr, {0, 0, 0, 0}}
    ]

    {:ok, socket} = :gen_udp.open(port, udp_opts)

    # Start open62541 publisher in Docker
    container_name = "o62541_pub_#{:rand.uniform(100_000)}"

    {_, 0} =
      System.cmd("docker", [
        "run",
        "--rm",
        "-d",
        "--name",
        container_name,
        "--network",
        "host",
        @docker_image,
        "pubsub_interop",
        "--publish",
        "--port",
        Integer.to_string(port),
        "--duration",
        "10000"
      ])

    on_exit(fn ->
      System.cmd("docker", ["stop", container_name], stderr_to_stdout: true)
      :gen_udp.close(socket)
    end)

    # Wait for publisher to start
    wait_for_docker_output(container_name, "PUBLISHING", 10_000)

    # Receive a UADP packet
    {:ok, {_addr, _port, data}} = :gen_udp.recv(socket, 0, 10_000)

    # Decode with our UADP module
    assert {:ok, %NetworkMessage{} = msg, _rest} = UADP.decode_network_message(data)

    # Verify header fields match what pubsub_interop.c configured
    assert msg.version == 1
    assert msg.publisher_id == {:uint16, @pub_id}

    # GroupHeader should have writer_group_id
    assert msg.group_header != nil
    assert msg.group_header.writer_group_id == @wg_id

    # PayloadHeader should have the DataSetWriterId
    assert msg.payload_header == [@dsw_id]

    # Should have exactly one DataSetMessage
    assert length(msg.dataset_messages) == 1
    [ds_msg] = msg.dataset_messages

    assert ds_msg.message_type == :key_frame
    assert ds_msg.valid == true

    # Two fields: Int32=42, Double=3.14159
    assert length(ds_msg.fields) == 2
    [field1, field2] = ds_msg.fields

    # open62541 wraps fields as Variants
    assert %Variant{type: :int32, value: 42} = field1
    assert %Variant{type: :double, value: v} = field2
    assert_in_delta v, 3.14159, 0.0001
  end

  @tag timeout: 30_000
  test "ExOpcua encoder -> open62541 subscriber" do
    port = 15_000 + :rand.uniform(1000)

    # Start open62541 subscriber in Docker first
    container_name = "o62541_sub_#{:rand.uniform(100_000)}"

    {_, 0} =
      System.cmd("docker", [
        "run",
        "-d",
        "--name",
        container_name,
        "--network",
        "host",
        @docker_image,
        "pubsub_interop",
        "--subscribe",
        "--port",
        Integer.to_string(port),
        "--timeout",
        "15000"
      ])

    on_exit(fn ->
      System.cmd("docker", ["stop", container_name], stderr_to_stdout: true)
      System.cmd("docker", ["rm", container_name], stderr_to_stdout: true)
    end)

    # Wait for subscriber to be ready
    wait_for_docker_output(container_name, "LISTENING", 10_000)

    # Small delay to ensure socket is bound
    Process.sleep(500)

    # Open UDP socket for sending
    {:ok, socket} = :gen_udp.open(0, [:binary, multicast_if: {0, 0, 0, 0}, multicast_loop: true])

    # Build a UADP NetworkMessage matching what the subscriber expects
    msg = %NetworkMessage{
      version: 1,
      publisher_id: {:uint16, @pub_id},
      group_header: %UADP.GroupHeader{
        writer_group_id: @wg_id
      },
      payload_header: [@dsw_id],
      dataset_messages: [
        %DataSetMessage{
          valid: true,
          field_encoding: :variant,
          message_type: :key_frame,
          fields: [
            %Variant{type: :int32, value: 42},
            %Variant{type: :double, value: 3.14159}
          ]
        }
      ]
    }

    binary = UADP.encode_network_message(msg)

    # Send multiple times to ensure the subscriber picks it up
    # (UDP multicast can drop packets)
    for _ <- 1..20 do
      :gen_udp.send(socket, @multicast_addr, port, binary)
      Process.sleep(100)
    end

    :gen_udp.close(socket)

    # Wait for subscriber container to exit (it exits after receiving both values or timeout)
    System.cmd("docker", ["wait", container_name], stderr_to_stdout: true)

    # Check subscriber output for RECEIVED lines
    {output, _} = System.cmd("docker", ["logs", container_name], stderr_to_stdout: true)

    IO.puts("\n--- open62541 subscriber output ---")
    IO.puts(output)
    IO.puts("--- end ---\n")

    assert output =~ "RECEIVED Int32=42",
           "open62541 subscriber did not receive Int32=42. Output: #{output}"

    assert output =~ "RECEIVED Double=3.14159",
           "open62541 subscriber did not receive Double=3.14159. Output: #{output}"
  end

  @tag timeout: 30_000
  test "round-trip: ExOpcua encode -> raw UDP -> ExOpcua decode preserves data" do
    port = 16_000 + :rand.uniform(1000)

    udp_opts = [
      :binary,
      active: false,
      reuseaddr: true,
      multicast_if: {0, 0, 0, 0},
      multicast_loop: true,
      add_membership: {@multicast_addr, {0, 0, 0, 0}}
    ]

    {:ok, recv_socket} = :gen_udp.open(port, udp_opts)
    {:ok, send_socket} = :gen_udp.open(0, [:binary, multicast_if: {0, 0, 0, 0}, multicast_loop: true])

    on_exit(fn ->
      :gen_udp.close(recv_socket)
      :gen_udp.close(send_socket)
    end)

    msg = %NetworkMessage{
      version: 1,
      publisher_id: {:uint32, 12_345},
      group_header: %UADP.GroupHeader{
        writer_group_id: 200,
        group_version: 1,
        sequence_number: 7
      },
      payload_header: [101, 102],
      dataset_messages: [
        %DataSetMessage{
          valid: true,
          field_encoding: :variant,
          message_type: :key_frame,
          sequence_number: 1,
          fields: [
            %Variant{type: :int32, value: -999},
            %Variant{type: :string, value: "hello opcua"}
          ]
        },
        %DataSetMessage{
          valid: true,
          field_encoding: :variant,
          message_type: :key_frame,
          sequence_number: 2,
          fields: [
            %Variant{type: :boolean, value: true}
          ]
        }
      ]
    }

    binary = UADP.encode_network_message(msg)
    :ok = :gen_udp.send(send_socket, @multicast_addr, port, binary)

    {:ok, {_addr, _port, data}} = :gen_udp.recv(recv_socket, 0, 5000)
    assert {:ok, %NetworkMessage{} = decoded, _rest} = UADP.decode_network_message(data)

    assert decoded.version == 1
    assert decoded.publisher_id == {:uint32, 12_345}
    assert decoded.group_header.writer_group_id == 200
    assert decoded.group_header.group_version == 1
    assert decoded.group_header.sequence_number == 7
    assert decoded.payload_header == [101, 102]
    assert length(decoded.dataset_messages) == 2

    [ds1, ds2] = decoded.dataset_messages
    assert ds1.sequence_number == 1
    assert length(ds1.fields) == 2
    assert hd(ds1.fields) == %Variant{type: :int32, value: -999}
    assert List.last(ds1.fields) == %Variant{type: :string, value: "hello opcua"}

    assert ds2.sequence_number == 2
    assert length(ds2.fields) == 1
    assert hd(ds2.fields) == %Variant{type: :boolean, value: true}
  end

  # --- Helpers ---

  defp ensure_docker_image! do
    {output, _} = System.cmd("docker", ["images", "-q", @docker_image], stderr_to_stdout: true)

    if String.trim(output) == "" do
      flunk(
        "Docker image '#{@docker_image}' not found. Build with: " <>
          "docker build -t #{@docker_image} -f test/interop/Dockerfile.open62541 test/interop/"
      )
    end
  end

  defp wait_for_docker_output(container_name, expected, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_wait_for_output(container_name, expected, deadline)
  end

  defp do_wait_for_output(container_name, expected, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      {output, _} = System.cmd("docker", ["logs", container_name], stderr_to_stdout: true)
      flunk("Timed out waiting for '#{expected}' in container #{container_name}. Logs:\n#{output}")
    end

    {output, _} = System.cmd("docker", ["logs", container_name], stderr_to_stdout: true)

    if output =~ expected do
      :ok
    else
      Process.sleep(200)
      do_wait_for_output(container_name, expected, deadline)
    end
  end
end
