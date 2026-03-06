defmodule ExOpcua.Server.ConnectionHandlerTest do
  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Protocol.Chunk
  alias ExOpcua.Protocol.Chunk.{AsymmetricSecurityHeader, Header, SequenceHeader}
  alias ExOpcua.Protocol.Transport
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.ExtensionObject
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @basic256sha256_uri "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

  defp start_test_server do
    as = AddressSpace.new()
    root = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}

    AddressSpace.add_node(as, Node.object(root, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects, {0, "Objects"}))
    AddressSpace.add_reference(as, root, organizes, objects)

    server_config = %{
      application_name: "Test Server",
      application_uri: "urn:test:server",
      product_uri: "urn:test:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none, :basic256sha256],
      user_token_policies: [:anonymous]
    }

    {:ok, listener} =
      Listener.start_link(port: 0, server_config: server_config, address_space: as)

    port = Listener.port(listener)
    {listener, port}
  end

  defp connect_and_handshake(port) do
    {:ok, socket} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])

    hello =
      Transport.encode(%Transport.Hello{
        protocol_version: 0,
        receive_buffer_size: 65_535,
        send_buffer_size: 65_535,
        max_message_size: 0,
        max_chunk_count: 0,
        endpoint_url: "opc.tcp://127.0.0.1:#{port}"
      })

    :ok = :gen_tcp.send(socket, IO.iodata_to_binary(hello))
    {:ok, ack_data} = :gen_tcp.recv(socket, 0, 5000)
    {:ok, %Transport.Acknowledge{}, _} = Transport.decode(ack_data)
    socket
  end

  defp send_opn(socket, security_policy_uri) do
    request = %G.OpenSecureChannelRequest{
      client_protocol_version: 0,
      request_type: :issue,
      security_mode: :none,
      client_nonce: :crypto.strong_rand_bytes(32),
      requested_lifetime: 600_000,
      request_header: %G.RequestHeader{
        authentication_token: %NodeId{namespace: 0, type: :numeric, value: 0},
        timestamp: DateTime.utc_now(),
        request_handle: 1,
        return_diagnostics: 0,
        audit_entry_id: nil,
        timeout_hint: 10_000,
        additional_header: %ExtensionObject{
          type_id: %NodeId{namespace: 0, type: :numeric, value: 0},
          encoding: :none
        }
      }
    }

    body =
      IO.iodata_to_binary([
        <<0x01, 0x00, 446::little-16>>,
        G.OpenSecureChannelRequest.encode(request)
      ])

    chunk = %Chunk{
      header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
      security_header: %AsymmetricSecurityHeader{security_policy_uri: security_policy_uri},
      sequence_header: %SequenceHeader{sequence_number: 1, request_id: 1},
      body: body
    }

    :ok = :gen_tcp.send(socket, IO.iodata_to_binary(Chunk.encode(chunk)))
    {:ok, resp_data} = :gen_tcp.recv(socket, 0, 5000)
    {:ok, resp_chunk, _rest} = Chunk.decode(resp_data)
    resp_chunk
  end

  describe "C3/S2: Server OPN security policy negotiation" do
    test "server echoes client's requested security policy URI in OPN response" do
      {listener, port} = start_test_server()

      on_exit(fn ->
        try do
          Listener.stop(listener)
        catch
          :exit, _ -> :ok
        end
      end)

      socket = connect_and_handshake(port)

      # Send OPN with Basic256Sha256 policy URI
      resp_chunk = send_opn(socket, @basic256sha256_uri)

      # Server must echo the same security policy URI in its response
      assert resp_chunk.security_header.security_policy_uri == @basic256sha256_uri,
             "Server must use client's requested security policy URI, not hardcode None. " <>
               "Got: #{resp_chunk.security_header.security_policy_uri}"

      :gen_tcp.close(socket)
    end

    test "server uses None policy URI when client requests None" do
      {listener, port} = start_test_server()

      on_exit(fn ->
        try do
          Listener.stop(listener)
        catch
          :exit, _ -> :ok
        end
      end)

      socket = connect_and_handshake(port)

      none_uri = "http://opcfoundation.org/UA/SecurityPolicy#None"
      resp_chunk = send_opn(socket, none_uri)

      assert resp_chunk.security_header.security_policy_uri == none_uri

      :gen_tcp.close(socket)
    end
  end
end
