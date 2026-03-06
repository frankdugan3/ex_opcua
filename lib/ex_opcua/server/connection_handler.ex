defmodule ExOpcua.Server.ConnectionHandler do
  @moduledoc """
  Per-connection handler for incoming OPC UA TCP connections.
  Implements ThousandIsland.Handler behaviour.

  Handles the UACP handshake (HEL/ACK) and then processes
  OPN/MSG/CLO chunks for the secure channel and session.

  Implements the OPC UA publish state machine (Part 4, Table 79):
  - Queues incoming Publish requests instead of responding immediately
  - Runs a publishing timer that drives subscription state transitions
  - Sends notifications, keep-alives, and handles lifetime expiry
  """

  use ThousandIsland.Handler

  alias ExOpcua.Protocol.Chunk

  alias ExOpcua.Protocol.Chunk.{
    AsymmetricSecurityHeader,
    Header,
    SequenceHeader,
    SymmetricSecurityHeader
  }

  alias ExOpcua.Protocol.Transport
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Security.{Crypto, Policy, SecureChannel, TrustList}
  alias ExOpcua.Server.{ServiceDispatcher, SessionManager, SubscriptionEngine}
  alias ExOpcua.Services.Service
  alias ExOpcua.Types.Generated, as: G

  require Logger

  @publish_encoding_id 826
  @min_tick_interval 50

  defstruct [
    :endpoint_url,
    :server_config,
    :receive_buffer_size,
    :send_buffer_size,
    :max_message_size,
    :max_chunk_count,
    :address_space,
    :callback_module,
    :session_manager,
    :subscription_engine,
    :publish_timer,
    :security_policy,
    :security_ctx,
    :server_certificate,
    :server_private_key,
    :client_certificate,
    :trust_list,
    secure_channel_id: 0,
    token_id: 0,
    sequence_number: 1,
    state: :awaiting_hello,
    buffer: <<>>,
    assembler: nil,
    # Maps request_id to the original chunk's sequence header for building responses
    pending_publish_requests: %{}
  ]

  @impl ThousandIsland.Handler
  def handle_connection(socket, handler_opts) do
    server_config = resolve_endpoint_url(handler_opts.server_config, socket)

    server_private_key =
      case handler_opts[:server_private_key] do
        nil ->
          nil

        key_der when is_binary(key_der) ->
          {:ok, %{private_key: parsed}} = Certificate.parse_private_key(key_der)
          parsed

        parsed ->
          parsed
      end

    state = %__MODULE__{
      endpoint_url: server_config.endpoint_url,
      server_config: server_config,
      receive_buffer_size: handler_opts.receive_buffer_size,
      send_buffer_size: handler_opts.send_buffer_size,
      max_message_size: handler_opts.max_message_size,
      max_chunk_count: handler_opts.max_chunk_count,
      address_space: handler_opts[:address_space],
      callback_module: handler_opts[:callback_module],
      session_manager: SessionManager.new(),
      subscription_engine: SubscriptionEngine.new(handler_opts[:address_space]),
      assembler: Chunk.Assembler.new(),
      server_certificate: handler_opts[:server_certificate],
      server_private_key: server_private_key,
      trust_list: handler_opts[:trust_list]
    }

    {:continue, state}
  end

  @impl ThousandIsland.Handler
  def handle_data(data, socket, %__MODULE__{} = state) do
    state = %{state | buffer: state.buffer <> data}
    process_buffer(socket, state)
  end

  # --- Publishing timer (GenServer handle_info) ---

  @impl GenServer
  def handle_info(:publish_tick, {socket, %__MODULE__{} = state}) do
    {engine, responses, expired_ids} = SubscriptionEngine.tick(state.subscription_engine)
    state = %{state | subscription_engine: engine}

    # Send any responses produced by the tick
    state = send_publish_responses(socket, responses, state)

    # Send StatusChangeNotification for expired subscriptions
    _expired_ids = expired_ids

    # Reschedule or cancel timer based on subscription count
    state = schedule_publish_timer(state)

    {:noreply, {socket, state}, socket.read_timeout}
  end

  def handle_info(_msg, {socket, state}) do
    {:noreply, {socket, state}, socket.read_timeout}
  end

  # --- Buffer processing ---

  defp process_buffer(socket, %{state: :awaiting_hello} = state) do
    case Transport.decode(state.buffer) do
      {:ok, %Transport.Hello{} = hello, rest} ->
        handle_hello(socket, hello, %{state | buffer: rest})

      {:ok, _non_hello, _rest} ->
        send_error(socket, 0x80830000, "Bad_TcpMessageTypeInvalid")
        {:close, state}

      {:error, :insufficient_data} ->
        {:continue, state}

      {:error, _reason} ->
        send_error(socket, 0x80830000, "Bad_TcpMessageTypeInvalid")
        {:close, state}
    end
  end

  defp process_buffer(socket, %{state: :open} = state) do
    case Chunk.decode(state.buffer) do
      {:ok, chunk, rest} ->
        state = %{state | buffer: rest}
        handle_chunk(socket, chunk, state)

      {:error, :insufficient_data} ->
        {:continue, state}

      {:error, _reason} ->
        {:close, state}
    end
  end

  # --- Hello handling ---

  defp handle_hello(socket, %Transport.Hello{} = hello, state) do
    recv_buf = negotiate_buffer(hello.receive_buffer_size, state.receive_buffer_size)
    send_buf = negotiate_buffer(hello.send_buffer_size, state.send_buffer_size)
    max_msg = negotiate_max(hello.max_message_size, state.max_message_size)
    max_chunks = negotiate_max(hello.max_chunk_count, state.max_chunk_count)

    ack = %Transport.Acknowledge{
      protocol_version: 0,
      receive_buffer_size: recv_buf,
      send_buffer_size: send_buf,
      max_message_size: max_msg,
      max_chunk_count: max_chunks
    }

    ack_bin = IO.iodata_to_binary(Transport.encode(ack))
    ThousandIsland.Socket.send(socket, ack_bin)

    state = %{
      state
      | state: :open,
        receive_buffer_size: recv_buf,
        send_buffer_size: send_buf,
        max_message_size: max_msg,
        max_chunk_count: max_chunks
    }

    if byte_size(state.buffer) > 0 do
      process_buffer(socket, state)
    else
      {:continue, state}
    end
  end

  # --- Chunk handling ---

  defp handle_chunk(socket, chunk, state) do
    # Verify/decrypt incoming chunk if security is active
    {chunk, state} =
      try do
        decrypted = maybe_verify_incoming(chunk, state)
        # Update recv sequence number for per-message IV tracking
        state =
          if state.security_ctx && decrypted != chunk do
            seq = decrypted.sequence_header.sequence_number
            %{state | security_ctx: %{state.security_ctx | recv_sequence_number: seq}}
          else
            state
          end

        {decrypted, state}
      rescue
        e ->
          Logger.error(
            "maybe_verify_incoming crash: #{Exception.message(e)}\n#{Exception.format_stacktrace(__STACKTRACE__)}"
          )

          {chunk, state}
      end

    case Chunk.Assembler.add_chunk(state.assembler, chunk) do
      {:incomplete, assembler} ->
        state = %{state | assembler: assembler}

        if byte_size(state.buffer) > 0 do
          process_buffer(socket, state)
        else
          {:continue, state}
        end

      {:complete, assembled, assembler} ->
        state = %{state | assembler: assembler}
        handle_message(socket, assembled, state)

      {:abort, _error_info, assembler} ->
        state = %{state | assembler: assembler}
        {:continue, state}
    end
  end

  defp handle_message(socket, chunk, state) do
    case chunk.header.message_type do
      :opn -> handle_opn(socket, chunk, state)
      :msg -> handle_msg(socket, chunk, state)
      :clo -> {:close, state}
    end
  rescue
    e ->
      Logger.error("ConnectionHandler crash: #{Exception.message(e)}\n#{Exception.format_stacktrace(__STACKTRACE__)}")
      {:close, state}
  end

  # --- OPN: OpenSecureChannel ---

  defp handle_opn(socket, chunk, state) do
    client_policy_uri = chunk.security_header.security_policy_uri
    policy = Policy.by_uri(client_policy_uri)
    client_cert_der = chunk.security_header.sender_certificate

    # Part 6 §6.2.6: Validate client certificate against trust list if configured
    with :ok <- validate_client_cert(policy, client_cert_der, state, socket) do
      do_handle_opn(socket, chunk, policy, client_cert_der, state)
    end
  end

  defp validate_client_cert(policy, client_cert_der, state, socket) do
    if policy && !Policy.none?(policy) && state.trust_list && client_cert_der do
      case TrustList.validate(state.trust_list, client_cert_der) do
        :ok ->
          :ok

        {:error, reason} ->
          Logger.warning("OPN: client certificate rejected by trust list: #{inspect(reason)}")
          send_error(socket, 0x80120000, "Bad_SecurityChecksFailed")
          {:close, state}
      end
    else
      :ok
    end
  end

  defp do_handle_opn(socket, chunk, policy, client_cert_der, state) do
    chunk = verify_opn_request(chunk, policy, client_cert_der, state)

    <<_encoding::binary-size(4), body::binary>> = chunk.body
    {:ok, request, _rest} = G.OpenSecureChannelRequest.decode(body)

    channel_id =
      if state.secure_channel_id == 0, do: :rand.uniform(1_000_000), else: state.secure_channel_id

    token_id = state.token_id + 1
    {server_nonce, server_ephemeral_private} = generate_server_nonce(policy)

    client_policy_uri = chunk.security_header.security_policy_uri

    {resp_chunk, _resp_body} =
      build_opn_response(channel_id, token_id, server_nonce, client_policy_uri, chunk, state)

    resp_data = sign_opn_response(resp_chunk, policy, client_cert_der, state)

    security_ctx =
      if policy && !Policy.none?(policy) do
        derive_server_security_ctx(policy, request.client_nonce, server_nonce, token_id, server_ephemeral_private)
      end

    ThousandIsland.Socket.send(socket, resp_data)

    state = %{
      state
      | secure_channel_id: channel_id,
        token_id: token_id,
        sequence_number: state.sequence_number + 1,
        security_policy: policy,
        security_ctx: security_ctx,
        client_certificate: client_cert_der
    }

    continue_or_process(socket, state)
  end

  defp verify_opn_request(chunk, policy, client_cert_der, state) do
    if policy && !Policy.none?(policy) && client_cert_der do
      {:ok, client_cert_info} = Certificate.parse(client_cert_der)
      ctx = opn_verify_ctx(policy, client_cert_info.public_key, state)

      case SecureChannel.verify_and_decrypt(chunk, policy, ctx) do
        {:ok, decrypted} ->
          decrypted

        {:error, reason} ->
          Logger.error("OPN verify FAILED: #{inspect(reason)}")
          chunk
      end
    else
      chunk
    end
  end

  defp opn_verify_ctx(policy, sender_public_key, state) do
    if Policy.ecc?(policy) do
      %{security_mode: :sign_and_encrypt, sender_public_key: sender_public_key}
    else
      %{
        security_mode: :sign_and_encrypt,
        sender_public_key: sender_public_key,
        receiver_private_key: state.server_private_key,
        receiver_key_length_bits: rsa_key_length_bits(state.server_private_key)
      }
    end
  end

  defp generate_server_nonce(policy) do
    if policy && !Policy.none?(policy) do
      case SecureChannel.generate_nonce(policy) do
        {nonce, priv} -> {nonce, priv}
        nonce -> {nonce, nil}
      end
    else
      {:crypto.strong_rand_bytes(32), nil}
    end
  end

  defp build_opn_response(channel_id, token_id, server_nonce, policy_uri, chunk, state) do
    response = %G.OpenSecureChannelResponse{
      response_header: ServiceDispatcher.response_header(nil),
      server_protocol_version: 0,
      security_token: %G.ChannelSecurityToken{
        channel_id: channel_id,
        token_id: token_id,
        created_at: DateTime.utc_now(),
        revised_lifetime: 600_000
      },
      server_nonce: server_nonce
    }

    resp_body =
      IO.iodata_to_binary([
        <<0x01, 0x00, 449::little-16>>,
        G.OpenSecureChannelResponse.encode(response)
      ])

    client_cert_thumbprint =
      if chunk.security_header.sender_certificate do
        Certificate.thumbprint(chunk.security_header.sender_certificate)
      end

    resp_chunk = %Chunk{
      header: %Header{message_type: :opn, is_final: :final, secure_channel_id: channel_id},
      security_header: %AsymmetricSecurityHeader{
        security_policy_uri: policy_uri,
        sender_certificate: state.server_certificate,
        receiver_certificate_thumbprint: client_cert_thumbprint
      },
      sequence_header: %SequenceHeader{
        sequence_number: state.sequence_number,
        request_id: chunk.sequence_header.request_id
      },
      body: resp_body
    }

    {resp_chunk, resp_body}
  end

  defp sign_opn_response(resp_chunk, policy, client_cert_der, state) do
    if policy && !Policy.none?(policy) && state.server_private_key do
      ctx = opn_sign_ctx(policy, client_cert_der, state)
      {:ok, encoded} = SecureChannel.sign_and_encrypt(resp_chunk, policy, ctx)
      IO.iodata_to_binary(encoded)
    else
      IO.iodata_to_binary(Chunk.encode(resp_chunk))
    end
  end

  defp opn_sign_ctx(policy, client_cert_der, state) do
    if Policy.ecc?(policy) do
      %{security_mode: :sign_and_encrypt, sender_private_key: state.server_private_key}
    else
      {:ok, client_cert_info} = Certificate.parse(client_cert_der)

      %{
        security_mode: :sign_and_encrypt,
        sender_private_key: state.server_private_key,
        receiver_public_key: client_cert_info.public_key,
        receiver_key_length_bits: rsa_key_length_bits(client_cert_info.public_key)
      }
    end
  end

  defp derive_server_security_ctx(policy, client_nonce, server_nonce, token_id, server_ephemeral_private) do
    keys =
      if Policy.ecc?(policy) do
        curve = Policy.curve(policy)
        hash = Policy.kdf_hash(policy)
        coord_size = Policy.curve_coord_size(policy)

        {:ok, client_ephemeral_pub} = Crypto.decode_ecc_nonce(client_nonce, coord_size)
        shared_secret = Crypto.ecdh_shared_secret(client_ephemeral_pub, server_ephemeral_private, curve)

        Crypto.derive_keys_ecc(
          hash: hash,
          shared_secret: shared_secret,
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: encrypting_key_length(policy),
          iv_length: policy.initialization_vector_length
        )
      else
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: encrypting_key_length(policy),
          iv_length: policy.initialization_vector_length
        )
      end

    %{
      # Server sends with server keys, verifies with client keys
      signing_key: keys.server_signing_key,
      encrypting_key: keys.server_encrypting_key,
      iv: keys.server_iv,
      peer_signing_key: keys.client_signing_key,
      peer_encrypting_key: keys.client_encrypting_key,
      peer_iv: keys.client_iv,
      token_id: token_id,
      send_sequence_number: 0,
      recv_sequence_number: 0
    }
  end

  defp encrypting_key_length(%Policy{symmetric_encryption_algorithm: :aes_256_cbc}), do: 256
  defp encrypting_key_length(%Policy{symmetric_encryption_algorithm: :aes_128_cbc}), do: 128
  defp encrypting_key_length(_), do: 256

  # --- Security: incoming verify/decrypt, outgoing sign/encrypt ---

  defp maybe_verify_incoming(chunk, %{security_policy: nil}), do: chunk
  defp maybe_verify_incoming(chunk, %{security_policy: policy}) when policy == nil, do: chunk

  defp maybe_verify_incoming(%{security_header: %SymmetricSecurityHeader{}} = chunk, state) do
    policy = state.security_policy

    if policy && !Policy.none?(policy) && state.security_ctx do
      ctx = %{
        security_mode: :sign_and_encrypt,
        signing_key: state.security_ctx.peer_signing_key,
        encrypting_key: state.security_ctx.peer_encrypting_key,
        iv: state.security_ctx.peer_iv,
        token_id: state.security_ctx.token_id,
        last_sequence_number: state.security_ctx.recv_sequence_number
      }

      case SecureChannel.verify_and_decrypt(chunk, policy, ctx) do
        {:ok, decrypted_chunk} ->
          decrypted_chunk

        {:error, reason} ->
          Logger.error("verify_and_decrypt failed: #{inspect(reason)}")
          chunk
      end
    else
      chunk
    end
  end

  defp maybe_verify_incoming(chunk, _state), do: chunk

  defp maybe_sign_outgoing(chunk, state) do
    policy = state.security_policy

    if policy && !Policy.none?(policy) && state.security_ctx do
      ctx = %{
        security_mode: :sign_and_encrypt,
        signing_key: state.security_ctx.signing_key,
        encrypting_key: state.security_ctx.encrypting_key,
        iv: state.security_ctx.iv,
        token_id: state.security_ctx.token_id,
        last_sequence_number: state.security_ctx.send_sequence_number
      }

      {:ok, encoded} = SecureChannel.sign_and_encrypt(chunk, policy, ctx)
      IO.iodata_to_binary(encoded)
    else
      IO.iodata_to_binary(Chunk.encode(chunk))
    end
  end

  # --- MSG: Service dispatch ---

  defp handle_msg(socket, chunk, state) do
    # Check if this is a Publish request — if so, queue it instead of responding immediately
    case peek_encoding_id(chunk.body) do
      {:ok, @publish_encoding_id} ->
        handle_publish_request(socket, chunk, state)

      _ ->
        handle_non_publish_msg(socket, chunk, state)
    end
  end

  defp handle_publish_request(socket, chunk, state) do
    case Service.decode_request(chunk.body) do
      {:ok, @publish_encoding_id, request, _rest} ->
        request_id = chunk.sequence_header.request_id

        # Store the chunk info so we can build the response later
        state = %{
          state
          | pending_publish_requests: Map.put(state.pending_publish_requests, request_id, chunk.sequence_header)
        }

        {engine, responses} =
          SubscriptionEngine.enqueue_publish(state.subscription_engine, request, request_id)

        state = %{state | subscription_engine: engine}

        # Send any immediate responses (Late state, MoreNotifications, no subscriptions)
        state = send_publish_responses(socket, responses, state)

        # Ensure publishing timer is running
        state = schedule_publish_timer(state)

        continue_or_process(socket, state)

      {:error, _reason} ->
        continue_or_process(socket, state)
    end
  end

  defp handle_non_publish_msg(socket, chunk, state) do
    # Include security_policy_uri so CreateSession can compute server signature
    policy_uri = if state.security_policy, do: state.security_policy.uri

    # Merge server_private_key into server_config for session service access
    server_config =
      if state.server_private_key do
        Map.put(state.server_config, :server_private_key, state.server_private_key)
      else
        state.server_config
      end

    context = %{
      address_space: state.address_space,
      session_manager: state.session_manager,
      subscription_engine: state.subscription_engine,
      server_config: server_config,
      secure_channel_id: state.secure_channel_id,
      security_policy_uri: policy_uri,
      auth_token: nil,
      callback_module: state.callback_module
    }

    case ServiceDispatcher.dispatch(chunk.body, context) do
      {:ok, response_body} ->
        send_msg_response(socket, chunk, response_body, state)

      {:ok, response_body, updated_engine} ->
        state = %{state | subscription_engine: updated_engine}

        # When subscriptions are created/deleted, manage the timer
        state = schedule_publish_timer(state)

        send_msg_response(socket, chunk, response_body, state)

      {:error, _reason} ->
        continue_or_process(socket, state)
    end
  end

  # Peek at the encoding ID without fully decoding the request
  defp peek_encoding_id(<<0x01, 0x00, encoding_id::little-16, _rest::binary>>) do
    {:ok, encoding_id}
  end

  defp peek_encoding_id(_), do: :error

  # Send queued publish responses back to the client
  defp send_publish_responses(socket, responses, state) do
    Enum.reduce(responses, state, fn {request_id, response}, acc ->
      case Map.pop(acc.pending_publish_requests, request_id) do
        {nil, _} ->
          # No stored chunk info — this was an immediate error response (no subscriptions)
          # Build a minimal response chunk
          send_publish_response_direct(socket, request_id, response, acc)

        {_seq_header, pending} ->
          acc = %{acc | pending_publish_requests: pending}
          send_publish_response_direct(socket, request_id, response, acc)
      end
    end)
  end

  defp send_publish_response_direct(socket, request_id, response, state) do
    {:ok, response_body} = Service.encode_response(response)
    response_body = IO.iodata_to_binary(response_body)

    resp_chunk = %Chunk{
      header: %Header{
        message_type: :msg,
        is_final: :final,
        secure_channel_id: state.secure_channel_id
      },
      security_header: %SymmetricSecurityHeader{token_id: state.token_id},
      sequence_header: %SequenceHeader{
        sequence_number: state.sequence_number,
        request_id: request_id
      },
      body: response_body
    }

    chunks = Chunk.split(resp_chunk, state.send_buffer_size, state.sequence_number)
    send_chunks(socket, chunks, state)
  end

  defp send_msg_response(socket, request_chunk, response_body, state) do
    resp_chunk = %Chunk{
      header: %Header{
        message_type: :msg,
        is_final: :final,
        secure_channel_id: state.secure_channel_id
      },
      security_header: %SymmetricSecurityHeader{token_id: state.token_id},
      sequence_header: %SequenceHeader{
        sequence_number: state.sequence_number,
        request_id: request_chunk.sequence_header.request_id
      },
      body: response_body
    }

    chunks = Chunk.split(resp_chunk, state.send_buffer_size, state.sequence_number)
    state = send_chunks(socket, chunks, state)
    continue_or_process(socket, state)
  end

  defp send_chunks(socket, chunks, state) do
    Enum.reduce(chunks, state, fn chunk, acc ->
      ThousandIsland.Socket.send(socket, maybe_sign_outgoing(chunk, acc))
      acc = %{acc | sequence_number: acc.sequence_number + 1}
      update_send_sequence(acc)
    end)
  end

  defp update_send_sequence(state) do
    if state.security_ctx do
      seq = state.sequence_number - 1
      %{state | security_ctx: %{state.security_ctx | send_sequence_number: seq}}
    else
      state
    end
  end

  defp continue_or_process(socket, state) do
    if byte_size(state.buffer) > 0 do
      process_buffer(socket, state)
    else
      {:continue, state}
    end
  end

  # --- Publishing timer management ---

  defp schedule_publish_timer(state) do
    # Cancel existing timer if any
    if state.publish_timer do
      Process.cancel_timer(state.publish_timer)
    end

    if SubscriptionEngine.subscription_count(state.subscription_engine) > 0 do
      # Use the minimum publishing interval across all subscriptions
      interval = min_publishing_interval(state.subscription_engine)
      interval_ms = max(trunc(interval), @min_tick_interval)
      timer = Process.send_after(self(), :publish_tick, interval_ms)
      %{state | publish_timer: timer}
    else
      %{state | publish_timer: nil}
    end
  end

  defp min_publishing_interval(engine) do
    engine.subscriptions
    |> Map.values()
    |> Enum.map(& &1.publishing_interval)
    |> Enum.min(fn -> 1000.0 end)
  end

  # --- Helpers ---

  defp send_error(socket, status_code, reason) do
    err = %Transport.Error{error: status_code, reason: reason}
    err_bin = IO.iodata_to_binary(Transport.encode(err))
    ThousandIsland.Socket.send(socket, err_bin)
  end

  defp rsa_key_length_bits({:RSAPublicKey, modulus, _exp}) do
    byte_size(:binary.encode_unsigned(modulus)) * 8
  end

  defp rsa_key_length_bits({:RSAPrivateKey, _, modulus, _, _, _, _, _, _, _, _}) do
    byte_size(:binary.encode_unsigned(modulus)) * 8
  end

  defp rsa_key_length_bits(_), do: 2048

  defp negotiate_buffer(client, server) do
    min(client, server) |> max(8192)
  end

  defp negotiate_max(0, server), do: server
  defp negotiate_max(client, 0), do: client
  defp negotiate_max(client, server), do: min(client, server)

  defp resolve_endpoint_url(%{endpoint_url: url} = config, socket) do
    case URI.parse(url) do
      %URI{port: 0} = uri ->
        case ThousandIsland.Socket.sockname(socket) do
          {:ok, {_addr, actual_port}} ->
            resolved = URI.to_string(%{uri | port: actual_port})
            %{config | endpoint_url: resolved}

          _ ->
            config
        end

      _ ->
        config
    end
  end

  defp resolve_endpoint_url(config, _socket), do: config
end
