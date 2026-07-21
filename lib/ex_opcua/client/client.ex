defmodule ExOpcua.Client.Client do
  @moduledoc """
  OPC UA Client — high-level API backed by a :gen_statem.

  Manages the full connection lifecycle:
  1. TCP connect + HEL/ACK handshake
  2. OpenSecureChannel (SecurityPolicy#None initially)
  3. CreateSession + ActivateSession
  4. Service calls (GetEndpoints, Browse, Read, Write, Call, etc.)
  5. CloseSession + CloseSecureChannel + TCP close

  Usage:
      {:ok, client} = Client.connect("opc.tcp://localhost:4840", security_policy: :none)
      {:ok, endpoints} = Client.get_endpoints(client)
      {:ok, results} = Client.browse(client, node_id)
      {:ok, values} = Client.read(client, node_id)
      :ok = Client.disconnect(client)
  """

  @behaviour :gen_statem

  alias ExOpcua.Client.SubscriptionManager
  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Protocol.{Chunk, Transport}

  alias ExOpcua.Protocol.Chunk.{
    AsymmetricSecurityHeader,
    Header,
    SequenceHeader,
    SymmetricSecurityHeader
  }

  alias ExOpcua.Security.{Certificate, Crypto, Policy, SecureChannel}
  alias ExOpcua.Services.{Helpers, Service}
  alias ExOpcua.Types.ExtensionObject
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  @connect_timeout 10_000
  @handshake_timeout 10_000
  @request_timeout 30_000
  @keepalive_interval 30_000
  @reconnect_delay 5_000
  @max_reconnect_attempts 5

  # credo:disable-for-next-line Credo.Check.Warning.StructFieldAmount
  defstruct [
    :socket,
    :host,
    :port,
    :endpoint_url,
    :security_policy,
    :secure_channel_id,
    :token_id,
    :auth_token,
    :session_id,
    :server_nonce,
    :keepalive_ref,
    :user_identity,
    :token_renew_ref,
    :token_lifetime,
    :client_certificate,
    :client_private_key,
    :server_certificate,
    :client_nonce,
    :server_endpoints,
    :policy,
    :security_ctx,
    :ephemeral_private,
    session_timeout: 120_000,
    buffer: <<>>,
    sequence_number: 1,
    request_id: 1,
    pending_requests: %{},
    receive_buffer_size: 65_535,
    send_buffer_size: 65_535,
    max_message_size: 0,
    assembler: Chunk.Assembler.new(),
    reconnect_attempts: 0,
    auto_reconnect: false,
    create_session?: true,
    application_uri: nil
  ]

  # --- Public API ---

  @doc """
  Connect to an OPC UA server.

  Options:
  - `:security_policy` — `:none` (default)
  - `:user_identity` — user identity for ActivateSession:
    - `:anonymous` (default)
    - `{:username, user, password}` — username/password token
    - `{:x509, cert_der, private_key_der}` — X.509 certificate token
  - `:auto_reconnect` — automatically reconnect on disconnect (default: false)
  - `:connect_host` / `:connect_port` — TCP dial address when it differs from
    the endpoint URL (SSH tunnels, port forwards). The Hello message and
    session requests still carry `endpoint_url`, which strict servers
    validate against the endpoints they serve.
  - `:session` — set `false` for a discovery-only connection: the client
    stops after the secure channel opens, without creating a session.
    Channel-level services like `get_endpoints/2` work; session services
    don't. Use this to fetch the server certificate and security posture
    needed for a subsequent secure connect (default: true).
  - `:application_uri` — ApplicationUri sent in the session's client
    description. Defaults to the client certificate's SAN URI when a
    certificate is provided (servers verify they match), else
    "urn:ex_opcua:client".
  """
  def connect(endpoint_url, opts \\ []) do
    {parsed_host, parsed_port} = parse_endpoint_url(endpoint_url)
    host = Keyword.get(opts, :connect_host, parsed_host)
    port = Keyword.get(opts, :connect_port, parsed_port)
    security_policy = Keyword.get(opts, :security_policy, :none)
    user_identity = Keyword.get(opts, :user_identity, :anonymous)
    auto_reconnect = Keyword.get(opts, :auto_reconnect, false)

    policy_uri = policy_to_uri(security_policy)
    policy = Policy.by_uri(policy_uri)

    {client_cert, client_key_parsed} = resolve_client_credentials(policy, opts, host)

    data = %__MODULE__{
      host: host,
      port: port,
      endpoint_url: endpoint_url,
      security_policy: security_policy,
      user_identity: user_identity,
      auto_reconnect: auto_reconnect,
      token_lifetime: Keyword.get(opts, :token_lifetime),
      receive_buffer_size: Keyword.get(opts, :receive_buffer_size, 65_535),
      send_buffer_size: Keyword.get(opts, :send_buffer_size, 65_535),
      policy: policy,
      client_certificate: client_cert,
      client_private_key: client_key_parsed,
      server_certificate: Keyword.get(opts, :server_certificate),
      create_session?: Keyword.get(opts, :session, true),
      application_uri: Keyword.get(opts, :application_uri)
    }

    # Started unlinked, linked only after the handshake succeeds: a server
    # that drops the connection mid-handshake must surface as an {:error, _}
    # return, not as an exit signal into the caller.
    case :gen_statem.start(__MODULE__, data, []) do
      {:ok, pid} ->
        await_ready(pid)

      {:error, {:shutdown, reason}} ->
        {:error, reason}

      {:error, _} = err ->
        err
    end
  end

  # The connection process can die mid-handshake (e.g. the server closes the
  # socket); the awaiting call then exits with the process's exit reason.
  # Surface that as an error return — connect/2 never exits the caller.
  defp await_ready(pid) do
    case :gen_statem.call(pid, :await_ready, @handshake_timeout * 3 + @connect_timeout) do
      :ok ->
        Process.link(pid)
        {:ok, pid}

      {:error, _} = err ->
        catch_stop(pid)
        err
    end
  catch
    :exit, {reason, _call} ->
      catch_stop(pid)
      {:error, unwrap_exit_reason(reason)}
  end

  defp unwrap_exit_reason({:shutdown, reason}), do: reason
  defp unwrap_exit_reason(:shutdown), do: :shutdown
  defp unwrap_exit_reason(reason), do: reason

  def state(client) do
    :gen_statem.call(client, :get_state)
  end

  @doc """
  Filter a list of endpoint descriptions by security policy and/or security mode.

  Options:
  - `:security_policy` — atom like `:none`, `:basic256sha256`, etc.
  - `:security_mode` — integer: 1 = None, 2 = Sign, 3 = SignAndEncrypt
  """
  def filter_endpoints(endpoints, opts \\ []) do
    policy = Keyword.get(opts, :security_policy)
    mode = Keyword.get(opts, :security_mode)

    endpoints
    |> filter_by_policy(policy)
    |> filter_by_mode(mode)
  end

  defp filter_by_policy(endpoints, nil), do: endpoints

  defp filter_by_policy(endpoints, policy) do
    uri = policy_to_uri(policy)
    Enum.filter(endpoints, &(&1.security_policy_uri == uri))
  end

  defp filter_by_mode(endpoints, nil), do: endpoints

  defp filter_by_mode(endpoints, mode) do
    Enum.filter(endpoints, &(&1.security_mode == mode))
  end

  defp policy_to_uri(:none), do: Policy.none_uri()

  defp policy_to_uri(:basic256sha256), do: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

  defp policy_to_uri(:aes128_sha256_rsaoaep), do: "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep"

  defp policy_to_uri(:aes256_sha256_rsapss), do: "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"

  defp policy_to_uri(:ecc_nist_p256), do: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256"

  defp policy_to_uri(:ecc_nist_p384), do: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384"

  defp policy_to_uri(:ecc_brainpool_p256r1), do: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1"

  defp policy_to_uri(:ecc_brainpool_p384r1), do: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1"

  defp policy_to_uri(uri) when is_binary(uri), do: uri

  def get_endpoints(client, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.GetEndpointsRequest{
      request_header: Helpers.request_header(),
      endpoint_url: nil,
      locale_ids: nil,
      profile_uris: nil
    }

    case send_request(client, request, timeout) do
      {:ok, %G.GetEndpointsResponse{} = resp} ->
        {:ok, resp.endpoints || []}

      {:error, _} = err ->
        err
    end
  end

  def browse(client, node_id, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.BrowseRequest{
      request_header: Helpers.request_header(),
      view: %G.ViewDescription{
        view_id: %NodeId{},
        timestamp: nil,
        view_version: 0
      },
      requested_max_references_per_node: Keyword.get(opts, :max_references, 0),
      nodes_to_browse: [
        %G.BrowseDescription{
          node_id: node_id,
          browse_direction: Keyword.get(opts, :direction, 0),
          reference_type_id: Keyword.get(opts, :reference_type, %NodeId{namespace: 0, type: :numeric, value: 33}),
          include_subtypes: Keyword.get(opts, :include_subtypes, true),
          node_class_mask: Keyword.get(opts, :node_class_mask, 0),
          result_mask: Keyword.get(opts, :result_mask, 63)
        }
      ]
    }

    case send_request(client, request, timeout) do
      {:ok, %G.BrowseResponse{results: results}} ->
        interpret_browse_results(results)

      {:error, _} = err ->
        err
    end
  end

  @doc """
  Browse many nodes in a single Browse request (one round trip).

  Takes the same options as `browse/3`. Returns `{:ok, results}` with one
  raw `BrowseResult` per node in input order — callers handle per-node
  status codes and continuation points themselves.
  """
  def browse_many(client, node_ids, opts \\ []) when is_list(node_ids) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    nodes_to_browse =
      Enum.map(node_ids, fn node_id ->
        %G.BrowseDescription{
          node_id: node_id,
          browse_direction: Keyword.get(opts, :direction, 0),
          reference_type_id: Keyword.get(opts, :reference_type, %NodeId{namespace: 0, type: :numeric, value: 33}),
          include_subtypes: Keyword.get(opts, :include_subtypes, true),
          node_class_mask: Keyword.get(opts, :node_class_mask, 0),
          result_mask: Keyword.get(opts, :result_mask, 63)
        }
      end)

    request = %G.BrowseRequest{
      request_header: Helpers.request_header(),
      view: %G.ViewDescription{
        view_id: %NodeId{},
        timestamp: nil,
        view_version: 0
      },
      requested_max_references_per_node: Keyword.get(opts, :max_references, 0),
      nodes_to_browse: nodes_to_browse
    }

    case send_request(client, request, timeout) do
      {:ok, %G.BrowseResponse{results: results}} ->
        {:ok, results || []}

      {:error, _} = err ->
        err
    end
  end

  defp interpret_browse_results([%G.BrowseResult{status_code: 0, references: refs, continuation_point: cp}])
       when is_binary(cp) and cp != <<>> do
    {:ok, refs || [], cp}
  end

  defp interpret_browse_results([%G.BrowseResult{status_code: 0, references: refs}]) do
    {:ok, refs || []}
  end

  defp interpret_browse_results([%G.BrowseResult{status_code: status}]) do
    {:error, {:service_error, status}}
  end

  defp interpret_browse_results(results) do
    {:ok, results || []}
  end

  @doc """
  Read node attribute(s).

  Options:
  - `:attribute_id` — attribute to read (default: 13 = Value)
  - `:index_range` — NumericRange string, e.g. "0:2" for first 3 elements of an array,
    "1" for single element, "0:2,0:1" for multi-dimensional ranges
  - `:timestamps_to_return` — 0=Source, 1=Server, 2=Both, 3=Neither (default: 2)
  - `:timeout` — request timeout in ms (default: 30_000)
  """
  def read(client, node_id_or_ids, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)
    # 13 = Value
    attribute_id = Keyword.get(opts, :attribute_id, 13)
    index_range = Keyword.get(opts, :index_range)

    nodes_to_read =
      case node_id_or_ids do
        %NodeId{} = nid ->
          [
            %G.ReadValueId{
              node_id: nid,
              attribute_id: attribute_id,
              index_range: index_range,
              data_encoding: {0, nil}
            }
          ]

        ids when is_list(ids) ->
          Enum.map(ids, fn nid ->
            %G.ReadValueId{
              node_id: nid,
              attribute_id: attribute_id,
              index_range: index_range,
              data_encoding: {0, nil}
            }
          end)
      end

    request = %G.ReadRequest{
      request_header: Helpers.request_header(),
      max_age: 0.0,
      # 2 = Both
      timestamps_to_return: Keyword.get(opts, :timestamps_to_return, 2),
      nodes_to_read: nodes_to_read
    }

    case send_request(client, request, timeout) do
      {:ok, %G.ReadResponse{results: results}} ->
        {:ok, results || []}

      {:error, _} = err ->
        err
    end
  end

  def write(client, node_id, value, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.WriteRequest{
      request_header: Helpers.request_header(),
      nodes_to_write: [
        %G.WriteValue{
          node_id: node_id,
          attribute_id: Keyword.get(opts, :attribute_id, 13),
          index_range: nil,
          value: value
        }
      ]
    }

    case send_request(client, request, timeout) do
      {:ok, %G.WriteResponse{results: results}} ->
        {:ok, results || []}

      {:error, _} = err ->
        err
    end
  end

  def find_servers(client, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.FindServersRequest{
      request_header: Helpers.request_header(),
      endpoint_url: Keyword.get(opts, :endpoint_url),
      locale_ids: Keyword.get(opts, :locale_ids),
      server_uris: Keyword.get(opts, :server_uris)
    }

    case send_request(client, request, timeout) do
      {:ok, %G.FindServersResponse{servers: servers}} -> {:ok, servers || []}
      {:error, _} = err -> err
    end
  end

  def browse_next(client, continuation_point, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)
    release = Keyword.get(opts, :release, false)

    points = if is_list(continuation_point), do: continuation_point, else: [continuation_point]

    request = %G.BrowseNextRequest{
      request_header: Helpers.request_header(),
      release_continuation_points: release,
      continuation_points: points
    }

    case send_request(client, request, timeout) do
      {:ok, %G.BrowseNextResponse{results: results}} ->
        {:ok, results || []}

      {:error, _} = err ->
        err
    end
  end

  def translate_browse_paths(client, browse_paths, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.TranslateBrowsePathsToNodeIdsRequest{
      request_header: Helpers.request_header(),
      browse_paths: browse_paths
    }

    case send_request(client, request, timeout) do
      {:ok, %G.TranslateBrowsePathsToNodeIdsResponse{results: results}} ->
        {:ok, results || []}

      {:error, _} = err ->
        err
    end
  end

  def register_nodes(client, node_ids, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.RegisterNodesRequest{
      request_header: Helpers.request_header(),
      nodes_to_register: node_ids
    }

    case send_request(client, request, timeout) do
      {:ok, %G.RegisterNodesResponse{registered_node_ids: ids}} ->
        {:ok, ids || []}

      {:error, _} = err ->
        err
    end
  end

  def unregister_nodes(client, node_ids, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.UnregisterNodesRequest{
      request_header: Helpers.request_header(),
      nodes_to_unregister: node_ids
    }

    case send_request(client, request, timeout) do
      {:ok, %G.UnregisterNodesResponse{}} -> :ok
      {:error, _} = err -> err
    end
  end

  def call(client, object_id, method_id, input_arguments \\ [], opts \\ []) do
    timeout = Keyword.get(opts, :timeout, @request_timeout)

    request = %G.CallRequest{
      request_header: Helpers.request_header(),
      methods_to_call: [
        %G.CallMethodRequest{
          object_id: object_id,
          method_id: method_id,
          input_arguments: input_arguments
        }
      ]
    }

    case send_request(client, request, timeout) do
      {:ok, %G.CallResponse{results: [%G.CallMethodResult{status_code: 0} = result]}} ->
        {:ok, result.output_arguments || []}

      {:ok, %G.CallResponse{results: [%G.CallMethodResult{status_code: status}]}} ->
        {:error, {:service_error, status}}

      {:ok, %G.CallResponse{results: results}} ->
        {:ok, results}

      {:error, _} = err ->
        err
    end
  end

  # --- Subscription API ---

  @doc """
  Start a subscription manager for this client. Must be called before
  using any subscription/monitored item functions.

  Returns `{:ok, manager_pid}`.
  """
  def start_subscriptions(client) do
    SubscriptionManager.start_link(client)
  end

  @doc """
  Create a subscription. See `SubscriptionManager.create_subscription/2` for options.
  """
  def create_subscription(manager, opts \\ []) do
    SubscriptionManager.create_subscription(manager, opts)
  end

  @doc """
  Modify a subscription's parameters.
  """
  def modify_subscription(manager, subscription_id, opts \\ []) do
    SubscriptionManager.modify_subscription(manager, subscription_id, opts)
  end

  @doc """
  Delete subscriptions by ID.
  """
  def delete_subscriptions(manager, subscription_ids) do
    SubscriptionManager.delete_subscriptions(manager, subscription_ids)
  end

  @doc """
  Enable or disable publishing for subscriptions.
  """
  def set_publishing_mode(manager, enabled, subscription_ids) do
    SubscriptionManager.set_publishing_mode(manager, enabled, subscription_ids)
  end

  @doc """
  Create monitored items on a subscription.
  See `SubscriptionManager.create_monitored_items/4` for item options.
  """
  def create_monitored_items(manager, subscription_id, items, opts \\ []) do
    SubscriptionManager.create_monitored_items(
      manager,
      subscription_id,
      items,
      opts
    )
  end

  @doc """
  Modify monitored items on a subscription.
  """
  def modify_monitored_items(manager, subscription_id, items, opts \\ []) do
    SubscriptionManager.modify_monitored_items(
      manager,
      subscription_id,
      items,
      opts
    )
  end

  @doc """
  Delete monitored items from a subscription.
  """
  def delete_monitored_items(manager, subscription_id, monitored_item_ids) do
    SubscriptionManager.delete_monitored_items(
      manager,
      subscription_id,
      monitored_item_ids
    )
  end

  @doc """
  Transfer subscriptions from another session.
  """
  def transfer_subscriptions(manager, subscription_ids, opts \\ []) do
    SubscriptionManager.transfer_subscriptions(manager, subscription_ids, opts)
  end

  @doc """
  Set the monitoring mode for monitored items.
  """
  def set_monitoring_mode(manager, subscription_id, mode, monitored_item_ids) do
    SubscriptionManager.set_monitoring_mode(
      manager,
      subscription_id,
      mode,
      monitored_item_ids
    )
  end

  @doc """
  Republish a missed notification message.
  """
  def republish(manager, subscription_id, sequence_number) do
    SubscriptionManager.republish(manager, subscription_id, sequence_number)
  end

  def disconnect(client) do
    # Send CloseSecureChannel before stopping
    try do
      :gen_statem.call(client, :close_secure_channel, 5000)
    catch
      :exit, _ -> :ok
    end

    catch_stop(client)
    :ok
  end

  defp send_request(client, request, timeout) do
    # A ServiceFault is an error for every service — translating it here
    # spares each caller from case-clausing on it (e.g. Bad_ResponseTooLarge
    # or Bad_TooManyOperations faults on large Browse requests).
    case :gen_statem.call(client, {:send_request, request}, timeout) do
      {:ok, %G.ServiceFault{response_header: %{service_result: sc}}} ->
        {:error, {:service_fault, sc}}

      other ->
        other
    end
  end

  # --- gen_statem callbacks ---

  @impl true
  def callback_mode, do: [:state_functions, :state_enter]

  @impl true
  def init(%__MODULE__{} = data) do
    tcp_opts = [:binary, active: :once, packet: :raw, nodelay: true]

    case :gen_tcp.connect(to_charlist(data.host), data.port, tcp_opts, @connect_timeout) do
      {:ok, socket} ->
        {:ok, :connecting, %{data | socket: socket}, [{:next_event, :internal, :send_hello}]}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  # --- :connecting ---

  def connecting(:enter, _old, _data), do: :keep_state_and_data

  def connecting(:internal, :send_hello, data) do
    hello = %Transport.Hello{
      protocol_version: 0,
      receive_buffer_size: data.receive_buffer_size,
      send_buffer_size: data.send_buffer_size,
      max_message_size: 0,
      max_chunk_count: 0,
      endpoint_url: data.endpoint_url
    }

    case tcp_send(data, Transport.encode(hello)) do
      :ok ->
        {:next_state, :awaiting_ack, data, [{:state_timeout, @handshake_timeout, :timeout}]}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  def connecting({:call, _from}, :await_ready, _data) do
    {:keep_state_and_data, [:postpone]}
  end

  def connecting(:info, {:tcp_closed, _}, _data), do: {:stop, {:shutdown, :tcp_closed}}
  def connecting(:info, {:tcp_error, _, reason}, _data), do: {:stop, {:shutdown, reason}}

  # --- :awaiting_ack ---

  def awaiting_ack(:enter, _old, _data), do: :keep_state_and_data

  def awaiting_ack(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}

    case Transport.decode(data.buffer) do
      {:ok, %Transport.Acknowledge{} = ack, rest} ->
        data = %{
          data
          | buffer: rest,
            receive_buffer_size: ack.receive_buffer_size,
            send_buffer_size: ack.send_buffer_size
        }

        {:next_state, :opening_channel, data, [{:next_event, :internal, :send_opn}]}

      {:ok, %Transport.Error{} = err, _rest} ->
        {:stop, {:shutdown, {:server_error, err.error, err.reason}}}

      {:error, :insufficient_data} ->
        {:keep_state, data}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  def awaiting_ack({:call, _from}, :await_ready, data) do
    # Postpone until we reach secure_channel_open
    {:keep_state, data, [:postpone]}
  end

  def awaiting_ack(:state_timeout, :timeout, _data), do: {:stop, {:shutdown, :handshake_timeout}}
  def awaiting_ack(:info, {:tcp_closed, _}, _data), do: {:stop, {:shutdown, :tcp_closed}}
  def awaiting_ack(:info, {:tcp_error, _, reason}, _data), do: {:stop, {:shutdown, reason}}

  # --- :opening_channel ---

  def opening_channel(:enter, _old, _data), do: :keep_state_and_data

  def opening_channel(:internal, :send_opn, data) do
    {request_id, data} = next_request_id(data)
    {seq_num, data} = next_sequence_number(data)

    policy = data.policy

    # For ECC, generate_nonce returns {nonce, ephemeral_private_key}
    {client_nonce, ephemeral_private} =
      case SecureChannel.generate_nonce(policy) do
        {nonce, priv} -> {nonce, priv}
        nonce -> {nonce, nil}
      end

    security_mode = if Policy.none?(policy), do: 1, else: 3

    request = %G.OpenSecureChannelRequest{
      request_header: Helpers.request_header(),
      client_protocol_version: 0,
      # 0 = Issue
      request_type: 0,
      security_mode: security_mode,
      client_nonce: client_nonce,
      requested_lifetime: data.token_lifetime || 600_000
    }

    {:ok, body} = Service.encode_request(request)

    server_cert_thumbprint =
      if data.server_certificate, do: Certificate.thumbprint(data.server_certificate)

    chunk = %Chunk{
      header: %Header{message_type: :opn, is_final: :final, secure_channel_id: 0},
      security_header: %AsymmetricSecurityHeader{
        security_policy_uri: policy.uri,
        sender_certificate: data.client_certificate,
        receiver_certificate_thumbprint: server_cert_thumbprint
      },
      sequence_header: %SequenceHeader{sequence_number: seq_num, request_id: request_id},
      body: IO.iodata_to_binary(body)
    }

    {:ok, encoded_data} = sign_opn_chunk(chunk, data)

    case tcp_send(data, encoded_data) do
      :ok ->
        data = %{
          data
          | pending_requests: Map.put(data.pending_requests, request_id, :opn_internal),
            client_nonce: client_nonce,
            ephemeral_private: ephemeral_private
        }

        {:keep_state, data, [{:state_timeout, @handshake_timeout, :timeout}]}

      {:error, reason} ->
        {:stop, {:shutdown, reason}}
    end
  end

  def opening_channel(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    process_chunk_buffer(data, :opening_channel)
  end

  def opening_channel(:state_timeout, :timeout, _data), do: {:stop, {:shutdown, :opn_timeout}}
  def opening_channel(:info, {:tcp_closed, _}, _data), do: {:stop, {:shutdown, :tcp_closed}}
  def opening_channel(:info, {:tcp_error, _, reason}, _data), do: {:stop, {:shutdown, reason}}

  def opening_channel({:call, _from}, :await_ready, _data) do
    {:keep_state_and_data, [:postpone]}
  end

  # --- :secure_channel_open ---

  def secure_channel_open(:enter, _old, %{create_session?: false}) do
    # Discovery-only connection (session: false): channel-level services
    # work without a session, so go straight to serving requests.
    send(self(), :skip_session)
    :keep_state_and_data
  end

  def secure_channel_open(:enter, _old, _data) do
    send(self(), :create_session)
    :keep_state_and_data
  end

  def secure_channel_open(:info, :skip_session, data) do
    {:next_state, :session_active, data}
  end

  def secure_channel_open(:info, :create_session, data) do
    {request_id, data} = next_request_id(data)

    request = %G.CreateSessionRequest{
      request_header: Helpers.request_header(),
      client_description: %G.ApplicationDescription{
        application_uri: client_application_uri(data),
        product_uri: "urn:ex_opcua",
        application_name: {nil, "ExOpcua Client"},
        application_type: 1,
        gateway_server_uri: nil,
        discovery_profile_uri: nil,
        discovery_urls: nil
      },
      server_uri: nil,
      endpoint_url: data.endpoint_url,
      session_name: "ExOpcua Session",
      client_nonce: :crypto.strong_rand_bytes(32),
      client_certificate: data.client_certificate,
      requested_session_timeout: data.session_timeout |> :erlang.float(),
      max_response_message_size: 0
    }

    data = send_internal_request(data, request, request_id, 0, :create_session_internal)

    case data do
      {:error, reason} -> {:stop, {:shutdown, reason}}
      data -> {:keep_state, data, [{:state_timeout, @handshake_timeout, :timeout}]}
    end
  end

  def secure_channel_open(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    process_chunk_buffer(data, :secure_channel_open)
  end

  def secure_channel_open({:call, _from}, :await_ready, _data) do
    {:keep_state_and_data, [:postpone]}
  end

  def secure_channel_open({:call, from}, :get_state, _data) do
    {:keep_state_and_data, [{:reply, from, {:ok, :secure_channel_open}}]}
  end

  def secure_channel_open(:state_timeout, :timeout, _data), do: {:stop, {:shutdown, :session_timeout}}

  def secure_channel_open(:info, {:tcp_closed, _}, _data), do: {:stop, {:shutdown, :tcp_closed}}
  def secure_channel_open(:info, {:tcp_error, _, reason}, _data), do: {:stop, {:shutdown, reason}}

  # --- :activating_session ---

  def activating_session(:enter, _old, _data) do
    send(self(), :activate_session)
    :keep_state_and_data
  end

  def activating_session(:info, :activate_session, data) do
    {request_id, data} = next_request_id(data)

    {identity_token, token_signature} =
      encode_user_identity(data.user_identity, data)

    client_signature = create_client_signature(data)

    request = %G.ActivateSessionRequest{
      request_header: Helpers.request_header(auth_token: data.auth_token),
      client_signature: client_signature,
      client_software_certificates: nil,
      locale_ids: ["en"],
      user_identity_token: identity_token,
      user_token_signature: token_signature
    }

    data = send_internal_request(data, request, request_id, 0, :activate_session_internal)

    case data do
      {:error, reason} -> {:stop, {:shutdown, reason}}
      data -> {:keep_state, data, [{:state_timeout, @handshake_timeout, :timeout}]}
    end
  end

  def activating_session(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    process_chunk_buffer(data, :activating_session)
  end

  def activating_session({:call, _from}, :await_ready, _data) do
    {:keep_state_and_data, [:postpone]}
  end

  def activating_session({:call, from}, :get_state, _data) do
    {:keep_state_and_data, [{:reply, from, {:ok, :activating_session}}]}
  end

  def activating_session(:state_timeout, :timeout, _data), do: {:stop, {:shutdown, :session_timeout}}

  def activating_session(:info, {:tcp_closed, _}, _data), do: {:stop, {:shutdown, :tcp_closed}}
  def activating_session(:info, {:tcp_error, _, reason}, _data), do: {:stop, {:shutdown, reason}}

  # --- :session_active ---

  def session_active(:enter, _old, data) do
    # Start keepalive timer. The postponed :await_ready call will be
    # delivered as a regular call event after this enter handler.
    # Discovery-only connections (session: false) have no session to keep
    # alive; the channel token still renews.
    data =
      if data.session_id do
        %{data | keepalive_ref: Process.send_after(self(), :keepalive, @keepalive_interval)}
      else
        data
      end

    data = schedule_token_renewal(data)
    {:keep_state, data}
  end

  def session_active(:info, {:tcp, socket, packet}, %{socket: socket} = data) do
    :inet.setopts(socket, active: :once)
    data = %{data | buffer: data.buffer <> packet}
    process_chunk_buffer(data, :session_active)
  end

  def session_active({:call, from}, {:send_request, request}, data) do
    {request_id, data} = next_request_id(data)

    # Inject the session's auth token into the request header
    request = inject_auth_token(request, data.auth_token)

    {:ok, body} = Service.encode_request(request)

    chunk = %Chunk{
      header: %Header{
        message_type: :msg,
        is_final: :final,
        secure_channel_id: data.secure_channel_id || 0
      },
      security_header: %SymmetricSecurityHeader{token_id: data.token_id || 0},
      sequence_header: %SequenceHeader{sequence_number: 0, request_id: request_id},
      body: IO.iodata_to_binary(body)
    }

    case send_chunk_or_split(data, chunk) do
      {:ok, data} ->
        data = %{data | pending_requests: Map.put(data.pending_requests, request_id, from)}
        {:keep_state, data}

      {:error, reason, data} ->
        {:keep_state, data, [{:reply, from, {:error, reason}}]}
    end
  end

  def session_active({:call, from}, :get_state, _data) do
    {:keep_state_and_data, [{:reply, from, {:ok, :session_active}}]}
  end

  def session_active({:call, from}, :close_secure_channel, data) do
    if data.token_renew_ref, do: Process.cancel_timer(data.token_renew_ref)
    if data.keepalive_ref, do: Process.cancel_timer(data.keepalive_ref)
    data = send_close_secure_channel(data)
    {:keep_state, data, [{:reply, from, :ok}]}
  end

  def session_active({:call, from}, :await_ready, _data) do
    {:keep_state_and_data, [{:reply, from, :ok}]}
  end

  def session_active(:info, :keepalive, data) do
    # Send a Read of ServerStatus (ns=0, i=2256) to keep the session alive
    {request_id, data} = next_request_id(data)

    request = %G.ReadRequest{
      request_header: Helpers.request_header(auth_token: data.auth_token),
      max_age: 0.0,
      timestamps_to_return: 0,
      nodes_to_read: [
        %G.ReadValueId{
          node_id: %NodeId{namespace: 0, type: :numeric, value: 2256},
          attribute_id: 13,
          index_range: nil,
          data_encoding: {0, nil}
        }
      ]
    }

    data = send_internal_request(data, request, request_id, 0, :keepalive_internal)
    ref = Process.send_after(self(), :keepalive, @keepalive_interval)
    {:keep_state, %{data | keepalive_ref: ref}}
  end

  def session_active(:info, :renew_token, data) do
    {request_id, data} = next_request_id(data)
    {seq_num, data} = next_sequence_number(data)

    policy = data.policy

    {client_nonce, ephemeral_private} =
      case SecureChannel.generate_nonce(policy) do
        {nonce, priv} -> {nonce, priv}
        nonce -> {nonce, nil}
      end

    security_mode = if Policy.none?(policy), do: 1, else: 3

    request = %G.OpenSecureChannelRequest{
      request_header: Helpers.request_header(auth_token: data.auth_token),
      client_protocol_version: 0,
      # 1 = Renew
      request_type: 1,
      security_mode: security_mode,
      client_nonce: client_nonce,
      requested_lifetime: data.token_lifetime || 600_000
    }

    {:ok, body} = Service.encode_request(request)

    server_cert_thumbprint =
      if data.server_certificate, do: Certificate.thumbprint(data.server_certificate)

    chunk = %Chunk{
      header: %Header{
        message_type: :opn,
        is_final: :final,
        secure_channel_id: data.secure_channel_id || 0
      },
      security_header: %AsymmetricSecurityHeader{
        security_policy_uri: policy.uri,
        sender_certificate: data.client_certificate,
        receiver_certificate_thumbprint: server_cert_thumbprint
      },
      sequence_header: %SequenceHeader{sequence_number: seq_num, request_id: request_id},
      body: IO.iodata_to_binary(body)
    }

    {:ok, encoded_data} = sign_opn_chunk(chunk, data)

    case tcp_send(data, encoded_data) do
      :ok ->
        data = %{
          data
          | pending_requests: Map.put(data.pending_requests, request_id, :opn_internal),
            client_nonce: client_nonce,
            ephemeral_private: ephemeral_private
        }

        {:keep_state, data}

      {:error, _reason} ->
        data = schedule_token_renewal(data)
        {:keep_state, data}
    end
  end

  def session_active(:info, {:tcp_closed, _}, data) do
    maybe_reconnect(data, :tcp_closed)
  end

  def session_active(:info, {:tcp_error, _, reason}, data) do
    maybe_reconnect(data, reason)
  end

  # --- :disconnected (reconnection) ---

  def disconnected(:enter, _old, data) do
    # Cancel timers
    if data.keepalive_ref, do: Process.cancel_timer(data.keepalive_ref)
    if data.token_renew_ref, do: Process.cancel_timer(data.token_renew_ref)

    # Clean up old socket and state
    data = %{
      data
      | socket: nil,
        keepalive_ref: nil,
        token_renew_ref: nil,
        token_lifetime: nil,
        buffer: <<>>,
        secure_channel_id: nil,
        token_id: nil,
        auth_token: nil,
        session_id: nil,
        server_nonce: nil,
        sequence_number: 1,
        request_id: 1,
        pending_requests: %{},
        assembler: Chunk.Assembler.new()
    }

    delay = @reconnect_delay * (data.reconnect_attempts + 1)
    {:keep_state, data, [{:state_timeout, delay, :reconnect}]}
  end

  def disconnected(:state_timeout, :reconnect, data) do
    tcp_opts = [:binary, active: :once, packet: :raw, nodelay: true]

    case :gen_tcp.connect(to_charlist(data.host), data.port, tcp_opts, @connect_timeout) do
      {:ok, socket} ->
        data = %{data | socket: socket, reconnect_attempts: data.reconnect_attempts + 1}
        {:next_state, :connecting, data, [{:next_event, :internal, :send_hello}]}

      {:error, _reason} ->
        if data.reconnect_attempts + 1 >= @max_reconnect_attempts do
          {:stop, {:shutdown, :max_reconnect_attempts}}
        else
          data = %{data | reconnect_attempts: data.reconnect_attempts + 1}
          delay = @reconnect_delay * (data.reconnect_attempts + 1)
          {:keep_state, data, [{:state_timeout, delay, :reconnect}]}
        end
    end
  end

  def disconnected({:call, from}, :close_secure_channel, _data) do
    {:keep_state_and_data, [{:reply, from, :ok}]}
  end

  def disconnected({:call, from}, {:send_request, _request}, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :disconnected}}]}
  end

  def disconnected({:call, from}, :get_state, _data) do
    {:keep_state_and_data, [{:reply, from, {:ok, :disconnected}}]}
  end

  def disconnected({:call, _from}, :await_ready, _data) do
    {:keep_state_and_data, [:postpone]}
  end

  # --- Chunk processing ---

  defp process_chunk_buffer(data, current_state) do
    process_chunk_buffer(data, current_state, [])
  end

  defp process_chunk_buffer(data, current_state, acc_actions) do
    case Chunk.decode(data.buffer) do
      {:ok, chunk, rest} ->
        data = %{data | buffer: rest}
        {chunk, data} = decrypt_and_track_sequence(chunk, data)
        process_assembled_chunk(data, chunk, current_state, acc_actions)

      {:error, :insufficient_data} ->
        # A partial chunk is still streaming in — wait for more TCP data.
        keep_state_with_actions(data, acc_actions)

      {:error, reason} ->
        if byte_size(data.buffer) > 0 and not Policy.none?(data.policy) do
          require Logger

          Logger.error("Client Chunk.decode failed: #{inspect(reason)}, buffer size=#{byte_size(data.buffer)}")
        end

        keep_state_with_actions(data, acc_actions)
    end
  end

  defp decrypt_and_track_sequence(chunk, data) do
    case decrypt_inbound_chunk(chunk, data) do
      {:ok, decrypted} ->
        data = update_recv_sequence(data, decrypted.sequence_header.sequence_number)
        {decrypted, data}

      {:error, reason} ->
        require Logger

        Logger.error("Client decrypt_inbound_chunk failed: #{inspect(reason)}")
        {chunk, data}
    end
  end

  defp update_recv_sequence(%{security_ctx: nil} = data, _seq), do: data

  defp update_recv_sequence(data, seq) do
    %{data | security_ctx: %{data.security_ctx | recv_sequence_number: seq}}
  end

  defp process_assembled_chunk(data, chunk, current_state, acc_actions) do
    case Chunk.Assembler.add_chunk(data.assembler, chunk) do
      {:incomplete, assembler} ->
        process_chunk_buffer(%{data | assembler: assembler}, current_state, acc_actions)

      {:complete, assembled, assembler} ->
        data = %{data | assembler: assembler}
        apply_chunk_result(handle_chunk(assembled, data, current_state), current_state, acc_actions)

      {:abort, error_info, assembler} ->
        data = %{data | assembler: assembler}
        apply_chunk_result(handle_abort(chunk.sequence_header.request_id, error_info, data), current_state, acc_actions)
    end
  end

  defp apply_chunk_result({:keep_state, new_data}, current_state, acc_actions) do
    process_chunk_buffer(new_data, current_state, acc_actions)
  end

  defp apply_chunk_result({:keep_state, new_data, actions}, current_state, acc_actions) do
    process_chunk_buffer(new_data, current_state, acc_actions ++ actions)
  end

  defp apply_chunk_result({:next_state, new_state, new_data}, _current_state, acc_actions) do
    {:next_state, new_state, new_data, acc_actions}
  end

  defp apply_chunk_result({:stop, reason}, _current_state, _acc_actions) do
    {:stop, reason}
  end

  defp keep_state_with_actions(data, []), do: {:keep_state, data}
  defp keep_state_with_actions(data, actions), do: {:keep_state, data, actions}

  defp handle_abort(request_id, error_info, data) do
    case Map.pop(data.pending_requests, request_id) do
      {from, pending} when is_tuple(from) ->
        data = %{data | pending_requests: pending}
        {:keep_state, data, [{:reply, from, {:error, {:abort, error_info}}}]}

      {_tag, pending} ->
        {:keep_state, %{data | pending_requests: pending}}
    end
  end

  defp handle_chunk(%Chunk{} = chunk, data, current_state) do
    request_id = chunk.sequence_header.request_id

    case Map.pop(data.pending_requests, request_id) do
      {:opn_internal, pending} ->
        data = %{data | pending_requests: pending}
        handle_opn_response(chunk, data)

      {:create_session_internal, pending} ->
        data = %{data | pending_requests: pending}
        handle_create_session_response(chunk, data)

      {:activate_session_internal, pending} ->
        data = %{data | pending_requests: pending}
        handle_activate_session_response(chunk, data)

      {:keepalive_internal, pending} ->
        {:keep_state, %{data | pending_requests: pending}}

      {from, pending} when is_tuple(from) ->
        data = %{data | pending_requests: pending}
        handle_service_response(chunk, from, data, current_state)

      {nil, _} ->
        {:keep_state, data}
    end
  end

  defp handle_opn_response(chunk, data) do
    case Service.decode_response(chunk.body) do
      {:ok, %G.OpenSecureChannelResponse{} = resp, _rest} ->
        token_lifetime = resp.security_token.revised_lifetime || 600_000

        security_ctx =
          if !Policy.none?(data.policy) do
            derive_security_ctx(data.policy, data.client_nonce, resp.server_nonce, resp.security_token.token_id, data)
          end

        # Store server certificate from OPN response if we don't have one yet
        server_cert =
          data.server_certificate ||
            (chunk.security_header && chunk.security_header.sender_certificate)

        data = %{
          data
          | secure_channel_id: resp.security_token.channel_id,
            token_id: resp.security_token.token_id,
            token_lifetime: token_lifetime,
            server_nonce: resp.server_nonce,
            security_ctx: security_ctx,
            server_certificate: server_cert
        }

        # If this is a renewal (we already have a session), stay in current state
        # and schedule next renewal. Otherwise, transition to secure_channel_open.
        if data.session_id == nil do
          {:next_state, :secure_channel_open, data}
        else
          data = schedule_token_renewal(data)
          {:keep_state, data}
        end

      {:error, reason} ->
        {:stop, {:shutdown, {:opn_decode_error, reason}}}
    end
  end

  defp derive_security_ctx(policy, client_nonce, server_nonce, token_id, data) do
    keys =
      if Policy.ecc?(policy) do
        # ECC: ECDH shared secret + HKDF key derivation
        curve = Policy.curve(policy)
        hash = Policy.kdf_hash(policy)

        # Decode server's ephemeral public key from server_nonce
        coord_size = Policy.curve_coord_size(policy)
        {:ok, server_ephemeral_pub} = Crypto.decode_ecc_nonce(server_nonce, coord_size)

        # Compute ECDH shared secret (x-coordinate)
        shared_secret =
          Crypto.ecdh_shared_secret(server_ephemeral_pub, data.ephemeral_private, curve)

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
        # RSA: P_SHA256 key derivation
        Crypto.derive_keys(
          client_nonce: client_nonce,
          server_nonce: server_nonce,
          signing_key_length: policy.derived_signature_key_length,
          encrypting_key_length: encrypting_key_length(policy),
          iv_length: policy.initialization_vector_length
        )
      end

    %{
      signing_key: keys.client_signing_key,
      encrypting_key: keys.client_encrypting_key,
      iv: keys.client_iv,
      peer_signing_key: keys.server_signing_key,
      peer_encrypting_key: keys.server_encrypting_key,
      peer_iv: keys.server_iv,
      token_id: token_id,
      send_sequence_number: 0,
      recv_sequence_number: 0
    }
  end

  defp handle_service_response(chunk, from, data, _current_state) do
    case Service.decode_response(chunk.body) do
      {:ok, response, _rest} ->
        {:keep_state, data, [{:reply, from, {:ok, response}}]}

      {:error, reason} ->
        {:keep_state, data, [{:reply, from, {:error, {:decode_error, reason}}}]}
    end
  end

  defp handle_create_session_response(chunk, data) do
    case Service.decode_response(chunk.body) do
      {:ok, %G.CreateSessionResponse{} = resp, _rest} ->
        data = %{
          data
          | session_id: resp.session_id,
            auth_token: resp.authentication_token,
            server_nonce: resp.server_nonce,
            server_endpoints: resp.server_endpoints,
            session_timeout: trunc(resp.revised_session_timeout || data.session_timeout)
        }

        {:next_state, :activating_session, data}

      {:ok, %G.ServiceFault{response_header: %{service_result: sc}}, _rest} ->
        {:stop, {:shutdown, {:create_session_error, sc}}}

      {:error, reason} ->
        {:stop, {:shutdown, {:create_session_error, reason}}}
    end
  end

  defp handle_activate_session_response(chunk, data) do
    case Service.decode_response(chunk.body) do
      {:ok, %G.ActivateSessionResponse{response_header: %{service_result: sc}}, _rest}
      when sc != 0 ->
        {:stop, {:shutdown, {:activate_session_error, sc}}}

      {:ok, %G.ActivateSessionResponse{} = resp, _rest} ->
        data = %{data | server_nonce: resp.server_nonce}
        {:next_state, :session_active, data}

      {:ok, %G.ServiceFault{response_header: %{service_result: sc}}, _rest} ->
        {:stop, {:shutdown, {:activate_session_error, sc}}}

      {:error, reason} ->
        {:stop, {:shutdown, {:activate_session_error, reason}}}
    end
  end

  defp send_internal_request(data, request, request_id, _seq_num, tag) do
    {:ok, body} = Service.encode_request(request)

    chunk = %Chunk{
      header: %Header{
        message_type: :msg,
        is_final: :final,
        secure_channel_id: data.secure_channel_id || 0
      },
      security_header: %SymmetricSecurityHeader{token_id: data.token_id || 0},
      sequence_header: %SequenceHeader{sequence_number: 0, request_id: request_id},
      body: IO.iodata_to_binary(body)
    }

    case send_chunk_or_split(data, chunk) do
      {:ok, data} ->
        %{data | pending_requests: Map.put(data.pending_requests, request_id, tag)}

      {:error, reason, _data} ->
        {:error, reason}
    end
  end

  defp encode_user_identity(:anonymous, data) do
    endpoints = data.server_endpoints
    policy_id = find_policy_id(endpoints, :anonymous) || "anonymous"
    token_body = IO.iodata_to_binary(Binary.encode_string(policy_id))

    ext_obj = %ExtensionObject{
      type_id: %NodeId{namespace: 0, type: :numeric, value: 321},
      encoding: :binary,
      body: token_body
    }

    {ext_obj, %G.SignatureData{algorithm: nil, signature: nil}}
  end

  defp encode_user_identity(nil, data), do: encode_user_identity(:anonymous, data)

  defp encode_user_identity({:username, username, password}, data) do
    endpoints = data.server_endpoints
    {policy_id, token_security_uri} = find_token_policy(endpoints, :user_name)
    policy_id = policy_id || "username"

    # Per Part 4, §7.37.4: if the UserTokenPolicy doesn't specify a security policy,
    # fall back to the endpoint's (channel's) security policy
    effective_security_uri =
      if token_security_uri != nil and token_security_uri != "" do
        token_security_uri
      else
        policy_to_uri(data.security_policy)
      end

    # Encrypt password when security policy is not None
    {encrypted_password, encryption_algorithm} =
      encrypt_password(password, data.server_nonce, data.server_certificate, effective_security_uri)

    token_body =
      IO.iodata_to_binary([
        Binary.encode_string(policy_id),
        Binary.encode_string(username),
        Binary.encode_byte_string(encrypted_password),
        Binary.encode_string(encryption_algorithm)
      ])

    ext_obj = %ExtensionObject{
      type_id: %NodeId{namespace: 0, type: :numeric, value: 324},
      encoding: :binary,
      body: token_body
    }

    {ext_obj, %G.SignatureData{algorithm: nil, signature: nil}}
  end

  defp encode_user_identity({:x509, cert_der, _private_key_der}, data) do
    endpoints = data.server_endpoints
    policy_id = find_policy_id(endpoints, :certificate) || "certificate"

    token_body =
      IO.iodata_to_binary([
        Binary.encode_string(policy_id),
        Binary.encode_byte_string(cert_der)
      ])

    ext_obj = %ExtensionObject{
      type_id: %NodeId{namespace: 0, type: :numeric, value: 327},
      encoding: :binary,
      body: token_body
    }

    {ext_obj, %G.SignatureData{algorithm: nil, signature: nil}}
  end

  # Per Part 4, §7.37.4: password encryption for secure channels
  defp encrypt_password(password, server_nonce, server_cert, token_security_uri) do
    none_uri = Policy.none_uri()

    if token_security_uri != nil and token_security_uri != none_uri and server_cert != nil do
      password_bytes = if is_binary(password), do: password, else: to_string(password)
      nonce = server_nonce || <<>>
      # Plaintext = length(password + nonce) as UInt32 LE || password || nonce
      plaintext_inner = password_bytes <> nonce
      plaintext = <<byte_size(plaintext_inner)::little-32>> <> plaintext_inner

      {:ok, parsed} = Certificate.parse(server_cert)
      enc_algo = token_uri_to_encryption_algo(token_security_uri)
      encrypted = Crypto.rsa_encrypt(enc_algo, parsed.public_key, plaintext)
      enc_uri = token_uri_to_encryption_uri(token_security_uri)
      {encrypted, enc_uri}
    else
      {password, nil}
    end
  end

  defp token_uri_to_encryption_algo(uri) do
    cond do
      String.contains?(uri, "Basic256Sha256") -> :rsa_oaep_sha1
      String.contains?(uri, "Aes128_Sha256_RsaOaep") -> :rsa_oaep_sha1
      String.contains?(uri, "Aes256_Sha256_RsaPss") -> :rsa_oaep_sha256
      true -> :rsa_oaep_sha1
    end
  end

  defp token_uri_to_encryption_uri(uri) do
    if String.contains?(uri, "RsaPss") do
      "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
    else
      "http://www.w3.org/2001/04/xmlenc#rsa-oaep"
    end
  end

  defp find_policy_id(nil, _token_type), do: nil

  defp find_policy_id(endpoints, token_type) when is_list(endpoints) do
    endpoints
    |> all_identity_tokens()
    |> Enum.find_value(fn policy ->
      if policy.token_type == token_type, do: policy.policy_id
    end)
  end

  defp find_token_policy(nil, _token_type), do: {nil, nil}

  defp find_token_policy(endpoints, token_type) when is_list(endpoints) do
    endpoints
    |> all_identity_tokens()
    |> Enum.find_value({nil, nil}, fn policy ->
      if policy.token_type == token_type,
        do: {policy.policy_id, policy.security_policy_uri}
    end)
  end

  defp all_identity_tokens(endpoints) do
    Enum.flat_map(endpoints, fn endpoint ->
      endpoint.user_identity_tokens || []
    end)
  end

  # --- Helpers ---

  defp maybe_reconnect(%{auto_reconnect: true} = data, _reason) do
    # Reply error to all pending service requests
    data = fail_pending_requests(data, :disconnected)
    {:next_state, :disconnected, data}
  end

  defp maybe_reconnect(_data, reason) do
    {:stop, {:shutdown, reason}}
  end

  defp fail_pending_requests(data, reason) do
    pending =
      Enum.reduce(data.pending_requests, %{}, fn
        {_id, from}, acc when is_tuple(from) ->
          :gen_statem.reply(from, {:error, reason})
          acc

        {_id, _tag}, acc ->
          acc
      end)

    %{data | pending_requests: pending}
  end

  defp schedule_token_renewal(data) do
    if data.token_renew_ref, do: Process.cancel_timer(data.token_renew_ref)
    lifetime = data.token_lifetime || 600_000
    # Renew at 75% of lifetime
    delay = trunc(lifetime * 0.75)
    ref = Process.send_after(self(), :renew_token, delay)
    %{data | token_renew_ref: ref}
  end

  defp send_close_secure_channel(data) do
    {request_id, data} = next_request_id(data)
    {seq_num, data} = next_sequence_number(data)

    request = %G.CloseSecureChannelRequest{
      # Null token when no session exists (discovery-only connections).
      request_header: Helpers.request_header(auth_token: data.auth_token || %NodeId{})
    }

    {:ok, body} = Service.encode_request(request)

    chunk = %Chunk{
      header: %Header{
        message_type: :clo,
        is_final: :final,
        secure_channel_id: data.secure_channel_id || 0
      },
      security_header: %SymmetricSecurityHeader{token_id: data.token_id || 0},
      sequence_header: %SequenceHeader{sequence_number: seq_num, request_id: request_id},
      body: IO.iodata_to_binary(body)
    }

    {:ok, encoded} = encode_secure_chunk(chunk, data)
    tcp_send(data, encoded)

    data
  end

  defp send_chunk_or_split(data, chunk) do
    chunks = Chunk.split(chunk, data.send_buffer_size, data.sequence_number)
    data = %{data | sequence_number: data.sequence_number + length(chunks)}

    result =
      Enum.reduce_while(chunks, :ok, fn c, :ok ->
        {:ok, encoded} = encode_secure_chunk(c, data)

        case tcp_send(data, encoded) do
          :ok -> {:cont, :ok}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)

    # Update send sequence tracking for symmetric security (per-message IV)
    data =
      if data.security_ctx do
        seq = data.sequence_number - 1
        %{data | security_ctx: %{data.security_ctx | send_sequence_number: seq}}
      else
        data
      end

    case result do
      :ok -> {:ok, data}
      {:error, reason} -> {:error, reason, data}
    end
  end

  defp next_request_id(data) do
    {data.request_id, %{data | request_id: data.request_id + 1}}
  end

  defp next_sequence_number(data) do
    {data.sequence_number, %{data | sequence_number: data.sequence_number + 1}}
  end

  defp tcp_send(data, iodata) do
    :gen_tcp.send(data.socket, IO.iodata_to_binary(iodata))
  end

  defp parse_endpoint_url(url) do
    # Parse "opc.tcp://host:port/path"
    uri = URI.parse(url)
    host = uri.host || "localhost"
    port = uri.port || 4840
    {host, port}
  end

  defp catch_stop(pid) do
    :gen_statem.stop(pid, :normal, 5000)
  catch
    :exit, _ -> :ok
  end

  defp inject_auth_token(%{request_header: header} = request, auth_token) when not is_nil(auth_token) do
    %{request | request_header: %{header | authentication_token: auth_token}}
  end

  defp inject_auth_token(request, _auth_token), do: request

  # --- Security helpers ---

  defp create_client_signature(%{client_private_key: nil}) do
    %G.SignatureData{algorithm: nil, signature: nil}
  end

  defp create_client_signature(data) do
    # Per Part 4, §5.6.3.2: sign(ServerCertificate || ServerNonce)
    to_sign = (data.server_certificate || <<>>) <> (data.server_nonce || <<>>)
    sig_algo = data.policy.asymmetric_signature_algorithm

    signature =
      if Policy.ecc?(data.policy) do
        Crypto.ecdsa_sign(sig_algo, data.client_private_key, to_sign)
      else
        Crypto.rsa_sign(sig_algo, data.client_private_key, to_sign)
      end

    algorithm_uri = signature_algorithm_uri(sig_algo)
    %G.SignatureData{algorithm: algorithm_uri, signature: signature}
  end

  defp signature_algorithm_uri(:rsa_pkcs15_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
  defp signature_algorithm_uri(:rsa_pss_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256-pss"
  defp signature_algorithm_uri(:ecdsa_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
  defp signature_algorithm_uri(:ecdsa_sha384), do: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"

  defp encode_secure_chunk(chunk, %{policy: policy, security_ctx: ctx}) when not is_nil(ctx) do
    SecureChannel.sign_and_encrypt(chunk, policy, %{
      security_mode: :sign_and_encrypt,
      signing_key: ctx.signing_key,
      encrypting_key: ctx.encrypting_key,
      iv: ctx.iv,
      token_id: ctx.token_id,
      last_sequence_number: ctx.send_sequence_number
    })
  end

  defp encode_secure_chunk(chunk, _data) do
    {:ok, Chunk.encode(chunk)}
  end

  defp decrypt_inbound_chunk(%Chunk{security_header: %AsymmetricSecurityHeader{}} = chunk, data) do
    if Policy.none?(data.policy) do
      {:ok, chunk}
    else
      # For ECC, OPN is sign-only — only need sender's public key
      # For RSA, we also need our private key to decrypt
      ctx =
        if Policy.ecc?(data.policy) do
          # Extract server public key from OPN response sender_certificate if available
          server_pub = server_public_key_from_chunk(chunk) || server_public_key(data)
          %{security_mode: :sign_and_encrypt, sender_public_key: server_pub}
        else
          %{
            security_mode: :sign_and_encrypt,
            sender_public_key: server_public_key(data),
            receiver_private_key: data.client_private_key,
            receiver_key_length_bits: rsa_key_length_bits_private(data.client_private_key)
          }
        end

      SecureChannel.verify_and_decrypt(chunk, data.policy, ctx)
    end
  end

  defp decrypt_inbound_chunk(%Chunk{security_header: %SymmetricSecurityHeader{}} = chunk, data) do
    if data.security_ctx do
      ctx = data.security_ctx

      SecureChannel.verify_and_decrypt(chunk, data.policy, %{
        security_mode: :sign_and_encrypt,
        signing_key: ctx.peer_signing_key,
        encrypting_key: ctx.peer_encrypting_key,
        iv: ctx.peer_iv,
        token_id: ctx.token_id,
        last_sequence_number: ctx.recv_sequence_number
      })
    else
      {:ok, chunk}
    end
  end

  defp server_public_key(%{server_certificate: cert}) when not is_nil(cert) do
    {:ok, parsed} = Certificate.parse(cert)
    parsed.public_key
  end

  defp server_public_key(_data), do: nil

  defp server_public_key_from_chunk(%Chunk{security_header: %AsymmetricSecurityHeader{sender_certificate: cert}})
       when not is_nil(cert) do
    {:ok, parsed} = Certificate.parse(cert)
    parsed.public_key
  end

  defp server_public_key_from_chunk(_), do: nil

  # Servers verify that the ApplicationUri in the session's client
  # description matches the client certificate's SAN URI
  # (Bad_CertificateUriInvalid otherwise) — so when a certificate is
  # present, derive the URI from it unless explicitly overridden.
  defp client_application_uri(%{application_uri: uri}) when is_binary(uri), do: uri

  defp client_application_uri(%{client_certificate: cert}) when is_binary(cert) do
    case Certificate.application_uri(cert) do
      {:ok, uri} -> uri
      _ -> "urn:ex_opcua:client"
    end
  end

  defp client_application_uri(_data), do: "urn:ex_opcua:client"

  defp resolve_client_credentials(policy, opts, host) do
    cond do
      Policy.none?(policy) ->
        {nil, nil}

      Keyword.has_key?(opts, :client_certificate) ->
        cert_der = Keyword.fetch!(opts, :client_certificate)
        key_der = Keyword.fetch!(opts, :client_private_key)
        {:ok, %{private_key: key_parsed}} = Certificate.parse_private_key(key_der)
        {cert_der, key_parsed}

      true ->
        generate_client_credentials(policy, host)
    end
  end

  defp generate_client_credentials(policy, host) do
    gen_opts = [
      application_uri: "urn:ex_opcua:client",
      application_name: "ExOpcua Client",
      hostname: host
    ]

    gen_opts =
      if Policy.ecc?(policy),
        do: Keyword.put(gen_opts, :curve, Policy.curve(policy)),
        else: gen_opts

    {:ok, cert_der, key_der} = Certificate.generate_self_signed(gen_opts)
    {:ok, %{private_key: key_parsed}} = Certificate.parse_private_key(key_der)
    {cert_der, key_parsed}
  end

  defp sign_opn_chunk(chunk, %{policy: policy} = data) do
    if Policy.none?(policy) do
      {:ok, Chunk.encode(chunk)}
    else
      {:ok, server_parsed} = Certificate.parse(data.server_certificate)
      ctx = build_opn_sign_ctx(policy, data.client_private_key, server_parsed.public_key)
      SecureChannel.sign_and_encrypt(chunk, policy, ctx)
    end
  end

  defp build_opn_sign_ctx(policy, private_key, server_public_key) do
    if Policy.ecc?(policy) do
      %{security_mode: :sign_and_encrypt, sender_private_key: private_key}
    else
      %{
        security_mode: :sign_and_encrypt,
        sender_private_key: private_key,
        receiver_public_key: server_public_key,
        receiver_key_length_bits: rsa_key_length_bits(server_public_key)
      }
    end
  end

  defp rsa_key_length_bits({:RSAPublicKey, modulus, _}) do
    byte_size(:binary.encode_unsigned(modulus)) * 8
  end

  defp rsa_key_length_bits_private({:RSAPrivateKey, _, modulus, _, _, _, _, _, _, _, _}) do
    byte_size(:binary.encode_unsigned(modulus)) * 8
  end

  defp encrypting_key_length(%Policy{symmetric_encryption_algorithm: :aes_256_cbc}), do: 256
  defp encrypting_key_length(%Policy{symmetric_encryption_algorithm: :aes_128_cbc}), do: 128
  defp encrypting_key_length(_), do: 256
end
