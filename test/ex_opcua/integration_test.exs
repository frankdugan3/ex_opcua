defmodule ExOpcua.IntegrationTest do
  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Client.Client
  alias ExOpcua.Client.SubscriptionManager
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.DataValue
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.LocalizedText
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.QualifiedName
  alias ExOpcua.Types.Variant

  @server_config %{
    application_name: "TestServer",
    application_uri: "urn:test:server",
    product_uri: "urn:test:product",
    endpoint_url: "opc.tcp://localhost:0",
    security_policies: [:none],
    user_token_policies: [:anonymous, :username, :x509]
  }

  setup do
    Process.flag(:trap_exit, true)
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    types_id = %NodeId{namespace: 0, type: :numeric, value: 86}

    # Standard reference type hierarchy (needed for include_subtypes browsing)
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_component = %NodeId{namespace: 0, type: :numeric, value: 47}

    AddressSpace.add_node(
      as,
      Node.reference_type(hierarchical_refs, {0, "HierarchicalReferences"}, is_abstract: true)
    )

    AddressSpace.add_node(as, Node.reference_type(has_child, {0, "HasChild"}, is_abstract: true))

    AddressSpace.add_node(
      as,
      Node.reference_type(organizes, {0, "Organizes"}, inverse_name: "OrganizedBy")
    )

    AddressSpace.add_node(
      as,
      Node.reference_type(has_component, {0, "HasComponent"}, inverse_name: "ComponentOf")
    )

    AddressSpace.add_node(
      as,
      Node.reference_type(has_subtype, {0, "HasSubtype"}, inverse_name: "SubtypeOf")
    )

    # HierarchicalReferences -> HasChild -> Organizes, HasComponent
    AddressSpace.add_reference(as, hierarchical_refs, has_subtype, has_child)
    AddressSpace.add_reference(as, has_child, has_subtype, organizes)
    AddressSpace.add_reference(as, has_child, has_subtype, has_component)

    AddressSpace.add_node(as, Node.object(root_id, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects_id, {0, "Objects"}))
    AddressSpace.add_node(as, Node.object(types_id, {0, "Types"}))

    AddressSpace.add_reference(as, root_id, organizes, objects_id)
    AddressSpace.add_reference(as, root_id, organizes, types_id)

    temp_id = %NodeId{namespace: 2, type: :numeric, value: 1001}

    AddressSpace.add_node(
      as,
      Node.variable(temp_id, {2, "Temperature"},
        value: %Variant{type: :int32, value: 42},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        access_level: 3
      )
    )

    AddressSpace.add_reference(as, objects_id, organizes, temp_id)

    method_id = %NodeId{namespace: 2, type: :numeric, value: 2000}
    AddressSpace.add_node(as, Node.method(method_id, {2, "Greet"}))

    has_component = %NodeId{namespace: 0, type: :numeric, value: 47}
    AddressSpace.add_reference(as, objects_id, has_component, method_id)

    {:ok, listener} =
      Listener.start_link(
        port: 0,
        server_config: @server_config,
        address_space: as,
        callback_module: ExOpcua.IntegrationTest.TestCallbacks
      )

    port = Listener.port(listener)
    url = "opc.tcp://localhost:#{port}"

    on_exit(fn ->
      try do
        Listener.stop(listener)
      catch
        :exit, _ -> :ok
      end
    end)

    %{listener: listener, port: port, url: url, address_space: as}
  end

  describe "handshake" do
    test "completes full handshake: HEL/ACK + OPN + CreateSession + ActivateSession", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      assert {:ok, :session_active} = Client.state(client)
      Client.disconnect(client)
    end

    test "dials :connect_host/:connect_port while the Hello carries the endpoint URL", %{
      port: port
    } do
      # Tunnel scenario: the endpoint URL names the (unresolvable) server
      # address; the TCP dial address is supplied separately.
      {:ok, client} =
        Client.connect("opc.tcp://server.behind.tunnel.invalid:4840",
          security_policy: :none,
          connect_host: "localhost",
          connect_port: port
        )

      assert {:ok, :session_active} = Client.state(client)
      Client.disconnect(client)
    end

    test "session: false gives a discovery-only connection serving get_endpoints", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none, session: false)

      assert {:ok, endpoints} = Client.get_endpoints(client)
      assert endpoints != []

      # Disconnect must CLO cleanly with a null auth token (no session) —
      # not crash the connection process encoding a nil NodeId.
      ref = Process.monitor(client)
      Client.disconnect(client)
      assert_receive {:DOWN, ^ref, :process, _, reason}, 5_000
      assert reason == :normal
    end

    test "browse_many browses several nodes in one request", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      root = %NodeId{namespace: 0, type: :numeric, value: 84}
      objects = %NodeId{namespace: 0, type: :numeric, value: 85}

      assert {:ok, [root_result, objects_result]} = Client.browse_many(client, [root, objects])

      assert %G.BrowseResult{status_code: 0} = root_result
      assert %G.BrowseResult{status_code: 0} = objects_result
      assert root_result.references != []

      Client.disconnect(client)
    end

    test "multiple clients can connect simultaneously", %{url: url} do
      {:ok, c1} = Client.connect(url, security_policy: :none)
      {:ok, c2} = Client.connect(url, security_policy: :none)

      assert {:ok, :session_active} = Client.state(c1)
      assert {:ok, :session_active} = Client.state(c2)

      Client.disconnect(c1)
      Client.disconnect(c2)
    end
  end

  describe "get_endpoints" do
    test "returns endpoint descriptions from the real server", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, endpoints} = Client.get_endpoints(client)

      assert endpoints != []
      [ep | _] = endpoints
      assert ep.security_policy_uri == "http://opcfoundation.org/UA/SecurityPolicy#None"
      assert ep.server.application_uri == "urn:test:server"

      Client.disconnect(client)
    end
  end

  describe "find_servers" do
    test "returns application descriptions", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, servers} = Client.find_servers(client)

      assert servers != []
      [srv | _] = servers
      assert srv.application_uri == "urn:test:server"
      assert srv.application_name == %LocalizedText{locale: nil, text: "TestServer"}

      Client.disconnect(client)
    end
  end

  describe "browse" do
    test "browses root node and finds Objects and Types", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, results} =
        Client.browse(client, %NodeId{namespace: 0, type: :numeric, value: 84})

      assert length(results) >= 2

      browse_names = Enum.map(results, & &1.browse_name)
      assert %QualifiedName{namespace_index: 0, name: "Objects"} in browse_names
      assert %QualifiedName{namespace_index: 0, name: "Types"} in browse_names

      Client.disconnect(client)
    end

    test "browses Objects folder and finds Temperature variable", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, results} =
        Client.browse(client, %NodeId{namespace: 0, type: :numeric, value: 85})

      names = Enum.map(results, fn ref -> ref.browse_name end)
      assert %QualifiedName{namespace_index: 2, name: "Temperature"} in names

      Client.disconnect(client)
    end
  end

  describe "browse_next" do
    test "returns results for continuation point (server returns Bad_ContinuationPointInvalid)",
         %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      # Server doesn't support continuation points yet, returns BrowseResult with error status
      {:ok, results} = Client.browse_next(client, <<1, 2, 3, 4>>)
      # BrowseNextResponse returns results with status codes
      assert is_list(results)

      Client.disconnect(client)
    end
  end

  describe "read" do
    test "reads a variable node value", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, [data_value]} =
        Client.read(client, %NodeId{namespace: 2, type: :numeric, value: 1001})

      assert data_value.value == %Variant{type: :int32, value: 42}
      assert data_value.status == 0

      Client.disconnect(client)
    end

    test "returns Bad_NodeIdUnknown for nonexistent node", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, [data_value]} =
        Client.read(client, %NodeId{namespace: 99, type: :numeric, value: 99_999})

      # Bad_NodeIdUnknown
      assert data_value.status == 0x80340000

      Client.disconnect(client)
    end

    test "reads with index_range option", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, [_data_value]} =
        Client.read(client, %NodeId{namespace: 2, type: :numeric, value: 1001}, index_range: "0:2")

      Client.disconnect(client)
    end
  end

  describe "write" do
    test "writes to a variable node", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      data_value = %DataValue{
        value: %Variant{type: :int32, value: 99},
        status: 0,
        source_timestamp: nil,
        source_picoseconds: 0,
        server_timestamp: nil,
        server_picoseconds: 0
      }

      {:ok, [status]} =
        Client.write(client, %NodeId{namespace: 2, type: :numeric, value: 1001}, data_value)

      assert status == 0

      # Read back to verify
      {:ok, [dv]} = Client.read(client, %NodeId{namespace: 2, type: :numeric, value: 1001})
      assert dv.value == %Variant{type: :int32, value: 99}

      Client.disconnect(client)
    end
  end

  describe "translate_browse_paths" do
    test "translates a browse path to node id", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      browse_paths = [
        %G.BrowsePath{
          starting_node: %NodeId{namespace: 0, type: :numeric, value: 84},
          relative_path: %G.RelativePath{
            elements: [
              %G.RelativePathElement{
                reference_type_id: %NodeId{namespace: 0, type: :numeric, value: 35},
                is_inverse: false,
                include_subtypes: false,
                target_name: {0, "Objects"}
              }
            ]
          }
        }
      ]

      {:ok, results} = Client.translate_browse_paths(client, browse_paths)
      assert length(results) == 1
      [result] = results
      assert result.status_code == 0
      assert length(result.targets) == 1

      Client.disconnect(client)
    end
  end

  describe "register_nodes" do
    test "registers nodes for optimized access", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      {:ok, [registered]} =
        Client.register_nodes(client, [%NodeId{namespace: 2, type: :numeric, value: 1001}])

      assert registered == %NodeId{namespace: 2, type: :numeric, value: 1001}

      Client.disconnect(client)
    end
  end

  describe "unregister_nodes" do
    test "unregisters previously registered nodes", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      assert :ok =
               Client.unregister_nodes(client, [
                 %NodeId{namespace: 2, type: :numeric, value: 1001}
               ])

      Client.disconnect(client)
    end
  end

  describe "call" do
    test "invokes a method via callback module", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)

      object_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      method_id = %NodeId{namespace: 2, type: :numeric, value: 2000}
      input_args = [%Variant{type: :string, value: "world"}]

      {:ok, output_args} = Client.call(client, object_id, method_id, input_args)
      assert length(output_args) == 1
      [arg] = output_args
      assert arg == %Variant{type: :string, value: "hello world"}

      Client.disconnect(client)
    end
  end

  describe "close" do
    test "sends CLO message on disconnect", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      assert {:ok, :session_active} = Client.state(client)
      Client.disconnect(client)
      # If we got here without error, the close completed cleanly
    end
  end

  describe "auto_reconnect" do
    test "reconnects after server closes connection", %{address_space: as} do
      # Start a separate server for this test so we can stop/restart it
      {:ok, listener1} =
        Listener.start_link(
          port: 0,
          server_config: @server_config,
          address_space: as,
          callback_module: ExOpcua.IntegrationTest.TestCallbacks
        )

      port = Listener.port(listener1)
      url = "opc.tcp://localhost:#{port}"

      {:ok, client} = Client.connect(url, security_policy: :none, auto_reconnect: true)
      assert {:ok, :session_active} = Client.state(client)

      # Stop the server
      Listener.stop(listener1)

      # Wait a moment for the client to detect the disconnect
      Process.sleep(200)

      # Start a new server on the same port
      {:ok, listener2} =
        Listener.start_link(
          port: port,
          server_config: @server_config,
          address_space: as,
          callback_module: ExOpcua.IntegrationTest.TestCallbacks
        )

      # Wait for reconnection (client retries with backoff)
      Process.sleep(6000)
      assert {:ok, :session_active} = Client.state(client)

      Client.disconnect(client)
      Listener.stop(listener2)
    end

    test "stops when auto_reconnect is false", %{address_space: as} do
      Process.flag(:trap_exit, true)

      {:ok, listener} =
        Listener.start_link(
          port: 0,
          server_config: @server_config,
          address_space: as,
          callback_module: ExOpcua.IntegrationTest.TestCallbacks
        )

      port = Listener.port(listener)
      url = "opc.tcp://localhost:#{port}"

      {:ok, client} = Client.connect(url, security_policy: :none, auto_reconnect: false)
      assert {:ok, :session_active} = Client.state(client)

      Listener.stop(listener)

      assert_receive {:EXIT, ^client, {:shutdown, :tcp_closed}}, 5000
    end
  end

  describe "username authentication" do
    test "activates session with username token", %{url: url} do
      {:ok, client} =
        Client.connect(url,
          security_policy: :none,
          user_identity: {:username, "admin", "secret"}
        )

      assert {:ok, :session_active} = Client.state(client)
      Client.disconnect(client)
    end
  end

  describe "x509 authentication" do
    test "activates session with x509 token", %{url: url} do
      fake_cert = :crypto.strong_rand_bytes(256)
      fake_key = :crypto.strong_rand_bytes(128)

      {:ok, client} =
        Client.connect(url,
          security_policy: :none,
          user_identity: {:x509, fake_cert, fake_key}
        )

      assert {:ok, :session_active} = Client.state(client)
      Client.disconnect(client)
    end
  end

  describe "filter_endpoints" do
    test "filters by security policy" do
      endpoints = [
        %G.EndpointDescription{
          endpoint_url: "a",
          server: nil,
          server_certificate: nil,
          security_mode: 1,
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#None",
          user_identity_tokens: nil,
          transport_profile_uri: nil,
          security_level: 0
        },
        %G.EndpointDescription{
          endpoint_url: "b",
          server: nil,
          server_certificate: nil,
          security_mode: 3,
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
          user_identity_tokens: nil,
          transport_profile_uri: nil,
          security_level: 1
        }
      ]

      none = Client.filter_endpoints(endpoints, security_policy: :none)
      assert length(none) == 1
      assert hd(none).security_policy_uri == "http://opcfoundation.org/UA/SecurityPolicy#None"
    end

    test "filters by security mode" do
      endpoints = [
        %G.EndpointDescription{
          endpoint_url: "a",
          server: nil,
          server_certificate: nil,
          security_mode: 1,
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#None",
          user_identity_tokens: nil,
          transport_profile_uri: nil,
          security_level: 0
        },
        %G.EndpointDescription{
          endpoint_url: "b",
          server: nil,
          server_certificate: nil,
          security_mode: 3,
          security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
          user_identity_tokens: nil,
          transport_profile_uri: nil,
          security_level: 1
        }
      ]

      sign_and_encrypt = Client.filter_endpoints(endpoints, security_mode: 3)
      assert length(sign_and_encrypt) == 1
      assert hd(sign_and_encrypt).security_mode == 3
    end
  end

  describe "subscriptions" do
    test "creates and deletes a subscription", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, manager} = Client.start_subscriptions(client)

      {:ok, sub_id} =
        SubscriptionManager.create_subscription(manager,
          publishing_interval: 500.0,
          subscriber: self()
        )

      assert is_integer(sub_id)

      {:ok, results} = SubscriptionManager.delete_subscriptions(manager, [sub_id])
      assert results == [0]

      Client.disconnect(client)
    end

    test "creates monitored items on a subscription", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, manager} = Client.start_subscriptions(client)

      {:ok, sub_id} =
        SubscriptionManager.create_subscription(manager,
          publishing_interval: 2000.0,
          publishing_enabled: false,
          subscriber: self()
        )

      items = [
        %{
          node_id: %NodeId{namespace: 2, type: :numeric, value: 1001},
          attribute_id: 13,
          sampling_interval: 250.0
        }
      ]

      {:ok, item_results} = SubscriptionManager.create_monitored_items(manager, sub_id, items)
      assert length(item_results) == 1
      [item_result] = item_results
      assert item_result.status_code == 0
      assert item_result.monitored_item_id > 0

      {:ok, _} = SubscriptionManager.delete_subscriptions(manager, [sub_id])
      Client.disconnect(client)
    end

    test "modifies subscription parameters", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, manager} = Client.start_subscriptions(client)

      {:ok, sub_id} =
        SubscriptionManager.create_subscription(manager,
          publishing_interval: 2000.0,
          publishing_enabled: false,
          subscriber: self()
        )

      assert :ok =
               SubscriptionManager.modify_subscription(manager, sub_id, publishing_interval: 3000.0)

      {:ok, _} = SubscriptionManager.delete_subscriptions(manager, [sub_id])
      Client.disconnect(client)
    end

    test "sets publishing mode", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, manager} = Client.start_subscriptions(client)

      {:ok, sub_id} =
        SubscriptionManager.create_subscription(manager,
          publishing_interval: 2000.0,
          publishing_enabled: false,
          subscriber: self()
        )

      {:ok, results} = SubscriptionManager.set_publishing_mode(manager, false, [sub_id])
      assert results == [0]

      {:ok, _} = SubscriptionManager.delete_subscriptions(manager, [sub_id])
      Client.disconnect(client)
    end

    test "deletes monitored items", %{url: url} do
      {:ok, client} = Client.connect(url, security_policy: :none)
      {:ok, manager} = Client.start_subscriptions(client)

      {:ok, sub_id} =
        SubscriptionManager.create_subscription(manager,
          publishing_interval: 2000.0,
          publishing_enabled: false,
          subscriber: self()
        )

      items = [
        %{node_id: %NodeId{namespace: 2, type: :numeric, value: 1001}, attribute_id: 13}
      ]

      {:ok, [item_result]} =
        SubscriptionManager.create_monitored_items(manager, sub_id, items)

      {:ok, del_results} =
        SubscriptionManager.delete_monitored_items(manager, sub_id, [
          item_result.monitored_item_id
        ])

      assert del_results == [0]

      {:ok, _} = SubscriptionManager.delete_subscriptions(manager, [sub_id])
      Client.disconnect(client)
    end
  end

  # Callback module for method invocation
  defmodule TestCallbacks do
    @behaviour ExOpcua.Server.Behaviour

    @impl true
    def handle_call(_object_id, _method_id, input_arguments, _context) do
      greeting =
        case input_arguments do
          [%Variant{value: name}] -> "hello #{name}"
          _ -> "hello"
        end

      {:ok, [%Variant{type: :string, value: greeting}]}
    end
  end
end
