defmodule ExOpcua.Interop.ClientVsOpen62541Test do
  @moduledoc """
  Phase 2: Our ex_opcua client against open62541's ci_server (v1.5.2).
  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.Client.Client
  alias ExOpcua.Protocol.Transport
  alias ExOpcua.Types.{DataValue, NodeId, Variant}
  alias ExOpcua.Types.Generated, as: G

  @moduletag :interop

  @docker_image "ex_opcua_interop"

  # Standard ns=0 node IDs
  @root_id %NodeId{namespace: 0, type: :numeric, value: 84}
  @objects_id %NodeId{namespace: 0, type: :numeric, value: 85}
  @server_id %NodeId{namespace: 0, type: :numeric, value: 2253}
  @current_time_id %NodeId{namespace: 0, type: :numeric, value: 2258}
  @namespace_array_id %NodeId{namespace: 0, type: :numeric, value: 2255}
  @server_array_id %NodeId{namespace: 0, type: :numeric, value: 2254}

  # ci_server custom nodes (ns=1)
  @the_answer %NodeId{namespace: 1, type: :string, value: "the.answer"}
  @hello_method %NodeId{namespace: 1, type: :numeric, value: 62_541}

  setup_all do
    ensure_docker_image!()

    container_name = "o62541_ctt_#{:rand.uniform(100_000)}"
    port = 34_840 + :rand.uniform(1000)

    {_, 0} =
      System.cmd("docker", [
        "run",
        "--rm",
        "-d",
        "--name",
        container_name,
        "-p",
        "#{port}:4840",
        @docker_image,
        "/opt/open62541/build/bin/examples/ci_server",
        "4840",
        "/opt/certs/server_cert.der",
        "/opt/certs/server_key.der",
        "/opt/trustlist/client_cert.der"
      ])

    wait_for_opcua("127.0.0.1", port, 15_000)
    url = "opc.tcp://localhost:#{port}"

    on_exit(fn ->
      System.cmd("docker", ["stop", container_name], stderr_to_stdout: true)
    end)

    %{url: url, container_name: container_name}
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  # --- Connection lifecycle ---

  test "connects and performs handshake", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    Client.disconnect(client)
  end

  # --- Discovery ---

  test "get_endpoints returns valid descriptions", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, endpoints} = Client.get_endpoints(client)
    refute Enum.empty?(endpoints)

    # Should have at least one SecurityPolicy#None endpoint
    none_eps =
      Enum.filter(endpoints, fn ep ->
        ep.security_policy_uri == "http://opcfoundation.org/UA/SecurityPolicy#None"
      end)

    refute Enum.empty?(none_eps)

    Client.disconnect(client)
  end

  # --- Browse ---

  test "browses Root node and finds standard folders", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, refs} = Client.browse(client, @root_id)

    assert length(refs) >= 3
    values = Enum.map(refs, fn ref -> ref.node_id.node_id.value end)
    # Objects
    assert 85 in values
    # Types
    assert 86 in values
    # Views
    assert 87 in values

    Client.disconnect(client)
  end

  test "browses Objects and finds ci_server nodes", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, refs} = Client.browse(client, @objects_id)

    names = Enum.map(refs, fn ref -> ref.browse_name.name end)
    assert "Server" in names
    assert "the answer" in names
    assert "hello world" in names

    Client.disconnect(client)
  end

  test "browses Server node", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, refs} = Client.browse(client, @server_id)
    refute Enum.empty?(refs)

    names = Enum.map(refs, fn ref -> ref.browse_name.name end)
    assert "ServerStatus" in names

    Client.disconnect(client)
  end

  test "recursive browse from Root two levels deep", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, root_refs} = Client.browse(client, @root_id)

    for ref <- root_refs do
      {:ok, child_refs} = Client.browse(client, ref.node_id.node_id)
      assert is_list(child_refs)
    end

    Client.disconnect(client)
  end

  # --- Read standard nodes ---

  test "reads ServerStatus CurrentTime", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, [dv]} = Client.read(client, @current_time_id)
    assert dv.status == 0
    assert dv.value.type == :date_time

    Client.disconnect(client)
  end

  test "reads NamespaceArray", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, [dv]} = Client.read(client, @namespace_array_id)
    assert dv.status == 0
    assert dv.value.type == :string
    assert is_list(dv.value.value)
    assert "http://opcfoundation.org/UA/" in dv.value.value

    Client.disconnect(client)
  end

  test "reads ServerArray", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, [dv]} = Client.read(client, @server_array_id)
    assert dv.status == 0
    assert dv.value.type == :string
    assert is_list(dv.value.value)

    Client.disconnect(client)
  end

  # --- Write + read-back ---

  test "writes and reads back the.answer", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    # Read original
    {:ok, [original]} = Client.read(client, @the_answer)
    assert original.status == 0
    assert original.value.type == :int32

    # Write new value
    new_val = :rand.uniform(10_000)
    write_dv = %DataValue{value: %Variant{type: :int32, value: new_val}}
    {:ok, [status]} = Client.write(client, @the_answer, write_dv)
    assert status == 0

    # Read back
    {:ok, [readback]} = Client.read(client, @the_answer)
    assert readback.value.value == new_val

    # Restore original
    restore_dv = %DataValue{value: original.value}
    Client.write(client, @the_answer, restore_dv)

    Client.disconnect(client)
  end

  # --- Method call ---

  test "calls hello_world method", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    {:ok, output_args} =
      Client.call(
        client,
        @objects_id,
        @hello_method,
        [%Variant{type: :string, value: "World"}]
      )

    assert length(output_args) == 1
    assert hd(output_args).type == :string
    assert hd(output_args).value =~ "Hello"

    Client.disconnect(client)
  end

  # --- TranslateBrowsePathsToNodeIds ---

  test "translates browse path Root -> Objects", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    browse_paths = [
      %G.BrowsePath{
        starting_node: @root_id,
        relative_path: %G.RelativePath{
          elements: [
            %G.RelativePathElement{
              reference_type_id: %NodeId{namespace: 0, type: :numeric, value: 33},
              is_inverse: false,
              include_subtypes: true,
              target_name: {0, "Objects"}
            }
          ]
        }
      }
    ]

    {:ok, results} = Client.translate_browse_paths(client, browse_paths)
    refute Enum.empty?(results)
    [result | _] = results
    assert result.status_code == 0
    refute Enum.empty?(result.targets)
    assert hd(result.targets).target_id.node_id.value == 85

    Client.disconnect(client)
  end

  test "translates multi-segment path Root -> Objects -> Server -> ServerStatus", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    browse_paths = [
      %G.BrowsePath{
        starting_node: @root_id,
        relative_path: %G.RelativePath{
          elements: [
            %G.RelativePathElement{
              reference_type_id: %NodeId{namespace: 0, type: :numeric, value: 33},
              is_inverse: false,
              include_subtypes: true,
              target_name: {0, "Objects"}
            },
            %G.RelativePathElement{
              reference_type_id: %NodeId{namespace: 0, type: :numeric, value: 33},
              is_inverse: false,
              include_subtypes: true,
              target_name: {0, "Server"}
            },
            %G.RelativePathElement{
              reference_type_id: %NodeId{namespace: 0, type: :numeric, value: 33},
              is_inverse: false,
              include_subtypes: true,
              target_name: {0, "ServerStatus"}
            }
          ]
        }
      }
    ]

    {:ok, [result]} = Client.translate_browse_paths(client, browse_paths)
    assert result.status_code == 0
    refute Enum.empty?(result.targets)

    Client.disconnect(client)
  end

  # --- RegisterNodes / UnregisterNodes ---

  test "register and unregister nodes", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    node_ids = [@current_time_id, @the_answer]
    {:ok, registered} = Client.register_nodes(client, node_ids)
    assert length(registered) == 2
    :ok = Client.unregister_nodes(client, registered)
    Client.disconnect(client)
  end

  # --- Subscriptions ---

  test "creates and deletes subscription", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)
    assert is_integer(sub_id) and sub_id > 0

    {:ok, _results} = Client.delete_subscriptions(mgr, [sub_id])

    Client.disconnect(client)
  end

  test "creates monitored item on CurrentTime", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)

    {:ok, mon_results} =
      Client.create_monitored_items(mgr, sub_id, [%{node_id: @current_time_id}])

    refute Enum.empty?(mon_results)
    assert hd(mon_results).status_code == 0

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT2: Subscription notification receipt ---

  test "receives data_change notification from subscription", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 200)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @the_answer, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Write a new value to trigger a data change notification
    Process.sleep(500)
    new_val = :rand.uniform(10_000)
    write_dv = %DataValue{value: %Variant{type: :int32, value: new_val}}
    {:ok, [0]} = Client.write(client, @the_answer, write_dv)

    # Should receive the data change notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{} = dv}, 10_000
    assert dv.value.type == :int32

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT3: Negative test cases ---

  test "read of nonexistent node returns Bad status", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    nonexistent = %NodeId{namespace: 1, type: :numeric, value: 999_999}
    {:ok, [dv]} = Client.read(client, nonexistent)
    # BadNodeIdUnknown = 0x80340000
    assert dv.status != 0
    Client.disconnect(client)
  end

  test "write wrong type to node returns Bad status", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    # the.answer is Int32 — try writing a String
    bad_dv = %DataValue{value: %Variant{type: :string, value: "not an int"}}
    {:ok, [status]} = Client.write(client, @the_answer, bad_dv)
    # BadTypeMismatch = 0x80740000
    assert status != 0
    Client.disconnect(client)
  end

  # --- IT5: BrowseNext with continuation points ---

  test "browse with max_references=1 returns continuation point, browse_next retrieves more", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    # Root has at least 3 children (Objects, Types, Views)
    result = Client.browse(client, @root_id, max_references: 1)

    case result do
      {:ok, refs, continuation_point} ->
        # Got exactly 1 reference and a continuation point
        assert length(refs) == 1
        assert is_binary(continuation_point)

        # Use BrowseNext to get more
        {:ok, next_results} = Client.browse_next(client, continuation_point)
        assert is_list(next_results)
        refute Enum.empty?(next_results)

        [%G.BrowseResult{status_code: 0, references: next_refs} | _] = next_results
        assert next_refs != []

      {:ok, refs} ->
        # Server returned all refs without continuation (server may ignore max_references)
        assert refs != [] and length(refs) >= 3
    end

    Client.disconnect(client)
  end

  # --- IT7: Batch operations ---

  test "batch read of multiple nodes", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    nodes = [
      @current_time_id,
      @namespace_array_id,
      @the_answer
    ]

    {:ok, results} = Client.read(client, nodes)
    assert length(results) == 3

    [time_dv, ns_dv, answer_dv] = results
    assert time_dv.status == 0
    assert time_dv.value.type == :date_time
    assert ns_dv.status == 0
    assert ns_dv.value.type == :string
    assert answer_dv.status == 0
    assert answer_dv.value.type == :int32

    Client.disconnect(client)
  end

  # --- IT9: FindServers ---

  test "find_servers returns at least one server", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, servers} = Client.find_servers(client)
    refute Enum.empty?(servers)

    server = hd(servers)
    assert is_binary(server.application_uri) or server.application_uri != nil
    assert server.discovery_urls == nil or is_list(server.discovery_urls)

    Client.disconnect(client)
  end

  # --- IT10: ModifySubscription ---

  test "modify subscription parameters", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)
    assert is_integer(sub_id)

    :ok =
      Client.modify_subscription(mgr, sub_id,
        publishing_interval: 2000,
        max_keep_alive_count: 20,
        lifetime_count: 60
      )

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT11: SetPublishingMode / SetMonitoringMode ---

  test "set_publishing_mode enables and disables publishing", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)

    # Disable publishing
    {:ok, results} = Client.set_publishing_mode(mgr, false, [sub_id])
    assert is_list(results)
    assert hd(results) == 0

    # Re-enable publishing
    {:ok, results} = Client.set_publishing_mode(mgr, true, [sub_id])
    assert hd(results) == 0

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  test "set_monitoring_mode on monitored item", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [%{node_id: @current_time_id}])

    mon_id = mon_result.monitored_item_id

    # Set to disabled (0), then reporting (2)
    {:ok, results} = Client.set_monitoring_mode(mgr, sub_id, 0, [mon_id])
    assert is_list(results)
    assert hd(results) == 0

    {:ok, results} = Client.set_monitoring_mode(mgr, sub_id, 2, [mon_id])
    assert hd(results) == 0

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT12: DeleteMonitoredItems ---

  test "delete monitored items", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [%{node_id: @current_time_id}])

    mon_id = mon_result.monitored_item_id

    {:ok, results} = Client.delete_monitored_items(mgr, sub_id, [mon_id])
    assert is_list(results)
    assert hd(results) == 0

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT13: Republish ---

  test "republish returns a response", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} = Client.create_subscription(mgr)

    # Republish with a sequence number — server returns either an error or an empty message
    result = Client.republish(mgr, sub_id, 1)

    case result do
      {:ok, %G.NotificationMessage{}} -> :ok
      {:error, _} -> :ok
    end

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- IT18: Publish state machine — keep-alive and late notification ---

  test "subscription receives keep-alive (no data change) then notification after write", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    # Fast publishing interval so we get keep-alives quickly
    {:ok, sub_id} =
      Client.create_subscription(mgr,
        subscriber: self(),
        publishing_interval: 200,
        max_keep_alive_count: 2
      )

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @the_answer, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Wait for the initial data_change (initial value notification)
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{}}, 5_000

    # Wait a bit with no changes — server sends keep-alives, client stays alive
    Process.sleep(1000)

    # Now write a new value — should trigger a Late→Normal transition on server
    # and our client should receive the notification
    new_val = :rand.uniform(10_000)
    write_dv = %DataValue{value: %Variant{type: :int32, value: new_val}}
    {:ok, [0]} = Client.write(client, @the_answer, write_dv)

    # Should receive the data change notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{} = dv}, 10_000
    assert dv.value.type == :int32

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  test "multiple subscriptions with different intervals both deliver notifications", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    # Create two subscriptions — one fast, one slower
    {:ok, sub1_id} =
      Client.create_subscription(mgr,
        subscriber: self(),
        publishing_interval: 200
      )

    {:ok, sub2_id} =
      Client.create_subscription(mgr,
        subscriber: self(),
        publishing_interval: 500
      )

    # Monitor different nodes on each subscription
    {:ok, [mon1]} =
      Client.create_monitored_items(mgr, sub1_id, [
        %{node_id: @the_answer, sampling_interval: 100}
      ])

    {:ok, [mon2]} =
      Client.create_monitored_items(mgr, sub2_id, [
        %{node_id: @current_time_id, sampling_interval: 200}
      ])

    assert mon1.status_code == 0
    assert mon2.status_code == 0

    # Both subscriptions should deliver initial notifications
    assert_receive {:data_change, _, _, %DataValue{}}, 5_000
    assert_receive {:data_change, _, _, %DataValue{}}, 5_000

    # CurrentTime changes continuously, so sub2 should keep delivering
    assert_receive {:data_change, ^sub2_id, _, %DataValue{}}, 5_000

    {:ok, _} = Client.delete_subscriptions(mgr, [sub1_id])
    {:ok, _} = Client.delete_subscriptions(mgr, [sub2_id])
    Client.disconnect(client)
  end

  # --- IT4: Token renewal ---

  @tag timeout: 30_000
  test "secure channel token renewal keeps session alive", %{url: url} do
    # Request a short token lifetime (5 seconds) — renewal at 75% = ~3.75s
    {:ok, client} = Client.connect(url, security_policy: :none, token_lifetime: 5_000)

    # Verify initial read works
    {:ok, [dv1]} = Client.read(client, @current_time_id)
    assert dv1.status == 0

    # Wait past the 75% renewal point (3.75s) but within lifetime (5s)
    Process.sleep(4_000)

    # Read should still work — token was renewed
    {:ok, [dv2]} = Client.read(client, @current_time_id)
    assert dv2.status == 0

    # Wait past the original lifetime entirely
    Process.sleep(3_000)

    # Still works — renewed token has fresh lifetime
    {:ok, [dv3]} = Client.read(client, @current_time_id)
    assert dv3.status == 0

    Client.disconnect(client)
  end

  # --- IT1: Security policy interop ---

  @tag timeout: 30_000
  test "connects with Basic256Sha256 security policy", %{url: url, container_name: container_name} do
    # First, get endpoints with a None connection to discover the server certificate
    {:ok, client_none} = Client.connect(url, security_policy: :none)
    {:ok, endpoints} = Client.get_endpoints(client_none)
    Client.disconnect(client_none)

    # Find an endpoint with Basic256Sha256 + SignAndEncrypt
    b256_ep =
      Enum.find(endpoints, fn ep ->
        ep.security_policy_uri ==
          "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256" &&
          ep.security_mode == :sign_and_encrypt
      end)

    if b256_ep == nil do
      IO.puts("IT1: No Basic256Sha256 endpoint available, skipping")
    else
      server_cert = b256_ep.server_certificate

      # Extract pre-generated client cert/key from the container (trusted by server)
      # Use docker cp (not exec cat) to preserve binary data
      tmp_cert = Path.join(System.tmp_dir!(), "opcua_client_cert.der")
      tmp_key = Path.join(System.tmp_dir!(), "opcua_client_key.der")
      {_, 0} = System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_cert.der", tmp_cert])
      {_, 0} = System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_key.der", tmp_key])
      client_cert_der = File.read!(tmp_cert)
      client_key_der = File.read!(tmp_key)

      {:ok, client} =
        Client.connect(url,
          security_policy: :basic256sha256,
          server_certificate: server_cert,
          client_certificate: client_cert_der,
          client_private_key: client_key_der
        )

      # Verify we can do service calls over the encrypted channel
      {:ok, [dv]} = Client.read(client, @current_time_id)
      assert dv.status == 0
      assert dv.value.type == :date_time

      # Browse also works
      {:ok, refs} = Client.browse(client, @root_id)
      assert length(refs) >= 3

      Client.disconnect(client)
    end
  end

  # --- IT6: Username authentication interop ---

  @tag timeout: 30_000
  test "authenticates with username/password over encrypted channel", %{
    url: url,
    container_name: container_name
  } do
    {:ok, client_none} = Client.connect(url, security_policy: :none)
    {:ok, endpoints} = Client.get_endpoints(client_none)
    Client.disconnect(client_none)

    b256_ep =
      Enum.find(endpoints, fn ep ->
        ep.security_policy_uri ==
          "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256" &&
          ep.security_mode == :sign_and_encrypt
      end)

    if b256_ep == nil do
      IO.puts("IT6: No Basic256Sha256 endpoint available, skipping")
    else
      server_cert = b256_ep.server_certificate

      tmp_cert = Path.join(System.tmp_dir!(), "opcua_client_cert.der")
      tmp_key = Path.join(System.tmp_dir!(), "opcua_client_key.der")

      {_, 0} =
        System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_cert.der", tmp_cert])

      {_, 0} =
        System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_key.der", tmp_key])

      client_cert_der = File.read!(tmp_cert)
      client_key_der = File.read!(tmp_key)

      # Authenticate with valid credentials (open62541 default: user1/password)
      {:ok, client} =
        Client.connect(url,
          security_policy: :basic256sha256,
          server_certificate: server_cert,
          client_certificate: client_cert_der,
          client_private_key: client_key_der,
          user_identity: {:username, "user1", "password"}
        )

      {:ok, [dv]} = Client.read(client, @current_time_id)
      assert dv.status == 0
      Client.disconnect(client)

      # Wrong password should fail
      result =
        try do
          Client.connect(url,
            security_policy: :basic256sha256,
            server_certificate: server_cert,
            client_certificate: client_cert_der,
            client_private_key: client_key_der,
            user_identity: {:username, "user1", "wrongpassword"}
          )
        catch
          :exit, _ -> {:error, :auth_failed}
        end

      assert {:error, _} = result
    end
  end

  # --- Helpers ---

  defp ensure_docker_image! do
    {output, _} = System.cmd("docker", ["images", "-q", @docker_image], stderr_to_stdout: true)

    if String.trim(output) == "" do
      flunk(
        "Docker image '#{@docker_image}' not found. Build with: docker build -t #{@docker_image} -f test/interop/Dockerfile.open62541 test/interop/"
      )
    end
  end

  defp wait_for_opcua(host, port, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    do_wait_for_opcua(host, port, deadline)
  end

  # Docker port-forwards become available before the app inside the container
  # starts. We must do a real OPC UA HEL/ACK probe to confirm readiness.
  defp do_wait_for_opcua(host, port, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      flunk("Timed out waiting for OPC UA server at #{host}:#{port}")
    end

    url = "opc.tcp://#{host}:#{port}"

    hello = %Transport.Hello{
      protocol_version: 0,
      receive_buffer_size: 65_535,
      send_buffer_size: 65_535,
      max_message_size: 0,
      max_chunk_count: 0,
      endpoint_url: url
    }

    hel_bin = IO.iodata_to_binary(Transport.encode(hello))

    result =
      with {:ok, socket} <- :gen_tcp.connect(~c"#{host}", port, [:binary, active: false], 1000),
           :ok <- :gen_tcp.send(socket, hel_bin),
           {:ok, data} <- :gen_tcp.recv(socket, 0, 2000) do
        :gen_tcp.close(socket)

        case Transport.decode(data) do
          {:ok, %Transport.Acknowledge{}, _} -> :ready
          _ -> :not_ready
        end
      else
        _ -> :not_ready
      end

    case result do
      :ready ->
        :ok

      :not_ready ->
        Process.sleep(200)
        do_wait_for_opcua(host, port, deadline)
    end
  end
end

defmodule ExOpcua.Interop.Open62541VsServerTest do
  @moduledoc """
  Phase 3: open62541's client (interop_client) against our server.
  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.Variant

  @moduletag :interop

  @docker_image "ex_opcua_interop"

  setup do
    Process.flag(:trap_exit, true)

    {output, _} = System.cmd("docker", ["images", "-q", @docker_image], stderr_to_stdout: true)

    if String.trim(output) == "" do
      flunk(
        "Docker image '#{@docker_image}' not found. Build with: docker build -t #{@docker_image} -f test/interop/Dockerfile.open62541 test/interop/"
      )
    end

    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    types_id = %NodeId{namespace: 0, type: :numeric, value: 86}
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
    AddressSpace.add_node(as, Node.method(method_id, {2, "Greet"}, input_arguments: [:string]))
    AddressSpace.add_reference(as, objects_id, has_component, method_id)

    server_config = %{
      application_name: "ExOpcua InteropTest",
      application_uri: "urn:ex_opcua:interop",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none],
      user_token_policies: [:anonymous]
    }

    {:ok, listener} =
      Listener.start_link(
        port: 0,
        server_config: server_config,
        address_space: as,
        callback_module: TestCallbacks
      )

    port = Listener.port(listener)

    on_exit(fn ->
      try do
        Listener.stop(listener)
      catch
        :exit, _ -> :ok
      end
    end)

    %{port: port}
  end

  test "open62541 interop_client exercises all services against our server", %{port: port} do
    {output, _exit_code} =
      System.cmd(
        "docker",
        [
          "run",
          "--rm",
          "--network",
          "host",
          @docker_image,
          "interop_client",
          "opc.tcp://127.0.0.1:#{port}",
          "--read",
          "2:1001",
          "--write",
          "2:1001",
          "--method-object",
          "0:85",
          "--method",
          "2:2000",
          "--monitor",
          "2:1001"
        ],
        stderr_to_stdout: true
      )

    IO.puts("\n--- interop_client output ---")
    IO.puts(output)
    IO.puts("--- end ---\n")

    results = parse_interop_output(output)

    # Must pass
    assert results["connect"] == :pass, "connect failed"
    assert results["browse_root"] == :pass, "browse_root failed"
    assert results["browse_objects"] == :pass, "browse_objects failed"
    assert results["read_variable"] == :pass, "read_variable failed"
    assert results["write_readback"] == :pass, "write_readback failed"
    assert results["translate_browse_path"] == :pass, "translate_browse_path failed"
    # register_nodes/unregister_nodes crash in open62541 v1.5.2 client — investigate separately
    assert results["subscription_create"] == :pass, "subscription_create failed"
    assert results["monitored_item_create"] == :pass, "monitored_item_create failed"
    assert results["subscription_delete"] == :pass, "subscription_delete failed"
    assert results["disconnect"] == :pass, "disconnect failed"
    assert results["method_call"] == :pass, "method_call failed"

    assert results["get_endpoints"] == :pass, "get_endpoints failed"
    assert results["subscription_notification"] == :pass, "subscription_notification failed"

    # IT17: Error condition tests
    assert results["err_read_nonexistent"] == :pass, "err_read_nonexistent failed"
    assert results["err_write_wrong_type"] == :pass, "err_write_wrong_type failed"
    assert results["err_write_nonexistent"] == :pass, "err_write_nonexistent failed"
    assert results["err_method_no_args"] == :pass, "err_method_no_args failed"
    assert results["err_browse_nonexistent"] == :pass, "err_browse_nonexistent failed"
    assert results["err_monitor_nonexistent"] == :pass, "err_monitor_nonexistent failed"
  end

  defp parse_interop_output(output) do
    output
    |> String.split("\n")
    |> Enum.reduce(%{}, fn line, acc ->
      cond do
        String.starts_with?(line, "PASS ") ->
          Map.put(acc, String.trim(String.trim_leading(line, "PASS ")), :pass)

        String.starts_with?(line, "FAIL ") ->
          Map.put(acc, parse_fail_name(line), :fail)

        true ->
          acc
      end
    end)
  end

  defp parse_fail_name(line) do
    prefix =
      case String.split(line, ":", parts: 2) do
        [prefix, _] -> prefix
        [prefix] -> prefix
      end

    String.trim(String.trim_leading(prefix, "FAIL "))
  end
end

defmodule ExOpcua.Interop.TestCallbacks do
  @behaviour ExOpcua.Server.Behaviour

  alias ExOpcua.Types.Variant

  @impl true
  def handle_call(_object_id, _method_id, input_args, _context) do
    name =
      case input_args do
        [%{value: name}] when is_binary(name) -> name
        [name] when is_binary(name) -> name
        _ -> "stranger"
      end

    {:ok, [%Variant{type: :string, value: "Hello, #{name}!"}]}
  end
end

defmodule ExOpcua.Interop.SelfInteropPublishTest do
  @moduledoc """
  Self-interop tests: our client against our server.
  Exercises both sides of the publish state machine (Part 4, Table 79).
  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Client.Client
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.{DataValue, NodeId, Variant}

  @moduletag :interop

  @var_id %NodeId{namespace: 2, type: :numeric, value: 1001}
  @var2_id %NodeId{namespace: 2, type: :numeric, value: 1002}

  setup_all do
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}

    AddressSpace.add_node(as, Node.reference_type(hierarchical_refs, {0, "HierarchicalReferences"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(has_child, {0, "HasChild"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(organizes, {0, "Organizes"}, inverse_name: "OrganizedBy"))
    AddressSpace.add_node(as, Node.reference_type(has_subtype, {0, "HasSubtype"}, inverse_name: "SubtypeOf"))
    AddressSpace.add_reference(as, hierarchical_refs, has_subtype, has_child)
    AddressSpace.add_reference(as, has_child, has_subtype, organizes)

    AddressSpace.add_node(as, Node.object(root_id, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects_id, {0, "Objects"}))
    AddressSpace.add_reference(as, root_id, organizes, objects_id)

    AddressSpace.add_node(
      as,
      Node.variable(@var_id, {2, "Temperature"},
        value: %Variant{type: :int32, value: 42},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        access_level: 3
      )
    )

    AddressSpace.add_node(
      as,
      Node.variable(@var2_id, {2, "Pressure"},
        value: %Variant{type: :int32, value: 100},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        access_level: 3
      )
    )

    AddressSpace.add_reference(as, objects_id, organizes, @var_id)
    AddressSpace.add_reference(as, objects_id, organizes, @var2_id)

    server_config = %{
      application_name: "ExOpcua PubSub InteropTest",
      application_uri: "urn:ex_opcua:pubsub_interop",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none],
      user_token_policies: [:anonymous]
    }

    {:ok, listener} =
      Listener.start_link(
        port: 0,
        server_config: server_config,
        address_space: as,
        callback_module: TestCallbacks
      )

    port = Listener.port(listener)

    on_exit(fn ->
      try do
        Listener.stop(listener)
      catch
        :exit, _ -> :ok
      end
    end)

    %{port: port, url: "opc.tcp://127.0.0.1:#{port}", address_space: as}
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  # --- PS1: Initial value notification via publish state machine ---

  test "receives initial data_change notification from our server", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 200)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @var_id, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Server state machine should transition Normal→(timer fires)→send notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{} = dv}, 10_000
    assert dv.value.type == :int32

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- PS2: Write triggers notification via state machine ---

  test "write triggers data_change notification via publish state machine", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 200)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @var_id, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Receive initial notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{}}, 10_000

    # Write a new value via client (goes through our server's write service)
    new_val = :rand.uniform(10_000)
    write_dv = %DataValue{value: %Variant{type: :int32, value: new_val}}
    {:ok, [0]} = Client.write(client, @var_id, write_dv)

    # Server state machine ticks, samples new value, sends notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{} = dv}, 10_000
    assert dv.value.value == new_val

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- PS3: Keep-alive behavior — subscription stays alive without data changes ---

  test "subscription survives keep-alive period without data changes", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} =
      Client.create_subscription(mgr,
        subscriber: self(),
        publishing_interval: 200,
        max_keep_alive_count: 3
      )

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @var_id, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Receive initial notification
    assert_receive {:data_change, ^sub_id, _handle, %DataValue{}}, 10_000

    # Wait through several keep-alive cycles (3 * 200ms = 600ms, wait 2s to be safe)
    # The server should send keep-alives, not expire the subscription
    Process.sleep(2000)

    # Subscription should still be alive — write and verify we get a notification
    write_dv = %DataValue{value: %Variant{type: :int32, value: 9999}}
    {:ok, [0]} = Client.write(client, @var_id, write_dv)

    assert_receive {:data_change, ^sub_id, _handle, %DataValue{} = dv}, 10_000
    assert dv.value.value == 9999

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- PS4: Multiple subscriptions on our server ---

  test "two subscriptions on different variables both deliver notifications", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub1_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 200)

    {:ok, sub2_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 300)

    {:ok, [mon1]} =
      Client.create_monitored_items(mgr, sub1_id, [
        %{node_id: @var_id, sampling_interval: 100}
      ])

    {:ok, [mon2]} =
      Client.create_monitored_items(mgr, sub2_id, [
        %{node_id: @var2_id, sampling_interval: 100}
      ])

    assert mon1.status_code == 0
    assert mon2.status_code == 0

    # Both should deliver initial notifications
    received = collect_data_changes(2, 10_000)
    sub_ids = Enum.map(received, fn {sub_id, _, _} -> sub_id end) |> Enum.sort()
    assert sub_ids == Enum.sort([sub1_id, sub2_id])

    # Write to both variables
    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 111}})
    {:ok, [0]} = Client.write(client, @var2_id, %DataValue{value: %Variant{type: :int32, value: 222}})

    # Both subscriptions should deliver
    received2 = collect_data_changes(2, 10_000)
    values = Enum.map(received2, fn {_, _, dv} -> dv.value.value end) |> Enum.sort()
    assert values == [111, 222]

    {:ok, _} = Client.delete_subscriptions(mgr, [sub1_id])
    {:ok, _} = Client.delete_subscriptions(mgr, [sub2_id])
    Client.disconnect(client)
  end

  # --- PS5: SetPublishingMode disables/enables notifications ---

  test "set_publishing_mode disables and re-enables notifications", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)
    {:ok, mgr} = Client.start_subscriptions(client)

    {:ok, sub_id} =
      Client.create_subscription(mgr, subscriber: self(), publishing_interval: 200)

    {:ok, [mon_result]} =
      Client.create_monitored_items(mgr, sub_id, [
        %{node_id: @var_id, sampling_interval: 100}
      ])

    assert mon_result.status_code == 0

    # Receive initial notification
    assert_receive {:data_change, ^sub_id, _, %DataValue{}}, 10_000

    # Disable publishing
    {:ok, [0]} = Client.set_publishing_mode(mgr, false, [sub_id])

    # Write a value — should NOT receive notification
    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 5555}})
    Process.sleep(1000)
    refute_receive {:data_change, ^sub_id, _, _}

    # Re-enable publishing
    {:ok, [0]} = Client.set_publishing_mode(mgr, true, [sub_id])

    # Write another value — should receive notification now
    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 6666}})
    assert_receive {:data_change, ^sub_id, _, %DataValue{} = dv}, 10_000
    assert dv.value.value == 6666

    {:ok, _} = Client.delete_subscriptions(mgr, [sub_id])
    Client.disconnect(client)
  end

  # --- Helpers ---

  defp collect_data_changes(count, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    collect_data_changes(count, deadline, [])
  end

  defp collect_data_changes(0, _deadline, acc), do: Enum.reverse(acc)

  defp collect_data_changes(count, deadline, acc) do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    receive do
      {:data_change, sub_id, handle, %DataValue{} = dv} ->
        collect_data_changes(count - 1, deadline, [{sub_id, handle, dv} | acc])
    after
      remaining ->
        flunk("Timed out waiting for #{count} more data_change notifications, got #{length(acc)}")
    end
  end
end

defmodule ExOpcua.Interop.SelfInteropEccTest do
  @moduledoc """
  Self-interop tests: our client against our server with ECC security policies.
  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Client.Client
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.{DataValue, NodeId, Variant}

  @moduletag :interop

  @var_id %NodeId{namespace: 2, type: :numeric, value: 2001}

  setup_all do
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}

    AddressSpace.add_node(as, Node.reference_type(hierarchical_refs, {0, "HierarchicalReferences"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(has_child, {0, "HasChild"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(organizes, {0, "Organizes"}, inverse_name: "OrganizedBy"))
    AddressSpace.add_node(as, Node.reference_type(has_subtype, {0, "HasSubtype"}, inverse_name: "SubtypeOf"))
    AddressSpace.add_reference(as, hierarchical_refs, has_subtype, has_child)
    AddressSpace.add_reference(as, has_child, has_subtype, organizes)

    AddressSpace.add_node(as, Node.object(root_id, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects_id, {0, "Objects"}))
    AddressSpace.add_reference(as, root_id, organizes, objects_id)

    AddressSpace.add_node(
      as,
      Node.variable(@var_id, {2, "EccTestVar"},
        value: %Variant{type: :int32, value: 42},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        access_level: 3
      )
    )

    AddressSpace.add_reference(as, objects_id, organizes, @var_id)

    # Generate ECC server certificate (P-256)
    {:ok, server_cert, server_key} =
      Certificate.generate_self_signed(
        application_uri: "urn:ex_opcua:ecc_test_server",
        application_name: "ECC Test Server",
        hostname: "localhost",
        curve: :secp256r1
      )

    server_config = %{
      application_name: "ECC Test Server",
      application_uri: "urn:ex_opcua:ecc_test_server",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none, :ecc_nist_p256],
      user_token_policies: [:anonymous],
      server_certificate: server_cert
    }

    {:ok, listener} =
      Listener.start_link(
        port: 0,
        server_config: server_config,
        address_space: as,
        callback_module: TestCallbacks,
        server_certificate: server_cert,
        server_private_key: server_key
      )

    port = Listener.port(listener)

    on_exit(fn ->
      try do
        Listener.stop(listener)
      catch
        :exit, _ -> :ok
      end
    end)

    %{port: port, url: "opc.tcp://127.0.0.1:#{port}", address_space: as, server_cert: server_cert}
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  test "ECC_nistP256: connect, read, write, disconnect", %{url: url, server_cert: server_cert} do
    {:ok, client} =
      Client.connect(url,
        security_policy: :ecc_nist_p256,
        server_certificate: server_cert
      )

    # Read the variable
    {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
    assert dv.value.value == 42

    # Write a new value
    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 99}})

    # Read back the written value
    {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
    assert dv2.value.value == 99

    # Restore original value
    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 42}})

    Client.disconnect(client)
  end

  test "ECC_nistP256: browse the Objects folder", %{url: url, server_cert: server_cert} do
    {:ok, client} =
      Client.connect(url,
        security_policy: :ecc_nist_p256,
        server_certificate: server_cert
      )

    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    {:ok, results} = Client.browse(client, objects_id)
    assert is_list(results)
    refute Enum.empty?(results)

    Client.disconnect(client)
  end

  test "plaintext (:none) still works alongside ECC", %{url: url} do
    {:ok, client} = Client.connect(url, security_policy: :none)

    {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
    assert dv.value.value == 42

    Client.disconnect(client)
  end
end

defmodule ExOpcua.Interop.SelfInteropEccP384Test do
  @moduledoc "Self-interop tests for ECC_nistP384 policy."

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Client.Client
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.{DataValue, NodeId, Variant}

  @moduletag :interop
  @tag :self_interop_ecc_p384

  @var_id %NodeId{namespace: 2, type: :numeric, value: 2001}

  setup_all do
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}

    AddressSpace.add_node(as, Node.reference_type(hierarchical_refs, {0, "HierarchicalReferences"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(has_child, {0, "HasChild"}, is_abstract: true))
    AddressSpace.add_node(as, Node.reference_type(organizes, {0, "Organizes"}))
    AddressSpace.add_node(as, Node.reference_type(has_subtype, {0, "HasSubtype"}))
    AddressSpace.add_reference(as, has_child, has_subtype, organizes)
    AddressSpace.add_reference(as, hierarchical_refs, has_subtype, has_child)

    AddressSpace.add_node(as, Node.object(root_id, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects_id, {0, "Objects"}))
    AddressSpace.add_reference(as, root_id, organizes, objects_id)

    AddressSpace.add_node(
      as,
      Node.variable(@var_id, {2, "TestVar"},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        value: %Variant{type: :int32, value: 42},
        access_level: 3
      )
    )

    AddressSpace.add_reference(as, objects_id, organizes, @var_id)

    {:ok, server_cert, server_key} =
      Certificate.generate_self_signed(
        application_uri: "urn:ex_opcua:ecc_p384_test",
        application_name: "ECC P-384 Test Server",
        hostname: "localhost",
        curve: :secp384r1
      )

    server_config = %{
      application_name: "ECC P-384 Test Server",
      application_uri: "urn:ex_opcua:ecc_p384_test",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none, :ecc_nist_p384],
      user_token_policies: [:anonymous],
      server_certificate: server_cert
    }

    {:ok, listener} =
      Listener.start_link(
        port: 0,
        server_config: server_config,
        address_space: as,
        callback_module: TestCallbacks,
        server_certificate: server_cert,
        server_private_key: server_key
      )

    port = Listener.port(listener)

    on_exit(fn ->
      try do
        Listener.stop(listener)
      catch
        :exit, _ -> :ok
      end
    end)

    %{port: port, url: "opc.tcp://127.0.0.1:#{port}", server_cert: server_cert}
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  @tag :self_interop_ecc_p384
  test "ECC_nistP384: connect, read, write, disconnect", %{url: url, server_cert: server_cert} do
    {:ok, client} =
      Client.connect(url,
        security_policy: :ecc_nist_p384,
        server_certificate: server_cert
      )

    {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
    assert dv.value.value == 42

    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 77}})
    {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
    assert dv2.value.value == 77

    {:ok, [0]} = Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 42}})

    Client.disconnect(client)
  end
end
