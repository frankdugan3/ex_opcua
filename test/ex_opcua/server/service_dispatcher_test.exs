defmodule ExOpcua.Server.ServiceDispatcherTest do
  use ExUnit.Case, async: true

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Server.{ServiceDispatcher, SessionManager}
  alias ExOpcua.Server.Services.Session
  alias ExOpcua.Services.{Helpers, Service}
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId
  alias ExOpcua.Types.Variant

  setup do
    as = AddressSpace.new()

    root = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    var = %NodeId{namespace: 0, type: :numeric, value: 1000}

    AddressSpace.add_node(as, Node.object(root, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects, {0, "Objects"}))

    AddressSpace.add_node(
      as,
      Node.variable(var, {0, "TestVar"}, value: %Variant{type: :int32, value: 42})
    )

    AddressSpace.add_reference(as, root, organizes, objects)

    session_mgr = SessionManager.new()

    # Create and activate a session for tests that need one
    {_session_id, auth_token, _nonce, _mgr} =
      SessionManager.create_session(session_mgr, 1)

    {:ok, _nonce, _mgr} = SessionManager.activate_session(session_mgr, auth_token, :anonymous)

    context = %{
      address_space: as,
      session_manager: session_mgr,
      server_config: %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none]
      },
      secure_channel_id: 1,
      auth_token: auth_token,
      callback_module: nil
    }

    %{context: context, auth_token: auth_token}
  end

  test "dispatches GetEndpoints request end-to-end", %{context: context} do
    request = %G.GetEndpointsRequest{
      request_header: Helpers.request_header(request_handle: 42),
      endpoint_url: nil,
      locale_ids: nil,
      profile_uris: nil
    }

    {:ok, request_binary} = Service.encode_request(request)
    request_body = IO.iodata_to_binary(request_binary)

    {:ok, response_body} = ServiceDispatcher.dispatch(request_body, context)

    {:ok, response, _rest} = Service.decode_response(response_body)
    assert %G.GetEndpointsResponse{} = response
    assert response.response_header.request_handle == 42
    assert length(response.endpoints) == 1
  end

  test "dispatches Read request end-to-end", %{context: context, auth_token: auth_token} do
    var_id = %NodeId{namespace: 0, type: :numeric, value: 1000}

    request = %G.ReadRequest{
      request_header: Helpers.request_header(request_handle: 7, auth_token: auth_token),
      max_age: 0.0,
      timestamps_to_return: 2,
      nodes_to_read: [
        %G.ReadValueId{
          node_id: var_id,
          attribute_id: 13,
          index_range: nil,
          data_encoding: {0, nil}
        }
      ]
    }

    {:ok, request_binary} = Service.encode_request(request)
    request_body = IO.iodata_to_binary(request_binary)

    {:ok, response_body} = ServiceDispatcher.dispatch(request_body, context)

    {:ok, response, _rest} = Service.decode_response(response_body)
    assert %G.ReadResponse{} = response
    assert response.response_header.request_handle == 7
    assert [result | _] = response.results
    # Value will be decoded as Variant after round-trip
    assert result.value != nil
  end

  test "dispatches Browse request end-to-end", %{context: context, auth_token: auth_token} do
    root = %NodeId{namespace: 0, type: :numeric, value: 84}

    request = %G.BrowseRequest{
      request_header: Helpers.request_header(request_handle: 3, auth_token: auth_token),
      view: %G.ViewDescription{view_id: %NodeId{}, timestamp: nil, view_version: 0},
      requested_max_references_per_node: 0,
      nodes_to_browse: [
        %G.BrowseDescription{
          node_id: root,
          browse_direction: 0,
          reference_type_id: %NodeId{},
          include_subtypes: true,
          node_class_mask: 0,
          result_mask: 63
        }
      ]
    }

    {:ok, request_binary} = Service.encode_request(request)
    request_body = IO.iodata_to_binary(request_binary)

    {:ok, response_body} = ServiceDispatcher.dispatch(request_body, context)

    {:ok, response, _rest} = Service.decode_response(response_body)
    assert %G.BrowseResponse{} = response
    [browse_result] = response.results
    assert browse_result.status_code == 0
    # After round-trip, references should include Objects folder
    assert browse_result.references != []
  end

  test "dispatches HistoryRead request end-to-end", %{context: context, auth_token: auth_token} do
    var_id = %NodeId{namespace: 0, type: :numeric, value: 1000}

    request = %G.HistoryReadRequest{
      request_header: Helpers.request_header(request_handle: 10, auth_token: auth_token),
      history_read_details: nil,
      timestamps_to_return: 2,
      release_continuation_points: false,
      nodes_to_read: [
        %G.HistoryReadValueId{
          node_id: var_id,
          index_range: nil,
          data_encoding: {0, nil},
          continuation_point: nil
        }
      ]
    }

    {:ok, request_binary} = Service.encode_request(request)
    request_body = IO.iodata_to_binary(request_binary)

    {:ok, response_body} = ServiceDispatcher.dispatch(request_body, context)

    {:ok, response, _rest} = Service.decode_response(response_body)
    assert %G.HistoryReadResponse{} = response
    assert response.response_header.request_handle == 10
    assert [result] = response.results
    # Without callback, should return Bad_HistoryOperationUnsupported
    assert result.status_code == 0x80920000
  end

  describe "session activation gating (C5, Part 4 §5.7.3)" do
    # Per Part 4, §5.7.3: Services other than CreateSession, ActivateSession,
    # CloseSession, GetEndpoints, and FindServers SHALL return
    # Bad_SessionNotActivated (0x80270000) when the session is not activated.

    defp create_and_get_token(context) do
      # Create session directly via SessionManager, bypassing encoding
      {_session_id, auth_token, _nonce, _mgr} =
        SessionManager.create_session(context.session_manager, context.secure_channel_id)

      auth_token
    end

    defp activate_session(context, auth_token) do
      # Activate session directly via SessionManager
      {:ok, _nonce, _mgr} =
        SessionManager.activate_session(context.session_manager, auth_token, :anonymous)
    end

    test "Read request with unactivated session returns Bad_SessionNotActivated", %{
      context: context
    } do
      auth_token = create_and_get_token(context)

      read_req = %G.ReadRequest{
        request_header: Helpers.request_header(request_handle: 10, auth_token: auth_token),
        max_age: 0.0,
        timestamps_to_return: 2,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: %NodeId{namespace: 0, type: :numeric, value: 1000},
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      {:ok, req_bin} = Service.encode_request(read_req)
      {:ok, resp_body} = ServiceDispatcher.dispatch(IO.iodata_to_binary(req_bin), context)
      {:ok, resp, _} = Service.decode_response(resp_body)

      assert resp.response_header.service_result == 0x80270000,
             "Read on unactivated session should return Bad_SessionNotActivated"
    end

    test "Read request with activated session succeeds", %{context: context} do
      auth_token = create_and_get_token(context)
      activate_session(context, auth_token)

      read_req = %G.ReadRequest{
        request_header: Helpers.request_header(request_handle: 10, auth_token: auth_token),
        max_age: 0.0,
        timestamps_to_return: 2,
        nodes_to_read: [
          %G.ReadValueId{
            node_id: %NodeId{namespace: 0, type: :numeric, value: 1000},
            attribute_id: 13,
            index_range: nil,
            data_encoding: {0, nil}
          }
        ]
      }

      {:ok, req_bin} = Service.encode_request(read_req)
      {:ok, resp_body} = ServiceDispatcher.dispatch(IO.iodata_to_binary(req_bin), context)
      {:ok, resp, _} = Service.decode_response(resp_body)

      assert resp.response_header.service_result == 0
    end

    test "Browse request with unactivated session returns Bad_SessionNotActivated", %{
      context: context
    } do
      auth_token = create_and_get_token(context)

      browse_req = %G.BrowseRequest{
        request_header: Helpers.request_header(request_handle: 3, auth_token: auth_token),
        view: %G.ViewDescription{view_id: %NodeId{}, timestamp: nil, view_version: 0},
        requested_max_references_per_node: 0,
        nodes_to_browse: [
          %G.BrowseDescription{
            node_id: %NodeId{namespace: 0, type: :numeric, value: 84},
            browse_direction: 0,
            reference_type_id: %NodeId{},
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: 63
          }
        ]
      }

      {:ok, req_bin} = Service.encode_request(browse_req)
      {:ok, resp_body} = ServiceDispatcher.dispatch(IO.iodata_to_binary(req_bin), context)
      {:ok, resp, _} = Service.decode_response(resp_body)

      assert resp.response_header.service_result == 0x80270000,
             "Browse on unactivated session should return Bad_SessionNotActivated"
    end

    test "GetEndpoints does NOT require session activation", %{context: context} do
      # GetEndpoints and FindServers are discovery services — no session needed
      request = %G.GetEndpointsRequest{
        request_header: Helpers.request_header(request_handle: 42),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: nil
      }

      {:ok, req_bin} = Service.encode_request(request)
      {:ok, resp_body} = ServiceDispatcher.dispatch(IO.iodata_to_binary(req_bin), context)
      {:ok, resp, _} = Service.decode_response(resp_body)

      assert resp.response_header.service_result == 0
    end

    test "ActivateSession does NOT require prior activation", %{context: context} do
      # ActivateSession is itself the activation mechanism — it should work
      # on a created-but-not-activated session. Test via the service module directly.
      auth_token = create_and_get_token(context)
      activate_ctx = Map.put(context, :auth_token, auth_token)

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{algorithm: nil, signature: nil},
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: nil,
        user_token_signature: nil
      }

      response = Session.activate_session(activate_req, activate_ctx)
      assert response.response_header.service_result == 0
    end
  end

  test "returns error for unsupported service", %{context: context} do
    unknown_body = <<0x01, 0x00, 999::little-16, 0, 0, 0, 0>>
    assert {:error, _} = ServiceDispatcher.dispatch(unknown_body, context)
  end
end
