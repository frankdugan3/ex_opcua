defmodule ExOpcua.Server.ServiceDispatcher do
  @moduledoc """
  Routes decoded OPC UA service requests to the appropriate handler.

  Takes a request encoding ID and decoded request struct, dispatches
  to the correct service handler, and returns the encoded response.
  """

  alias ExOpcua.Server.{Services, SessionManager}
  alias ExOpcua.Services.Service
  alias ExOpcua.Types.Generated, as: G

  @doc """
  Dispatch a service request body (binary) and return the response body (binary).

  `context` contains:
  - `:address_space` — the server's address space
  - `:session_manager` — the session manager
  - `:server_config` — server configuration
  - `:secure_channel_id` — current secure channel ID
  - `:auth_token` — current session auth token (if any)
  - `:callback_module` — optional user callback module
  """
  # Encoding IDs for services that do NOT require an activated session
  # Discovery: GetEndpoints (428), FindServers (422)
  # Session: CreateSession (461), ActivateSession (467), CloseSession (473)
  @session_exempt_services [428, 422, 461, 467, 473]

  def dispatch(request_body, context) do
    case Service.decode_request(request_body) do
      {:ok, encoding_id, request, _rest} ->
        context = put_auth_token(context, request)
        dispatch_decoded(encoding_id, request, context)

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp dispatch_decoded(encoding_id, request, context) do
    if encoding_id in @session_exempt_services or session_activated?(context) do
      dispatch_to_handler(encoding_id, request, context)
    else
      # Part 4, §5.7.3: Bad_SessionNotActivated
      response = build_service_fault(request, 0x80270000)
      {:ok, response_body} = Service.encode_response(response)
      {:ok, IO.iodata_to_binary(response_body)}
    end
  end

  defp dispatch_to_handler(encoding_id, request, context) do
    case handle_request(encoding_id, request, context) do
      {:error, _} = err ->
        err

      {:update_engine, engine, response} ->
        {:ok, response_body} = Service.encode_response(response)
        {:ok, IO.iodata_to_binary(response_body), engine}

      response ->
        {:ok, response_body} = Service.encode_response(response)
        {:ok, IO.iodata_to_binary(response_body)}
    end
  end

  # Discovery services
  defp handle_request(428, request, context), do: Services.Discovery.get_endpoints(request, context)

  defp handle_request(422, request, context), do: Services.Discovery.find_servers(request, context)

  # Session services
  defp handle_request(461, request, context), do: Services.Session.create_session(request, context)

  defp handle_request(467, request, context), do: Services.Session.activate_session(request, context)

  defp handle_request(473, request, context), do: Services.Session.close_session(request, context)

  # Attribute services
  defp handle_request(631, request, context), do: Services.Attribute.read(request, context)
  defp handle_request(673, request, context), do: Services.Attribute.write(request, context)

  defp handle_request(664, request, context), do: Services.Attribute.history_read(request, context)

  # View services
  defp handle_request(527, request, context), do: Services.View.browse(request, context)
  defp handle_request(533, request, context), do: Services.View.browse_next(request, context)

  defp handle_request(554, request, context), do: Services.View.translate_browse_paths(request, context)

  defp handle_request(560, request, context), do: Services.View.register_nodes(request, context)
  defp handle_request(566, request, context), do: Services.View.unregister_nodes(request, context)

  # Method services
  defp handle_request(712, request, context), do: Services.Method.call(request, context)

  # Subscription services
  defp handle_request(787, request, context), do: Services.Subscription.create_subscription(request, context)

  defp handle_request(793, request, context), do: Services.Subscription.modify_subscription(request, context)

  defp handle_request(799, request, context), do: Services.Subscription.set_publishing_mode(request, context)

  defp handle_request(847, request, context), do: Services.Subscription.delete_subscriptions(request, context)

  # Monitored item services
  defp handle_request(751, request, context), do: Services.Subscription.create_monitored_items(request, context)

  defp handle_request(763, request, context), do: Services.Subscription.modify_monitored_items(request, context)

  defp handle_request(769, request, context), do: Services.Subscription.set_monitoring_mode(request, context)

  defp handle_request(781, request, context), do: Services.Subscription.delete_monitored_items(request, context)

  defp handle_request(775, request, context), do: Services.Subscription.set_triggering(request, context)

  # Publish services
  # NOTE: Publish (826) is handled directly by ConnectionHandler for state machine queuing.
  # It should never reach the dispatcher, but handle it as a fallback.
  defp handle_request(826, request, context), do: Services.Subscription.publish(request, context)

  defp handle_request(832, request, context), do: Services.Subscription.republish(request, context)

  # Unknown/unsupported service — return error through dispatch/2
  defp handle_request(encoding_id, _request, _context) do
    {:error, {:unsupported_service, encoding_id}}
  end

  defp get_request_handle(%{request_header: %{request_handle: handle}}), do: handle
  defp get_request_handle(_), do: 0

  defp put_auth_token(context, %{request_header: %{authentication_token: token}}) when not is_nil(token),
    do: %{context | auth_token: token}

  defp put_auth_token(context, _request), do: context

  defp session_activated?(context) do
    auth_token = context[:auth_token]
    session_mgr = context[:session_manager]

    cond do
      is_nil(auth_token) ->
        false

      is_nil(session_mgr) ->
        false

      true ->
        case SessionManager.get_session(session_mgr, auth_token) do
          {:ok, session} -> session.activated == true
          _ -> false
        end
    end
  end

  defp build_service_fault(request, status_code) do
    %G.ServiceFault{
      response_header: response_header(request, status_code)
    }
  end

  @doc """
  Build a standard ResponseHeader for successful responses.
  """
  def response_header(request, status_code \\ 0) do
    %G.ResponseHeader{
      timestamp: DateTime.utc_now(),
      request_handle: get_request_handle(request),
      service_result: status_code,
      service_diagnostics: nil,
      string_table: nil,
      additional_header: nil
    }
  end
end
