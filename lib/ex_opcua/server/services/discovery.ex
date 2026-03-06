defmodule ExOpcua.Server.Services.Discovery do
  @moduledoc """
  Server-side Discovery service handlers: GetEndpoints, FindServers.
  """

  alias ExOpcua.Server.Endpoint
  alias ExOpcua.Server.ServiceDispatcher
  alias ExOpcua.Types.Generated, as: G

  def get_endpoints(request, context) do
    config = context.server_config
    endpoints = Endpoint.build_descriptions(config)

    # Convert our internal endpoint structs to the generated wire format
    wire_endpoints = Enum.map(endpoints, &to_wire_endpoint/1)

    # Part 4, §5.5.2: filter by profileUris when provided
    wire_endpoints =
      case request.profile_uris do
        nil -> wire_endpoints
        [] -> wire_endpoints
        uris -> Enum.filter(wire_endpoints, fn ep -> ep.transport_profile_uri in uris end)
      end

    %G.GetEndpointsResponse{
      response_header: ServiceDispatcher.response_header(request),
      endpoints: wire_endpoints
    }
  end

  def find_servers(request, context) do
    config = context.server_config

    app_desc = %G.ApplicationDescription{
      application_uri: config.application_uri,
      product_uri: config.product_uri,
      application_name: {nil, config.application_name},
      # Server
      application_type: 0,
      gateway_server_uri: nil,
      discovery_profile_uri: nil,
      discovery_urls: [config.endpoint_url]
    }

    # Part 4, §5.5.3: filter by serverUris when provided
    servers =
      case request.server_uris do
        nil -> [app_desc]
        [] -> [app_desc]
        uris -> if app_desc.application_uri in uris, do: [app_desc], else: []
      end

    %G.FindServersResponse{
      response_header: ServiceDispatcher.response_header(request),
      servers: servers
    }
  end

  @doc false
  def to_wire_endpoint(%Endpoint.Description{} = ep) do
    %G.EndpointDescription{
      endpoint_url: ep.endpoint_url,
      server: %G.ApplicationDescription{
        application_uri: ep.server.application_uri,
        product_uri: ep.server.product_uri,
        application_name: {nil, ep.server.application_name},
        application_type: 0,
        gateway_server_uri: nil,
        discovery_profile_uri: nil,
        discovery_urls: ep.server.discovery_urls
      },
      server_certificate: ep.server_certificate,
      security_mode: security_mode_to_int(ep.security_mode),
      security_policy_uri: ep.security_policy_uri,
      user_identity_tokens: Enum.map(ep.user_identity_tokens, &to_wire_token/1),
      transport_profile_uri: ep.transport_profile_uri,
      security_level: ep.security_level || 0
    }
  end

  defp to_wire_token(%Endpoint.UserTokenPolicy{} = t) do
    %G.UserTokenPolicy{
      policy_id: t.policy_id,
      token_type: token_type_to_int(t.token_type),
      issued_token_type: t.issued_token_type,
      issuer_endpoint_url: t.issuer_endpoint_url,
      security_policy_uri: t.security_policy_uri
    }
  end

  defp security_mode_to_int(:none), do: 1
  defp security_mode_to_int(:sign), do: 2
  defp security_mode_to_int(:sign_and_encrypt), do: 3

  defp token_type_to_int(:anonymous), do: 0
  defp token_type_to_int(:username), do: 1
  defp token_type_to_int(:certificate), do: 2
  defp token_type_to_int(:issued_token), do: 3
end
