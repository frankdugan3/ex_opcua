defmodule ExOpcua.Server.Services.DiscoveryTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Server.Services.Discovery
  alias ExOpcua.Types.Generated, as: G

  defp build_request_header do
    %G.RequestHeader{
      request_handle: 1,
      timestamp: DateTime.utc_now(),
      authentication_token: nil,
      return_diagnostics: nil,
      audit_entry_id: nil,
      timeout_hint: nil,
      additional_header: nil
    }
  end

  defp build_context do
    %{
      server_config: %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none, :basic256sha256],
        server_certificate: <<1, 2, 3>>,
        user_token_policies: [:anonymous, :username]
      }
    }
  end

  describe "get_endpoints/2" do
    test "returns endpoints for configured policies" do
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: nil
      }

      response = Discovery.get_endpoints(request, build_context())

      assert %G.GetEndpointsResponse{} = response
      # :none produces 1 endpoint, :basic256sha256 produces 2 (sign + sign_and_encrypt)
      assert length(response.endpoints) == 3
    end

    test "returns correct security modes" do
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: nil
      }

      response = Discovery.get_endpoints(request, build_context())

      security_modes =
        response.endpoints
        |> Enum.map(& &1.security_mode)
        |> Enum.sort()

      # none=1, sign=2, sign_and_encrypt=3
      assert security_modes == [1, 2, 3]
    end

    test "includes user token policies" do
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: nil
      }

      response = Discovery.get_endpoints(request, build_context())

      for endpoint <- response.endpoints do
        token_types =
          endpoint.user_identity_tokens
          |> Enum.map(& &1.token_type)
          |> Enum.sort()

        # anonymous=0, username=1
        assert token_types == [0, 1]
      end
    end

    test "SV10: filters endpoints by profileUris when provided" do
      # Part 4, §5.5.2: when profileUris is provided, only return matching transport profiles
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: ["http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"]
      }

      response = Discovery.get_endpoints(request, build_context())
      assert response.endpoints != []

      for ep <- response.endpoints do
        assert ep.transport_profile_uri ==
                 "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"
      end
    end

    test "SV10: non-matching profileUris returns empty list" do
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: ["http://opcfoundation.org/UA-Profile/Transport/https-uabinary"]
      }

      response = Discovery.get_endpoints(request, build_context())
      assert response.endpoints == []
    end

    test "SV11: localeIds preference is passed through (Part 4, §5.5.2)" do
      # When localeIds are provided, the server should prefer returning
      # application names/descriptions in those locales
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: ["en", "de"],
        profile_uris: nil
      }

      # Should not crash and should return valid endpoints
      response = Discovery.get_endpoints(request, build_context())
      assert %G.GetEndpointsResponse{} = response
      assert response.endpoints != []

      # Verify application_name is still present (not nil)
      for ep <- response.endpoints do
        assert ep.server.application_name != nil,
               "Endpoint must include application name even when localeIds specified"
      end
    end

    test "response header has correct request handle" do
      request = %G.GetEndpointsRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        profile_uris: nil
      }

      response = Discovery.get_endpoints(request, build_context())

      assert %G.ResponseHeader{} = response.response_header
      assert response.response_header.request_handle == 1
    end
  end

  describe "find_servers/2" do
    test "returns server application description" do
      request = %G.FindServersRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        server_uris: nil
      }

      response = Discovery.find_servers(request, build_context())

      assert %G.FindServersResponse{} = response
      assert [app_desc] = response.servers

      assert app_desc.application_uri == "urn:test:server"
      assert app_desc.product_uri == "urn:test:product"
      assert app_desc.application_name == {nil, "TestServer"}
    end

    test "SV12: filters servers by serverUris when provided" do
      request = %G.FindServersRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        server_uris: ["urn:test:server"]
      }

      response = Discovery.find_servers(request, build_context())
      assert length(response.servers) == 1
      assert hd(response.servers).application_uri == "urn:test:server"
    end

    test "SV12: non-matching serverUris returns empty list" do
      request = %G.FindServersRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        server_uris: ["urn:nonexistent:server"]
      }

      response = Discovery.find_servers(request, build_context())
      assert response.servers == []
    end

    test "includes discovery URL" do
      request = %G.FindServersRequest{
        request_header: build_request_header(),
        endpoint_url: nil,
        locale_ids: nil,
        server_uris: nil
      }

      response = Discovery.find_servers(request, build_context())

      [app_desc] = response.servers
      assert app_desc.discovery_urls == ["opc.tcp://localhost:4840"]
    end
  end
end
