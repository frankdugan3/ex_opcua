defmodule ExOpcua.Server.EndpointTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Server.Endpoint

  describe "endpoint configuration" do
    test "builds endpoint description with security policy None" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none]
      }

      endpoints = Endpoint.build_descriptions(config)
      assert length(endpoints) == 1

      [ep] = endpoints
      assert ep.endpoint_url == "opc.tcp://localhost:4840"
      assert ep.security_policy_uri == "http://opcfoundation.org/UA/SecurityPolicy#None"
      assert ep.security_mode == :none
      assert ep.server.application_name == "TestServer"
      assert ep.server.application_uri == "urn:test:server"
      assert ep.server.product_uri == "urn:test:product"
    end

    test "builds endpoint descriptions with multiple security policies" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none, :basic256sha256, :aes128_sha256_rsa_oaep],
        server_certificate: <<1, 2, 3>>
      }

      endpoints = Endpoint.build_descriptions(config)
      # None produces 1 endpoint, each secure policy produces 2 (sign, sign_and_encrypt)
      assert length(endpoints) == 5

      none_eps = Enum.filter(endpoints, &(&1.security_mode == :none))
      assert length(none_eps) == 1

      sign_eps = Enum.filter(endpoints, &(&1.security_mode == :sign))
      assert length(sign_eps) == 2

      sign_encrypt_eps = Enum.filter(endpoints, &(&1.security_mode == :sign_and_encrypt))
      assert length(sign_encrypt_eps) == 2
    end

    test "includes user token policies" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none],
        user_token_policies: [:anonymous, :username]
      }

      [ep] = Endpoint.build_descriptions(config)
      assert length(ep.user_identity_tokens) == 2

      anon = Enum.find(ep.user_identity_tokens, &(&1.token_type == :anonymous))
      assert anon != nil
      assert anon.policy_id == "anonymous"

      username = Enum.find(ep.user_identity_tokens, &(&1.token_type == :username))
      assert username != nil
      assert username.policy_id == "username"
    end

    test "includes x509 user token policy" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none],
        user_token_policies: [:anonymous, :x509]
      }

      [ep] = Endpoint.build_descriptions(config)
      x509 = Enum.find(ep.user_identity_tokens, &(&1.token_type == :certificate))
      assert x509 != nil
      assert x509.policy_id == "certificate"
    end

    test "secure endpoints include server certificate" do
      cert = <<1, 2, 3, 4, 5>>

      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:basic256sha256],
        server_certificate: cert
      }

      endpoints = Endpoint.build_descriptions(config)
      assert Enum.all?(endpoints, &(&1.server_certificate == cert))
    end

    test "default user token policies is anonymous only" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none]
      }

      [ep] = Endpoint.build_descriptions(config)
      assert length(ep.user_identity_tokens) == 1
      assert hd(ep.user_identity_tokens).token_type == :anonymous
    end

    test "application description is consistent across endpoints" do
      config = %{
        application_name: "TestServer",
        application_uri: "urn:test:server",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none, :basic256sha256],
        server_certificate: <<1, 2, 3>>
      }

      endpoints = Endpoint.build_descriptions(config)
      servers = Enum.map(endpoints, & &1.server)
      assert Enum.all?(servers, &(&1.application_name == "TestServer"))
      assert Enum.all?(servers, &(&1.application_uri == "urn:test:server"))
    end
  end
end
