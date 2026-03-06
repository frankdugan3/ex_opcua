defmodule ExOpcua.Server.Endpoint do
  @moduledoc """
  OPC UA Server Endpoint configuration and description generation.

  Generates EndpointDescription structs from server configuration,
  including security policy + mode combinations and user token policies.
  """

  @policy_uris %{
    none: "http://opcfoundation.org/UA/SecurityPolicy#None",
    basic256sha256: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
    aes128_sha256_rsa_oaep: "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
    aes256_sha256_rsa_pss: "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
    ecc_nist_p256: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256",
    ecc_nist_p384: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384",
    ecc_brainpool_p256r1: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1",
    ecc_brainpool_p384r1: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1"
  }

  defmodule Description do
    @moduledoc "OPC UA EndpointDescription"
    defstruct [
      :endpoint_url,
      :server,
      :server_certificate,
      :security_mode,
      :security_policy_uri,
      :security_level,
      user_identity_tokens: [],
      transport_profile_uri: "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"
    ]
  end

  defmodule ApplicationDescription do
    @moduledoc "OPC UA ApplicationDescription"
    defstruct [
      :application_uri,
      :product_uri,
      :application_name,
      application_type: :server,
      gateway_server_uri: nil,
      discovery_profile_uri: nil,
      discovery_urls: []
    ]
  end

  defmodule UserTokenPolicy do
    @moduledoc "OPC UA UserTokenPolicy"
    defstruct [
      :policy_id,
      :token_type,
      :issued_token_type,
      :issuer_endpoint_url,
      :security_policy_uri
    ]
  end

  @doc """
  Build endpoint descriptions from server configuration.

  Config keys:
  - `:application_name` — server application name (required)
  - `:application_uri` — server application URI (required)
  - `:product_uri` — product URI (required)
  - `:endpoint_url` — endpoint URL (required)
  - `:security_policies` — list of policy atoms: `:none`, `:basic256sha256`, etc. (required)
  - `:server_certificate` — DER-encoded server certificate (required for secure policies)
  - `:user_token_policies` — list of `:anonymous`, `:username`, `:x509` (default: `[:anonymous]`)
  """
  def build_descriptions(config) do
    app_desc = %ApplicationDescription{
      application_name: config.application_name,
      application_uri: config.application_uri,
      product_uri: config.product_uri,
      application_type: :server,
      discovery_urls: [config.endpoint_url]
    }

    user_tokens = build_user_tokens(Map.get(config, :user_token_policies, [:anonymous]))
    server_cert = Map.get(config, :server_certificate)

    config.security_policies
    |> Enum.flat_map(&policy_endpoints(&1, config.endpoint_url, app_desc, user_tokens, server_cert))
  end

  defp policy_endpoints(:none, url, app_desc, user_tokens, _cert) do
    [
      %Description{
        endpoint_url: url,
        server: app_desc,
        server_certificate: nil,
        security_mode: :none,
        security_policy_uri: @policy_uris[:none],
        security_level: 0,
        user_identity_tokens: user_tokens
      }
    ]
  end

  defp policy_endpoints(policy, url, app_desc, user_tokens, cert) do
    uri = Map.fetch!(@policy_uris, policy)

    [
      %Description{
        endpoint_url: url,
        server: app_desc,
        server_certificate: cert,
        security_mode: :sign,
        security_policy_uri: uri,
        security_level: 1,
        user_identity_tokens: user_tokens
      },
      %Description{
        endpoint_url: url,
        server: app_desc,
        server_certificate: cert,
        security_mode: :sign_and_encrypt,
        security_policy_uri: uri,
        security_level: 2,
        user_identity_tokens: user_tokens
      }
    ]
  end

  defp build_user_tokens(policies) do
    Enum.map(policies, &build_user_token/1)
  end

  defp build_user_token(:anonymous) do
    %UserTokenPolicy{
      policy_id: "anonymous",
      token_type: :anonymous
    }
  end

  defp build_user_token(:username) do
    %UserTokenPolicy{
      policy_id: "username",
      token_type: :username,
      security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
    }
  end

  defp build_user_token(:x509) do
    %UserTokenPolicy{
      policy_id: "certificate",
      token_type: :certificate,
      security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
    }
  end
end
