defmodule ExOpcua.Server.Services.Session do
  @moduledoc """
  Server-side Session service handlers: CreateSession, ActivateSession, CloseSession.
  """

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Security.{Crypto, Policy}
  alias ExOpcua.Server.{Endpoint, ServiceDispatcher, SessionManager, SubscriptionEngine}
  alias ExOpcua.Server.Services.Discovery
  alias ExOpcua.Types.Generated, as: G

  @default_session_timeout 120_000.0

  def create_session(request, context) do
    session_mgr = context.session_manager
    secure_channel_id = context[:secure_channel_id] || 0
    config = context.server_config

    requested_timeout = request.requested_session_timeout || @default_session_timeout
    session_timeout = min(requested_timeout, @default_session_timeout)

    {session_id, auth_token, server_nonce, _mgr} =
      SessionManager.create_session(session_mgr, secure_channel_id,
        client_nonce: request.client_nonce,
        client_certificate: request.client_certificate,
        session_timeout: trunc(session_timeout)
      )

    server_cert = Map.get(config, :server_certificate)

    server_signature =
      compute_server_signature(
        context[:security_policy_uri],
        Map.get(config, :server_private_key),
        request.client_certificate,
        request.client_nonce
      )

    %G.CreateSessionResponse{
      response_header: ServiceDispatcher.response_header(request),
      session_id: session_id,
      authentication_token: auth_token,
      revised_session_timeout: session_timeout,
      server_nonce: server_nonce,
      server_certificate: server_cert,
      server_endpoints: build_server_endpoints(config),
      server_software_certificates: nil,
      server_signature: server_signature,
      max_request_message_size: 0
    }
  end

  def activate_session(request, context) do
    session_mgr = context.session_manager
    auth_token = context[:auth_token]
    secure_channel_id = context[:secure_channel_id] || 0

    # Part 4, §5.7.3: Verify session belongs to this secure channel
    case SessionManager.get_session(session_mgr, auth_token) do
      {:ok, session} when session.secure_channel_id != secure_channel_id ->
        # Bad_SecureChannelIdInvalid
        %G.ActivateSessionResponse{
          response_header: ServiceDispatcher.response_header(request, 0x80_22_00_00),
          server_nonce: nil,
          results: nil,
          diagnostic_infos: nil
        }

      {:ok, session} ->
        do_activate_session(session, request, context, session_mgr, auth_token)

      {:error, :session_not_found} ->
        %G.ActivateSessionResponse{
          response_header: ServiceDispatcher.response_header(request, 0x80_0F_00_00),
          server_nonce: nil,
          results: nil,
          diagnostic_infos: nil
        }
    end
  end

  defp do_activate_session(session, request, context, session_mgr, auth_token) do
    # Part 4, §5.7.3: Verify client signature when security != None
    policy_uri = context[:security_policy_uri]
    server_cert_data = Map.get(context.server_config, :server_certificate)
    session_with_cert = Map.put(session, :server_certificate_data, server_cert_data)

    with :ok <- verify_client_signature(policy_uri, session_with_cert, request, :strict),
         user_identity = extract_user_identity(request, context, session),
         {:ok, server_nonce, _mgr} <- SessionManager.activate_session(session_mgr, auth_token, user_identity) do
      %G.ActivateSessionResponse{
        response_header: ServiceDispatcher.response_header(request),
        server_nonce: server_nonce,
        results: nil,
        diagnostic_infos: nil
      }
    else
      {:error, status} when is_integer(status) ->
        activate_session_error(request, status)

      {:error, :session_not_found} ->
        activate_session_error(request, 0x80_0F_00_00)
    end
  end

  defp activate_session_error(request, status) do
    %G.ActivateSessionResponse{
      response_header: ServiceDispatcher.response_header(request, status),
      server_nonce: nil,
      results: nil,
      diagnostic_infos: nil
    }
  end

  def close_session(request, context) do
    session_mgr = context.session_manager
    auth_token = context[:auth_token]
    engine = context[:subscription_engine]

    if auth_token do
      SessionManager.close_session(session_mgr, auth_token)
    end

    # Part 4, §5.7.4: deleteSubscriptions parameter
    updated_engine =
      if engine && request.delete_subscriptions do
        delete_all_subscriptions(engine)
      else
        engine
      end

    response = %G.CloseSessionResponse{
      response_header: ServiceDispatcher.response_header(request)
    }

    if engine do
      {:update_engine, updated_engine, response}
    else
      response
    end
  end

  defp delete_all_subscriptions(engine) do
    sub_ids = Map.keys(engine.subscriptions)

    if sub_ids == [] do
      engine
    else
      request = %G.DeleteSubscriptionsRequest{
        request_header: %G.RequestHeader{request_handle: 0, timestamp: DateTime.utc_now()},
        subscription_ids: sub_ids
      }

      {engine, _response} = SubscriptionEngine.delete_subscriptions(engine, request)
      engine
    end
  end

  defp build_server_endpoints(config) do
    # Per Part 4, §5.7.2: CreateSession must return the same endpoints as GetEndpoints
    config
    |> Endpoint.build_descriptions()
    |> Enum.map(&Discovery.to_wire_endpoint/1)
  end

  # Part 4, §5.7.2: ServerSignature = Sign(clientCertificate || clientNonce)
  defp compute_server_signature(nil, _key, _cert, _nonce), do: %G.SignatureData{algorithm: nil, signature: nil}

  defp compute_server_signature(_uri, nil, _cert, _nonce), do: %G.SignatureData{algorithm: nil, signature: nil}

  @none_policy_uri "http://opcfoundation.org/UA/SecurityPolicy#None"

  defp compute_server_signature(@none_policy_uri, _key, _cert, _nonce),
    do: %G.SignatureData{algorithm: nil, signature: nil}

  defp compute_server_signature(uri, server_private_key, client_cert, client_nonce) do
    policy = Policy.by_uri(uri)

    if policy == nil or Policy.none?(policy) do
      %G.SignatureData{algorithm: nil, signature: nil}
    else
      data = (client_cert || <<>>) <> (client_nonce || <<>>)
      sig_algo = policy.asymmetric_signature_algorithm

      signature =
        if Policy.ecc?(policy) do
          Crypto.ecdsa_sign(sig_algo, server_private_key, data)
        else
          Crypto.rsa_sign(sig_algo, server_private_key, data)
        end

      %G.SignatureData{
        algorithm: signature_algorithm_uri(sig_algo),
        signature: signature
      }
    end
  end

  defp signature_algorithm_uri(:rsa_pkcs15_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

  defp signature_algorithm_uri(:rsa_pss_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256-pss"

  defp signature_algorithm_uri(:ecdsa_sha256), do: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"

  defp signature_algorithm_uri(:ecdsa_sha384), do: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"

  # Part 4, §5.7.3: Verify clientSignature = Sign(serverCertificate || serverNonce)
  defp verify_client_signature(policy_uri, session, request, :strict) do
    policy = if policy_uri, do: Policy.by_uri(policy_uri)

    if policy == nil or Policy.none?(policy) do
      :ok
    else
      do_verify_client_signature(policy, session, request.client_signature)
    end
  end

  @bad_application_signature_invalid 0x80580000

  defp do_verify_client_signature(_policy, _session, nil), do: {:error, @bad_application_signature_invalid}

  defp do_verify_client_signature(_policy, _session, %{signature: nil}),
    do: {:error, @bad_application_signature_invalid}

  defp do_verify_client_signature(_policy, %{client_certificate: nil}, _sig), do: :ok

  defp do_verify_client_signature(policy, session, client_sig) do
    data = (session[:server_certificate_data] || <<>>) <> session.server_nonce

    with {:ok, public_key} <- extract_public_key_from_cert(session.client_certificate),
         true <- verify_signature(policy, public_key, data, client_sig.signature) do
      :ok
    else
      _ -> {:error, @bad_application_signature_invalid}
    end
  end

  defp verify_signature(policy, public_key, data, signature) do
    if Policy.ecc?(policy) do
      Crypto.ecdsa_verify(policy.asymmetric_signature_algorithm, public_key, data, signature)
    else
      Crypto.rsa_verify(policy.asymmetric_signature_algorithm, public_key, data, signature)
    end
  end

  defp extract_public_key_from_cert(cert_der) when is_binary(cert_der) do
    {:ok, %{public_key: public_key}} = Certificate.parse(cert_der)
    {:ok, public_key}
  rescue
    _ -> :error
  end

  defp extract_user_identity(%{user_identity_token: nil}, _ctx, _session), do: :anonymous
  defp extract_user_identity(%{user_identity_token: %{body: nil}}, _ctx, _session), do: :anonymous
  defp extract_user_identity(%{user_identity_token: %{encoding: :none}}, _ctx, _session), do: :anonymous

  defp extract_user_identity(
         %{user_identity_token: %{type_id: %{value: 321}, encoding: :binary, body: _body}},
         _ctx,
         _session
       ) do
    # AnonymousIdentityToken (encoding ID 321)
    :anonymous
  end

  defp extract_user_identity(
         %{user_identity_token: %{type_id: %{value: 324}, encoding: :binary, body: body}},
         ctx,
         session
       ) do
    # UserNameIdentityToken (encoding ID 324)
    with {:ok, _policy_id, rest} <- Binary.decode_string(body),
         {:ok, username, rest} <- Binary.decode_string(rest),
         {:ok, password_data, rest} <- Binary.decode_byte_string(rest),
         {:ok, enc_algo, _rest} <- Binary.decode_string(rest) do
      password = maybe_decrypt_password(password_data, enc_algo, ctx, session)
      {:username, username, password}
    else
      _ -> :anonymous
    end
  end

  defp extract_user_identity(
         %{user_identity_token: %{type_id: %{value: 327}, encoding: :binary, body: body}},
         _ctx,
         _session
       ) do
    # X509IdentityToken (encoding ID 327)
    with {:ok, _policy_id, rest} <- Binary.decode_string(body),
         {:ok, cert_data, _rest} <- Binary.decode_byte_string(rest) do
      {:x509, cert_data}
    else
      _ -> :anonymous
    end
  end

  defp extract_user_identity(_, _ctx, _session), do: :anonymous

  # Part 4, §7.37.4: Decrypt encrypted password from UserNameIdentityToken
  # Encrypted blob = RSA(Length(4 LE) + PasswordBytes + ServerNonce)
  @rsa_oaep_uri "http://www.w3.org/2001/04/xmlenc#rsa-oaep"
  @rsa_15_uri "http://www.w3.org/2001/04/xmlenc#rsa-1_5"

  defp maybe_decrypt_password(password_data, nil, _ctx, _session), do: password_data
  defp maybe_decrypt_password(password_data, "", _ctx, _session), do: password_data

  defp maybe_decrypt_password(encrypted_data, enc_algo, ctx, session) when enc_algo in [@rsa_oaep_uri, @rsa_15_uri] do
    server_private_key = get_in(ctx, [:server_config, :server_private_key])
    server_nonce = session[:server_nonce]

    if server_private_key == nil do
      encrypted_data
    else
      try do
        opts =
          case enc_algo do
            @rsa_oaep_uri ->
              [rsa_padding: :rsa_pkcs1_oaep_padding, rsa_oaep_md: :sha]

            @rsa_15_uri ->
              [rsa_padding: :rsa_pkcs1_padding]
          end

        plaintext = :public_key.decrypt_private(encrypted_data, server_private_key, opts)

        # Plaintext = Length(4 bytes LE) + Password + ServerNonce
        <<total_len::little-32, rest::binary>> = plaintext
        password_len = total_len - byte_size(server_nonce || <<>>)
        <<password::binary-size(^password_len), _nonce::binary>> = rest
        password
      rescue
        _ -> encrypted_data
      end
    end
  end

  defp maybe_decrypt_password(password_data, _enc_algo, _ctx, _session), do: password_data
end
