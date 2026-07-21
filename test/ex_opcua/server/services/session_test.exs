defmodule ExOpcua.Server.Services.SessionTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Encoding.Binary
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Server.{Services.Session, SessionManager}
  alias ExOpcua.Server.SubscriptionEngine
  alias ExOpcua.Types.ExtensionObject
  alias ExOpcua.Types.Generated, as: G
  alias ExOpcua.Types.NodeId

  setup do
    session_mgr = SessionManager.new()

    server_config = %{
      application_name: "Test",
      application_uri: "urn:test",
      product_uri: "urn:test:product",
      endpoint_url: "opc.tcp://localhost:4840",
      security_policies: [:none]
    }

    context = %{
      session_manager: session_mgr,
      server_config: server_config,
      secure_channel_id: 1
    }

    %{context: context, session_mgr: session_mgr}
  end

  defp create_session_request(opts \\ []) do
    %G.CreateSessionRequest{
      request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
      client_description: nil,
      server_uri: nil,
      endpoint_url: "opc.tcp://localhost:4840",
      session_name: Keyword.get(opts, :session_name, "TestSession"),
      client_nonce: :crypto.strong_rand_bytes(32),
      client_certificate: nil,
      requested_session_timeout: Keyword.get(opts, :requested_session_timeout, 120_000.0),
      max_response_message_size: 0
    }
  end

  defp activate_session_request do
    %G.ActivateSessionRequest{
      request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
      client_signature: %G.SignatureData{algorithm: nil, signature: nil},
      client_software_certificates: nil,
      locale_ids: nil,
      user_identity_token: nil,
      user_token_signature: nil
    }
  end

  defp close_session_request do
    %G.CloseSessionRequest{
      request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
      delete_subscriptions: true
    }
  end

  defp do_create_session(context) do
    request = create_session_request()
    Session.create_session(request, context)
  end

  describe "create_session/2" do
    test "returns session_id and auth_token as NodeId structs", %{context: context} do
      response = do_create_session(context)

      assert %G.CreateSessionResponse{} = response
      assert %NodeId{} = response.session_id
      assert %NodeId{} = response.authentication_token
      assert response.response_header.service_result == 0
    end

    test "returns server nonce of 32 bytes", %{context: context} do
      response = do_create_session(context)

      assert is_binary(response.server_nonce)
      assert byte_size(response.server_nonce) == 32
    end

    test "respects requested timeout", %{context: context} do
      request = create_session_request(requested_session_timeout: 60_000.0)
      response = Session.create_session(request, context)

      assert response.revised_session_timeout == 60_000.0
    end
  end

  describe "create_session/2 spec compliance" do
    test "SV3: returns non-empty server_endpoints (Part 4, §5.7.2)", %{context: context} do
      response = do_create_session(context)

      assert is_list(response.server_endpoints),
             "CreateSession must return server_endpoints"

      assert response.server_endpoints != [],
             "CreateSession must return at least one endpoint (same as GetEndpoints)"
    end
  end

  describe "activate_session/2" do
    test "succeeds after create", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_session_request(), activate_ctx)

      assert %G.ActivateSessionResponse{} = response
      assert response.response_header.service_result == 0
    end

    test "returns new server nonce", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_session_request(), activate_ctx)

      assert is_binary(response.server_nonce)
      assert byte_size(response.server_nonce) == 32
      # The activate nonce should differ from the create nonce
      assert response.server_nonce != create_resp.server_nonce
    end

    test "SV6: rejects activation from wrong secure channel", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      # Try to activate from a different secure channel
      wrong_channel_ctx =
        context
        |> Map.put(:auth_token, auth_token)
        |> Map.put(:secure_channel_id, 999)

      response = Session.activate_session(activate_session_request(), wrong_channel_ctx)

      # Per Part 4, §5.7.3: Bad_SecureChannelIdInvalid (0x80220000)
      assert response.response_header.service_result != 0,
             "Must reject activation from wrong secure channel"
    end

    test "fails for unknown session", %{context: context} do
      bogus_token = %NodeId{namespace: 1, type: :numeric, value: 999_999}
      activate_ctx = Map.put(context, :auth_token, bogus_token)
      response = Session.activate_session(activate_session_request(), activate_ctx)

      assert %G.ActivateSessionResponse{} = response
      assert response.response_header.service_result != 0
    end
  end

  describe "extract_user_identity (C4)" do
    test "extracts anonymous identity from AnonymousIdentityToken ExtensionObject", %{
      context: context
    } do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      # Build AnonymousIdentityToken as ExtensionObject (encoding ID 321)
      token_body = IO.iodata_to_binary(Binary.encode_string("anonymous"))

      identity_token = %ExtensionObject{
        type_id: %NodeId{namespace: 0, type: :numeric, value: 321},
        encoding: :binary,
        body: token_body
      }

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{algorithm: nil, signature: nil},
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: identity_token,
        user_token_signature: nil
      }

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_req, activate_ctx)

      assert response.response_header.service_result == 0

      # Verify the session was stored with :anonymous identity
      {:ok, session} = SessionManager.get_session(context.session_manager, auth_token)
      assert session.user_identity == :anonymous
    end

    test "extracts username identity from UserNameIdentityToken ExtensionObject", %{
      context: context
    } do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      # Build UserNameIdentityToken as ExtensionObject (encoding ID 324)
      token_body =
        IO.iodata_to_binary([
          Binary.encode_string("username_policy"),
          Binary.encode_string("admin"),
          Binary.encode_byte_string("password123"),
          Binary.encode_string(nil)
        ])

      identity_token = %ExtensionObject{
        type_id: %NodeId{namespace: 0, type: :numeric, value: 324},
        encoding: :binary,
        body: token_body
      }

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{algorithm: nil, signature: nil},
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: identity_token,
        user_token_signature: nil
      }

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_req, activate_ctx)

      assert response.response_header.service_result == 0

      # Verify the session was stored with username identity
      {:ok, session} = SessionManager.get_session(context.session_manager, auth_token)
      assert {:username, "admin", "password123"} = session.user_identity
    end

    test "extracts X509 identity from X509IdentityToken ExtensionObject", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      # Build X509IdentityToken as ExtensionObject (encoding ID 327)
      fake_cert = :crypto.strong_rand_bytes(64)

      token_body =
        IO.iodata_to_binary([
          Binary.encode_string("x509_policy"),
          Binary.encode_byte_string(fake_cert)
        ])

      identity_token = %ExtensionObject{
        type_id: %NodeId{namespace: 0, type: :numeric, value: 327},
        encoding: :binary,
        body: token_body
      }

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{algorithm: nil, signature: nil},
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: identity_token,
        user_token_signature: nil
      }

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_req, activate_ctx)

      assert response.response_header.service_result == 0

      # Verify the session was stored with x509 identity
      {:ok, session} = SessionManager.get_session(context.session_manager, auth_token)
      assert {:x509, ^fake_cert} = session.user_identity
    end
  end

  describe "SV4: CreateSession server_signature (Part 4, §5.7.2)" do
    setup do
      # Generate RSA key pair for server using Certificate module
      {:ok, server_cert_der, server_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:server",
          application_name: "TestServer",
          hostname: "localhost"
        )

      {:ok, %{private_key: server_private_key}} =
        Certificate.parse_private_key(server_key_der)

      {:ok, %{public_key: server_public_key}} =
        Certificate.parse(server_cert_der)

      session_mgr = SessionManager.new()

      server_config = %{
        application_name: "Test",
        application_uri: "urn:test",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:basic256sha256],
        server_certificate: server_cert_der,
        server_private_key: server_private_key
      }

      context = %{
        session_manager: session_mgr,
        server_config: server_config,
        secure_channel_id: 1,
        security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
      }

      %{context: context, server_public_key: server_public_key, server_cert_der: server_cert_der}
    end

    test "signs clientCertificate+clientNonce when security != None", %{
      context: context,
      server_public_key: server_public_key
    } do
      client_nonce = :crypto.strong_rand_bytes(32)
      client_cert = :crypto.strong_rand_bytes(256)

      request = %G.CreateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        client_description: nil,
        server_uri: nil,
        endpoint_url: "opc.tcp://localhost:4840",
        session_name: "SecureSession",
        client_nonce: client_nonce,
        client_certificate: client_cert,
        requested_session_timeout: 120_000.0,
        max_response_message_size: 0
      }

      response = Session.create_session(request, context)

      # server_signature must have actual signature bytes
      assert %G.SignatureData{} = response.server_signature
      assert is_binary(response.server_signature.signature)
      assert byte_size(response.server_signature.signature) > 0

      # Algorithm must match the security policy
      assert byte_size(response.server_signature.algorithm) > 0

      # Verify the signature: signed data is clientCertificate || clientNonce
      signed_data = client_cert <> client_nonce

      assert :public_key.verify(
               signed_data,
               :sha256,
               response.server_signature.signature,
               server_public_key,
               rsa_padding: :rsa_pkcs1_padding
             ),
             "Server signature must be valid RSA-PKCS1.5-SHA256 over clientCert||clientNonce"
    end
  end

  describe "SV5: ActivateSession clientSignature validation (Part 4, §5.7.3)" do
    setup do
      # Generate server and client RSA key pairs
      {:ok, server_cert_der, server_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:server",
          application_name: "TestServer",
          hostname: "localhost"
        )

      {:ok, %{private_key: server_private_key}} =
        Certificate.parse_private_key(server_key_der)

      {:ok, client_cert_der, client_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:client",
          application_name: "TestClient",
          hostname: "localhost"
        )

      {:ok, %{private_key: client_private_key}} =
        Certificate.parse_private_key(client_key_der)

      session_mgr = SessionManager.new()

      server_config = %{
        application_name: "Test",
        application_uri: "urn:test",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:basic256sha256],
        server_certificate: server_cert_der,
        server_private_key: server_private_key
      }

      context = %{
        session_manager: session_mgr,
        server_config: server_config,
        secure_channel_id: 1,
        security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
      }

      %{
        context: context,
        session_mgr: session_mgr,
        server_cert_der: server_cert_der,
        client_cert_der: client_cert_der,
        client_private_key: client_private_key
      }
    end

    test "rejects activation with invalid clientSignature when security != None", %{
      context: context,
      client_cert_der: client_cert_der
    } do
      # Create session with client certificate
      create_req = %G.CreateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        client_description: nil,
        server_uri: nil,
        endpoint_url: "opc.tcp://localhost:4840",
        session_name: "TestSession",
        client_nonce: :crypto.strong_rand_bytes(32),
        client_certificate: client_cert_der,
        requested_session_timeout: 120_000.0,
        max_response_message_size: 0
      }

      create_resp = Session.create_session(create_req, context)
      auth_token = create_resp.authentication_token

      # Try to activate with a bogus signature
      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{
          algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
          signature: :crypto.strong_rand_bytes(256)
        },
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: nil,
        user_token_signature: nil
      }

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_req, activate_ctx)

      # Bad_ApplicationSignatureInvalid = 0x80580000
      assert response.response_header.service_result == 0x80580000,
             "Must reject activation with invalid client signature"
    end

    test "accepts activation with valid clientSignature", %{
      context: context,
      server_cert_der: server_cert_der,
      client_cert_der: client_cert_der,
      client_private_key: client_private_key
    } do
      # Create session with client certificate
      create_req = %G.CreateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 1, timestamp: DateTime.utc_now()},
        client_description: nil,
        server_uri: nil,
        endpoint_url: "opc.tcp://localhost:4840",
        session_name: "TestSession",
        client_nonce: :crypto.strong_rand_bytes(32),
        client_certificate: client_cert_der,
        requested_session_timeout: 120_000.0,
        max_response_message_size: 0
      }

      create_resp = Session.create_session(create_req, context)
      auth_token = create_resp.authentication_token
      server_nonce = create_resp.server_nonce

      # Client signs: serverCertificate || serverNonce
      data_to_sign = server_cert_der <> server_nonce

      client_signature =
        :public_key.sign(data_to_sign, :sha256, client_private_key, rsa_padding: :rsa_pkcs1_padding)

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{
          algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
          signature: client_signature
        },
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: nil,
        user_token_signature: nil
      }

      # Need to provide client's certificate in context so server can verify
      activate_ctx =
        context
        |> Map.put(:auth_token, auth_token)

      response = Session.activate_session(activate_req, activate_ctx)

      assert response.response_header.service_result == 0,
             "Must accept valid client signature"
    end
  end

  describe "S7: UserNameIdentityToken password encryption (Part 4, §7.37.4)" do
    setup do
      {:ok, server_cert_der, server_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:server",
          application_name: "TestServer",
          hostname: "localhost"
        )

      {:ok, %{private_key: server_private_key}} =
        Certificate.parse_private_key(server_key_der)

      {:ok, %{public_key: server_public_key}} =
        Certificate.parse(server_cert_der)

      session_mgr = SessionManager.new()

      server_config = %{
        application_name: "Test",
        application_uri: "urn:test",
        product_uri: "urn:test:product",
        endpoint_url: "opc.tcp://localhost:4840",
        security_policies: [:none],
        server_certificate: server_cert_der,
        server_private_key: server_private_key
      }

      context = %{
        session_manager: session_mgr,
        server_config: server_config,
        secure_channel_id: 1
      }

      %{
        context: context,
        server_public_key: server_public_key,
        server_cert_der: server_cert_der
      }
    end

    test "decrypts RSA-encrypted password from UserNameIdentityToken", %{
      context: context,
      server_public_key: server_public_key
    } do
      create_resp = Session.create_session(create_session_request(), context)
      auth_token = create_resp.authentication_token
      server_nonce = create_resp.server_nonce

      # Per Part 4, §7.37.4: The password is encrypted with the server's public key.
      # The encrypted blob is: length(4 bytes LE) + password_bytes + server_nonce
      password = "s3cret!"
      password_with_nonce = password <> server_nonce
      plaintext = <<byte_size(password_with_nonce)::little-32>> <> password_with_nonce

      # Encrypt with server's RSA-OAEP
      encrypted_password =
        :public_key.encrypt_public(plaintext, server_public_key,
          rsa_padding: :rsa_pkcs1_oaep_padding,
          rsa_oaep_md: :sha
        )

      # Build UserNameIdentityToken (encoding ID 324) with encryption algorithm
      token_body =
        IO.iodata_to_binary([
          Binary.encode_string("username_policy"),
          Binary.encode_string("admin"),
          Binary.encode_byte_string(encrypted_password),
          Binary.encode_string("http://www.w3.org/2001/04/xmlenc#rsa-oaep")
        ])

      identity_token = %ExtensionObject{
        type_id: %NodeId{namespace: 0, type: :numeric, value: 324},
        encoding: :binary,
        body: token_body
      }

      activate_req = %G.ActivateSessionRequest{
        request_header: %G.RequestHeader{request_handle: 2, timestamp: DateTime.utc_now()},
        client_signature: %G.SignatureData{algorithm: nil, signature: nil},
        client_software_certificates: nil,
        locale_ids: nil,
        user_identity_token: identity_token,
        user_token_signature: nil
      }

      activate_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.activate_session(activate_req, activate_ctx)

      assert response.response_header.service_result == 0

      # Verify the decrypted password was stored correctly
      {:ok, session} = SessionManager.get_session(context.session_manager, auth_token)
      assert {:username, "admin", "s3cret!"} = session.user_identity
    end
  end

  describe "close_session/2" do
    test "removes the session from session_manager", %{context: context, session_mgr: session_mgr} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      assert SessionManager.session_count(session_mgr) == 1

      close_ctx = Map.put(context, :auth_token, auth_token)
      response = Session.close_session(close_session_request(), close_ctx)

      assert %G.CloseSessionResponse{} = response
      assert response.response_header.service_result == 0
      assert SessionManager.session_count(session_mgr) == 0
    end

    test "SV7: deleteSubscriptions=true deletes associated subscriptions", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      # Set up a subscription engine with a subscription
      as = ExOpcua.AddressSpace.new()
      engine = SubscriptionEngine.new(as)

      sub_req = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 0
      }

      {engine, _sub_resp} = SubscriptionEngine.create_subscription(engine, sub_req)
      assert SubscriptionEngine.subscription_count(engine) == 1

      close_ctx =
        context
        |> Map.put(:auth_token, auth_token)
        |> Map.put(:subscription_engine, engine)

      close_req = %G.CloseSessionRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        delete_subscriptions: true
      }

      {:update_engine, updated_engine, response} = Session.close_session(close_req, close_ctx)

      assert %G.CloseSessionResponse{} = response

      assert SubscriptionEngine.subscription_count(updated_engine) == 0,
             "CloseSession with deleteSubscriptions=true must delete all subscriptions"
    end

    test "SV7: deleteSubscriptions=false preserves subscriptions", %{context: context} do
      create_resp = do_create_session(context)
      auth_token = create_resp.authentication_token

      as = ExOpcua.AddressSpace.new()
      engine = SubscriptionEngine.new(as)

      sub_req = %G.CreateSubscriptionRequest{
        request_header: %G.RequestHeader{request_handle: 10, timestamp: DateTime.utc_now()},
        requested_publishing_interval: 500.0,
        requested_lifetime_count: 300,
        requested_max_keep_alive_count: 10,
        max_notifications_per_publish: 0,
        publishing_enabled: true,
        priority: 0
      }

      {engine, _sub_resp} = SubscriptionEngine.create_subscription(engine, sub_req)

      close_ctx =
        context
        |> Map.put(:auth_token, auth_token)
        |> Map.put(:subscription_engine, engine)

      close_req = %G.CloseSessionRequest{
        request_header: %G.RequestHeader{request_handle: 3, timestamp: DateTime.utc_now()},
        delete_subscriptions: false
      }

      {:update_engine, updated_engine, response} = Session.close_session(close_req, close_ctx)

      assert %G.CloseSessionResponse{} = response

      assert SubscriptionEngine.subscription_count(updated_engine) == 1,
             "CloseSession with deleteSubscriptions=false must preserve subscriptions"
    end
  end
end
