defmodule ExOpcua.Interop.SecuritySelfInteropTest do
  @moduledoc """
  Self-interop security tests: our client against our server with various
  security policies, trust list enforcement, CRL checking, and token renewal.

  Covers (in both directions):
  - Aes128_Sha256_RsaOaep (RSA-2048, SHA-256, AES-128-CBC)
  - Aes256_Sha256_RsaPss (RSA-2048, SHA-256, AES-256-CBC, PSS)
  - ECC_brainpoolP256r1 (ECDSA, ECDH, HKDF, AES-128-CBC)
  - ECC_brainpoolP384r1 (ECDSA, ECDH, HKDF, AES-256-CBC)
  - Certificate trust list (accept/reject)
  - Certificate Revocation List (CRL) checking
  - Token renewal at 75% lifetime over encrypted channel
  - P_SHA256 key derivation (implicit via RSA policy)
  - Nonce exchange and validation (implicit via encrypted connection)
  - RSA PKCS#1 v1.5 signing (implicit via Aes128)
  - RSA-PSS signing (implicit via Aes256_RsaPss)
  - RSA-OAEP encryption/decryption (implicit via RSA policy)
  - AES-CBC encryption/decryption (implicit via encrypted connection)
  - HMAC-SHA256 signing (implicit via encrypted connection)
  - Certificate generation, parsing, validation, thumbprint (implicit)

  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Client.Client
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Security.{Certificate, TrustList}
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.{DataValue, NodeId, Variant}

  @moduletag :interop

  @var_id %NodeId{namespace: 2, type: :numeric, value: 4001}

  # --- Helpers for address space setup ---

  defp build_address_space do
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}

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
      Node.reference_type(has_subtype, {0, "HasSubtype"}, inverse_name: "SubtypeOf")
    )

    AddressSpace.add_reference(as, hierarchical_refs, has_subtype, has_child)
    AddressSpace.add_reference(as, has_child, has_subtype, organizes)

    AddressSpace.add_node(as, Node.object(root_id, {0, "Root"}))
    AddressSpace.add_node(as, Node.object(objects_id, {0, "Objects"}))
    AddressSpace.add_reference(as, root_id, organizes, objects_id)

    AddressSpace.add_node(
      as,
      Node.variable(@var_id, {2, "SecurityTestVar"},
        value: %Variant{type: :int32, value: 42},
        data_type: %NodeId{namespace: 0, type: :numeric, value: 6},
        access_level: 3
      )
    )

    AddressSpace.add_reference(as, objects_id, organizes, @var_id)

    as
  end

  defp start_rsa_server(as, policies, opts \\ []) do
    {:ok, server_cert, server_key} =
      Certificate.generate_self_signed(
        application_uri: "urn:ex_opcua:security_test_server",
        application_name: "Security Test Server",
        hostname: "localhost"
      )

    server_config = %{
      application_name: "Security Test Server",
      application_uri: "urn:ex_opcua:security_test_server",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: policies,
      user_token_policies: [:anonymous],
      server_certificate: server_cert
    }

    listener_opts =
      [
        port: 0,
        server_config: server_config,
        address_space: as,
        callback_module: TestCallbacks,
        server_certificate: server_cert,
        server_private_key: server_key
      ] ++ opts

    {:ok, listener} = Listener.start_link(listener_opts)
    port = Listener.port(listener)

    %{
      listener: listener,
      port: port,
      url: "opc.tcp://127.0.0.1:#{port}",
      server_cert: server_cert,
      server_key: server_key
    }
  end

  defp start_ecc_server(as, curve, policy_atom) do
    {:ok, server_cert, server_key} =
      Certificate.generate_self_signed(
        application_uri: "urn:ex_opcua:security_ecc_test",
        application_name: "ECC Security Test Server",
        hostname: "localhost",
        curve: curve
      )

    server_config = %{
      application_name: "ECC Security Test Server",
      application_uri: "urn:ex_opcua:security_ecc_test",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: [:none, policy_atom],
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

    %{
      listener: listener,
      port: port,
      url: "opc.tcp://127.0.0.1:#{port}",
      server_cert: server_cert
    }
  end

  defp stop_listener(listener) do
    Listener.stop(listener)
  catch
    :exit, _ -> :ok
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  # --- Aes128_Sha256_RsaOaep: connect, read, write, disconnect ---

  describe "Aes128_Sha256_RsaOaep" do
    @tag timeout: 30_000
    test "connect, read, write, disconnect" do
      as = build_address_space()
      server = start_rsa_server(as, [:none, :aes128_sha256_rsa_oaep])

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :aes128_sha256_rsaoaep,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      {:ok, [0]} =
        Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 99}})

      {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
      assert dv2.value.value == 99

      Client.disconnect(client)
      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "browse Objects folder" do
      as = build_address_space()
      server = start_rsa_server(as, [:none, :aes128_sha256_rsa_oaep])

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :aes128_sha256_rsaoaep,
          server_certificate: server.server_cert
        )

      objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
      {:ok, results} = Client.browse(client, objects_id)
      assert is_list(results)
      refute Enum.empty?(results)

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- Aes256_Sha256_RsaPss: connect, read, write, disconnect ---

  describe "Aes256_Sha256_RsaPss" do
    @tag timeout: 30_000
    test "connect, read, write, disconnect" do
      as = build_address_space()
      server = start_rsa_server(as, [:none, :aes256_sha256_rsa_pss])

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :aes256_sha256_rsapss,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      {:ok, [0]} =
        Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 77}})

      {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
      assert dv2.value.value == 77

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- ECC_brainpoolP256r1: connect, read, write, disconnect ---

  describe "ECC_brainpoolP256r1" do
    @tag timeout: 30_000
    test "connect, read, write, disconnect" do
      as = build_address_space()
      server = start_ecc_server(as, :brainpoolP256r1, :ecc_brainpool_p256r1)

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :ecc_brainpool_p256r1,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      {:ok, [0]} =
        Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 55}})

      {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
      assert dv2.value.value == 55

      Client.disconnect(client)
      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "plaintext still works alongside brainpool" do
      as = build_address_space()
      server = start_ecc_server(as, :brainpoolP256r1, :ecc_brainpool_p256r1)

      {:ok, client} = Client.connect(server.url, security_policy: :none)
      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- ECC_brainpoolP384r1: connect, read, write, disconnect ---

  describe "ECC_brainpoolP384r1" do
    @tag timeout: 30_000
    test "connect, read, write, disconnect" do
      as = build_address_space()
      server = start_ecc_server(as, :brainpoolP384r1, :ecc_brainpool_p384r1)

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :ecc_brainpool_p384r1,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      {:ok, [0]} =
        Client.write(client, @var_id, %DataValue{value: %Variant{type: :int32, value: 33}})

      {:ok, [%DataValue{} = dv2]} = Client.read(client, @var_id)
      assert dv2.value.value == 33

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- Token renewal at 75% lifetime over encrypted channel ---

  describe "token renewal" do
    @tag timeout: 30_000
    test "secure channel token renewal over Aes128_Sha256_RsaOaep" do
      as = build_address_space()
      server = start_rsa_server(as, [:none, :aes128_sha256_rsa_oaep])

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :aes128_sha256_rsaoaep,
          server_certificate: server.server_cert,
          token_lifetime: 5_000
        )

      # Verify initial read works
      {:ok, [dv1]} = Client.read(client, @var_id)
      assert dv1.status == 0

      # Wait past the 75% renewal point (3.75s) but within lifetime (5s)
      Process.sleep(4_000)

      # Read should still work — token was renewed
      {:ok, [dv2]} = Client.read(client, @var_id)
      assert dv2.status == 0

      # Wait past the original lifetime entirely
      Process.sleep(3_000)

      # Still works — renewed token has fresh lifetime
      {:ok, [dv3]} = Client.read(client, @var_id)
      assert dv3.status == 0

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- Certificate trust list: accept trusted cert, reject untrusted ---

  describe "trust list" do
    @tag timeout: 30_000
    test "server accepts client with trusted certificate" do
      as = build_address_space()

      # Generate a client cert that we'll trust
      {:ok, client_cert, client_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:trusted_client",
          application_name: "Trusted Client",
          hostname: "localhost"
        )

      # Set up trust list with the client cert
      {:ok, tl} = TrustList.start_link(trusted_certs: [client_cert])

      server = start_rsa_server(as, [:none, :basic256sha256], trust_list: tl)

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :basic256sha256,
          server_certificate: server.server_cert,
          client_certificate: client_cert,
          client_private_key: client_key
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      Client.disconnect(client)
      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "server rejects client with untrusted certificate" do
      as = build_address_space()

      # Generate a client cert that is NOT in the trust list
      {:ok, client_cert, client_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:untrusted_client",
          application_name: "Untrusted Client",
          hostname: "localhost"
        )

      # Empty trust list — no certs trusted
      {:ok, tl} = TrustList.start_link([])

      server = start_rsa_server(as, [:none, :basic256sha256], trust_list: tl)

      # Connection should fail because the client cert is not trusted
      result =
        try do
          Client.connect(server.url,
            security_policy: :basic256sha256,
            server_certificate: server.server_cert,
            client_certificate: client_cert,
            client_private_key: client_key
          )
        catch
          :exit, _ -> {:error, :rejected}
        end

      assert {:error, _} = result

      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "server rejects client with explicitly rejected certificate" do
      as = build_address_space()

      {:ok, client_cert, client_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:rejected_client",
          application_name: "Rejected Client",
          hostname: "localhost"
        )

      # Trust list with the cert explicitly rejected
      {:ok, tl} = TrustList.start_link([])
      TrustList.reject(tl, client_cert)

      server = start_rsa_server(as, [:none, :basic256sha256], trust_list: tl)

      result =
        try do
          Client.connect(server.url,
            security_policy: :basic256sha256,
            server_certificate: server.server_cert,
            client_certificate: client_cert,
            client_private_key: client_key
          )
        catch
          :exit, _ -> {:error, :rejected}
        end

      assert {:error, _} = result

      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "plaintext connections bypass trust list" do
      as = build_address_space()

      # Empty trust list — no certs trusted
      {:ok, tl} = TrustList.start_link([])

      server = start_rsa_server(as, [:none, :basic256sha256], trust_list: tl)

      # Plaintext should still work — trust list only applies to secure connections
      {:ok, client} = Client.connect(server.url, security_policy: :none)
      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.value.value == 42

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end

  # --- CRL: server rejects client with revoked certificate ---

  describe "CRL checking" do
    @tag timeout: 30_000
    test "server rejects client with revoked certificate" do
      as = build_address_space()

      # Generate a "CA" cert and a client cert (self-signed acts as its own CA)
      {:ok, client_cert, client_key} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:revoked_client",
          application_name: "Revoked Client",
          hostname: "localhost"
        )

      # Get the serial number from the client cert
      {:ok, %{otp_certificate: otp_cert}} = Certificate.parse(client_cert)
      {:OTPCertificate, tbs, _, _} = otp_cert
      {:OTPTBSCertificate, _, serial, _, _, _, _, _, _, _, _} = tbs

      # Build a CRL that revokes this serial number
      crl_der = Certificate.build_test_crl(client_cert, serial)

      # Trust list: trust the client cert but also add a CRL revoking it
      {:ok, tl} = TrustList.start_link(trusted_certs: [client_cert])
      TrustList.add_issuer(tl, client_cert)
      TrustList.add_crl(tl, crl_der)

      server = start_rsa_server(as, [:none, :basic256sha256], trust_list: tl)

      result =
        try do
          Client.connect(server.url,
            security_policy: :basic256sha256,
            server_certificate: server.server_cert,
            client_certificate: client_cert,
            client_private_key: client_key
          )
        catch
          :exit, _ -> {:error, :revoked}
        end

      assert {:error, _} = result

      stop_listener(server.listener)
    end
  end

  # --- Certificate generation/parsing/thumbprint interop ---

  describe "certificate features" do
    @tag timeout: 30_000
    test "generated RSA cert is accepted by encrypted connection" do
      # This test proves cert generation + parsing + validation + thumbprint
      # all work end-to-end. The server generates a cert, the client parses it
      # to extract the public key, computes the thumbprint for OPN, and validates
      # the signature chain.
      as = build_address_space()
      server = start_rsa_server(as, [:none, :basic256sha256])

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :basic256sha256,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{} = dv]} = Client.read(client, @var_id)
      assert dv.status == 0

      # Verify certificate thumbprint
      thumbprint = Certificate.thumbprint(server.server_cert)
      assert byte_size(thumbprint) == 20

      # Verify certificate parsing
      {:ok, info} = Certificate.parse(server.server_cert)
      assert info.subject_common_name != nil
      assert info.public_key != nil

      Client.disconnect(client)
      stop_listener(server.listener)
    end

    @tag timeout: 30_000
    test "generated ECC cert is accepted by encrypted connection" do
      as = build_address_space()
      server = start_ecc_server(as, :brainpoolP256r1, :ecc_brainpool_p256r1)

      {:ok, client} =
        Client.connect(server.url,
          security_policy: :ecc_brainpool_p256r1,
          server_certificate: server.server_cert
        )

      {:ok, [%DataValue{}]} = Client.read(client, @var_id)

      thumbprint = Certificate.thumbprint(server.server_cert)
      assert byte_size(thumbprint) == 20

      Client.disconnect(client)
      stop_listener(server.listener)
    end
  end
end

defmodule ExOpcua.Interop.SecurityVsOpen62541Test do
  @moduledoc """
  Security interop: ExOpcua client → open62541 ci_server with
  Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss security policies.

  Also tests certificate parsing of open62541-generated certs and
  token renewal over encrypted channels.

  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.Client.Client
  alias ExOpcua.Protocol.Transport
  alias ExOpcua.Security.Certificate
  alias ExOpcua.Types.{DataValue, NodeId}

  @moduletag :interop

  @docker_image "ex_opcua_interop"

  @current_time_id %NodeId{namespace: 0, type: :numeric, value: 2258}
  @root_id %NodeId{namespace: 0, type: :numeric, value: 84}

  setup_all do
    ensure_docker_image!()

    container_name = "o62541_security_#{:rand.uniform(100_000)}"
    port = 37_840 + :rand.uniform(1000)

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

    # Extract client certs from Docker
    tmp_dir = System.tmp_dir!()
    tmp_cert = Path.join(tmp_dir, "security_client_cert.der")
    tmp_key = Path.join(tmp_dir, "security_client_key.der")
    {_, 0} = System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_cert.der", tmp_cert])
    {_, 0} = System.cmd("docker", ["cp", "#{container_name}:/opt/certs/client_key.der", tmp_key])

    client_cert = File.read!(tmp_cert)
    client_key = File.read!(tmp_key)

    on_exit(fn ->
      System.cmd("docker", ["stop", container_name], stderr_to_stdout: true)
    end)

    %{
      url: url,
      port: port,
      container_name: container_name,
      client_cert: client_cert,
      client_key: client_key
    }
  end

  setup do
    Process.flag(:trap_exit, true)
    :ok
  end

  defp get_server_cert(url, policy_uri) do
    {:ok, client_none} = Client.connect(url, security_policy: :none)
    {:ok, endpoints} = Client.get_endpoints(client_none)
    Client.disconnect(client_none)

    ep =
      Enum.find(endpoints, fn ep ->
        ep.security_policy_uri == policy_uri && ep.security_mode == :sign_and_encrypt
      end)

    if ep, do: ep.server_certificate
  end

  # --- Aes128_Sha256_RsaOaep ---

  describe "Aes128_Sha256_RsaOaep vs open62541" do
    @tag timeout: 30_000
    test "connect, read, browse over Aes128_Sha256_RsaOaep", ctx do
      policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep"
      server_cert = get_server_cert(ctx.url, policy_uri)

      if server_cert == nil do
        IO.puts("No Aes128_Sha256_RsaOaep endpoint on open62541, skipping")
      else
        {:ok, client} =
          Client.connect(ctx.url,
            security_policy: :aes128_sha256_rsaoaep,
            server_certificate: server_cert,
            client_certificate: ctx.client_cert,
            client_private_key: ctx.client_key
          )

        {:ok, [dv]} = Client.read(client, @current_time_id)
        assert dv.status == 0
        assert dv.value.type == :date_time

        {:ok, refs} = Client.browse(client, @root_id)
        assert length(refs) >= 3

        Client.disconnect(client)
      end
    end
  end

  # --- Aes256_Sha256_RsaPss ---

  describe "Aes256_Sha256_RsaPss vs open62541" do
    @tag timeout: 30_000
    test "connect, read, browse over Aes256_Sha256_RsaPss", ctx do
      policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss"
      server_cert = get_server_cert(ctx.url, policy_uri)

      if server_cert == nil do
        IO.puts("No Aes256_Sha256_RsaPss endpoint on open62541, skipping")
      else
        {:ok, client} =
          Client.connect(ctx.url,
            security_policy: :aes256_sha256_rsapss,
            server_certificate: server_cert,
            client_certificate: ctx.client_cert,
            client_private_key: ctx.client_key
          )

        {:ok, [dv]} = Client.read(client, @current_time_id)
        assert dv.status == 0

        {:ok, refs} = Client.browse(client, @root_id)
        assert length(refs) >= 3

        Client.disconnect(client)
      end
    end
  end

  # --- Certificate parsing cross-stack ---

  describe "certificate parsing" do
    @tag timeout: 30_000
    test "parse open62541 server certificate", ctx do
      {:ok, client_none} = Client.connect(ctx.url, security_policy: :none)
      {:ok, endpoints} = Client.get_endpoints(client_none)
      Client.disconnect(client_none)

      # Find any secure endpoint to get the server cert
      secure_ep = Enum.find(endpoints, &(&1.security_mode == :sign_and_encrypt))

      if secure_ep do
        cert = secure_ep.server_certificate
        assert is_binary(cert)

        # Parse the open62541-generated cert
        {:ok, info} = Certificate.parse(cert)
        assert info.subject_common_name != nil
        assert info.public_key != nil
        assert match?({:OTPCertificate, _, _, _}, info.otp_certificate)

        # Thumbprint
        thumbprint = Certificate.thumbprint(cert)
        assert byte_size(thumbprint) == 20

        # Application URI
        {:ok, uri} = Certificate.application_uri(cert)
        assert is_binary(uri)
      end
    end
  end

  # --- Token renewal over encrypted channel ---

  describe "token renewal" do
    @tag timeout: 30_000
    test "token renewal over encrypted channel vs open62541", ctx do
      policy_uri = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
      server_cert = get_server_cert(ctx.url, policy_uri)

      if server_cert == nil do
        IO.puts("No Basic256Sha256 endpoint, skipping token renewal test")
      else
        {:ok, client} =
          Client.connect(ctx.url,
            security_policy: :basic256sha256,
            server_certificate: server_cert,
            client_certificate: ctx.client_cert,
            client_private_key: ctx.client_key,
            token_lifetime: 5_000
          )

        {:ok, [dv1]} = Client.read(client, @current_time_id)
        assert dv1.status == 0

        # Wait past 75% renewal point
        Process.sleep(4_000)

        {:ok, [dv2]} = Client.read(client, @current_time_id)
        assert dv2.status == 0

        # Wait past original lifetime
        Process.sleep(3_000)

        {:ok, [dv3]} = Client.read(client, @current_time_id)
        assert dv3.status == 0

        Client.disconnect(client)
      end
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

defmodule ExOpcua.Interop.Open62541VsServerSecurityTest do
  @moduledoc """
  Security interop: open62541 client → our server with
  Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss.

  Run with: mix test --include interop
  """

  use ExUnit.Case

  alias ExOpcua.AddressSpace
  alias ExOpcua.AddressSpace.Node
  alias ExOpcua.Interop.TestCallbacks
  alias ExOpcua.Server.Listener
  alias ExOpcua.Types.{NodeId, Variant}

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

    as = build_address_space()

    # Extract server certs from Docker
    container_name = "o62541_sec_cert_#{:rand.uniform(100_000)}"

    {_, 0} =
      System.cmd("docker", [
        "run",
        "--rm",
        "-d",
        "--name",
        container_name,
        @docker_image,
        "sleep",
        "30"
      ])

    tmp_dir = System.tmp_dir!()
    cert_path = Path.join(tmp_dir, "sec_server_cert.der")
    key_path = Path.join(tmp_dir, "sec_server_key.der")

    {_, 0} =
      System.cmd("docker", ["cp", "#{container_name}:/opt/certs/elixir_server_cert.der", cert_path])

    {_, 0} =
      System.cmd("docker", ["cp", "#{container_name}:/opt/certs/elixir_server_key.der", key_path])

    System.cmd("docker", ["stop", container_name], stderr_to_stdout: true)

    server_cert = File.read!(cert_path)
    server_key = File.read!(key_path)

    on_exit(fn -> :ok end)

    %{
      address_space: as,
      server_cert: server_cert,
      server_key: server_key,
      tmp_dir: tmp_dir
    }
  end

  defp build_address_space do
    as = AddressSpace.new()

    root_id = %NodeId{namespace: 0, type: :numeric, value: 84}
    objects_id = %NodeId{namespace: 0, type: :numeric, value: 85}
    types_id = %NodeId{namespace: 0, type: :numeric, value: 86}
    hierarchical_refs = %NodeId{namespace: 0, type: :numeric, value: 33}
    has_child = %NodeId{namespace: 0, type: :numeric, value: 34}
    organizes = %NodeId{namespace: 0, type: :numeric, value: 35}
    has_subtype = %NodeId{namespace: 0, type: :numeric, value: 45}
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

    as
  end

  defp start_server(as, server_cert, server_key, policies) do
    server_config = %{
      application_name: "ExOpcua Security InteropTest",
      application_uri: "urn:ex_opcua:interop_server",
      product_uri: "urn:ex_opcua:product",
      endpoint_url: "opc.tcp://127.0.0.1:0",
      security_policies: policies,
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
    {listener, port}
  end

  defp run_interop_client(port, server_cert_tmp, policy_name) do
    {output, _exit_code} =
      System.cmd(
        "docker",
        [
          "run",
          "--rm",
          "--network",
          "host",
          "-v",
          "#{server_cert_tmp}:/tmp/server_cert.der:ro",
          @docker_image,
          "interop_client",
          "opc.tcp://127.0.0.1:#{port}",
          "--encrypted",
          "/opt/certs/client_cert.der",
          "/opt/certs/client_key.der",
          "/tmp/server_cert.der",
          "--policy",
          policy_name,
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

    IO.puts("\n--- encrypted interop_client (#{policy_name}) output ---")
    IO.puts(output)
    IO.puts("--- end ---\n")

    parse_interop_output(output)
  end

  # --- Aes128_Sha256_RsaOaep: open62541 → our server ---

  @tag timeout: 60_000
  test "open62541 client with Aes128_Sha256_RsaOaep connects to our server", ctx do
    {listener, port} =
      start_server(ctx.address_space, ctx.server_cert, ctx.server_key, [:none, :aes128_sha256_rsa_oaep])

    server_cert_tmp = Path.join(ctx.tmp_dir, "mounted_sec_cert.der")
    File.write!(server_cert_tmp, ctx.server_cert)

    results = run_interop_client(port, server_cert_tmp, "Aes128_Sha256_RsaOaep")

    assert results["connect"] == :pass, "encrypted connect failed (Aes128)"
    assert results["browse_root"] == :pass, "browse_root failed"
    assert results["read_variable"] == :pass, "read_variable failed"
    assert results["disconnect"] == :pass, "disconnect failed"

    try do
      Listener.stop(listener)
    catch
      :exit, _ -> :ok
    end
  end

  # --- Aes256_Sha256_RsaPss: open62541 → our server ---

  @tag timeout: 60_000
  test "open62541 client with Aes256_Sha256_RsaPss connects to our server", ctx do
    {listener, port} =
      start_server(ctx.address_space, ctx.server_cert, ctx.server_key, [:none, :aes256_sha256_rsa_pss])

    server_cert_tmp = Path.join(ctx.tmp_dir, "mounted_sec_cert.der")
    File.write!(server_cert_tmp, ctx.server_cert)

    results = run_interop_client(port, server_cert_tmp, "Aes256_Sha256_RsaPss")

    assert results["connect"] == :pass, "encrypted connect failed (Aes256_RsaPss)"
    assert results["browse_root"] == :pass, "browse_root failed"
    assert results["read_variable"] == :pass, "read_variable failed"
    assert results["disconnect"] == :pass, "disconnect failed"

    try do
      Listener.stop(listener)
    catch
      :exit, _ -> :ok
    end
  end

  # --- Helpers ---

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
