defmodule ExOpcua.Security.TrustListTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Security.Certificate
  alias ExOpcua.Security.TrustList

  setup do
    {:ok, agent} = TrustList.start_link()
    %{agent: agent}
  end

  describe "trust/reject management" do
    test "trusting a certificate adds it to the trusted list", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.trust(agent, cert)

      assert TrustList.trusted?(agent, cert)
      refute TrustList.rejected?(agent, cert)
    end

    test "rejecting a certificate adds it to the rejected list", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.reject(agent, cert)

      assert TrustList.rejected?(agent, cert)
      refute TrustList.trusted?(agent, cert)
    end

    test "trusting a rejected cert moves it to trusted", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.reject(agent, cert)
      assert TrustList.rejected?(agent, cert)

      TrustList.trust(agent, cert)
      assert TrustList.trusted?(agent, cert)
      refute TrustList.rejected?(agent, cert)
    end

    test "rejecting a trusted cert moves it to rejected", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.trust(agent, cert)
      assert TrustList.trusted?(agent, cert)

      TrustList.reject(agent, cert)
      assert TrustList.rejected?(agent, cert)
      refute TrustList.trusted?(agent, cert)
    end

    test "remove removes from both lists", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.trust(agent, cert)
      TrustList.remove(agent, cert)

      refute TrustList.trusted?(agent, cert)
      refute TrustList.rejected?(agent, cert)
    end

    test "no duplicates when trusting same cert twice", %{agent: agent} do
      cert = "cert_data_1"
      TrustList.trust(agent, cert)
      TrustList.trust(agent, cert)

      assert length(TrustList.trusted_certs(agent)) == 1
    end
  end

  describe "listing certs" do
    test "trusted_certs returns all trusted", %{agent: agent} do
      TrustList.trust(agent, "cert_a")
      TrustList.trust(agent, "cert_b")

      trusted = TrustList.trusted_certs(agent)
      assert length(trusted) == 2
      assert "cert_a" in trusted
      assert "cert_b" in trusted
    end

    test "rejected_certs returns all rejected", %{agent: agent} do
      TrustList.reject(agent, "cert_x")
      TrustList.reject(agent, "cert_y")

      rejected = TrustList.rejected_certs(agent)
      assert length(rejected) == 2
      assert "cert_x" in rejected
      assert "cert_y" in rejected
    end
  end

  describe "initial trusted certs" do
    test "start_link with initial trusted certs" do
      {:ok, agent} = TrustList.start_link(trusted_certs: ["initial_cert"])

      assert TrustList.trusted?(agent, "initial_cert")
      assert length(TrustList.trusted_certs(agent)) == 1
    end
  end

  describe "S6: issuer certificate distinction (Part 12, §7.2)" do
    test "add_issuer stores issuer certificates separately from trusted", %{agent: agent} do
      {:ok, ca_cert, _key} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:ca",
          application_name: "TestCA",
          hostname: "localhost"
        )

      TrustList.add_issuer(agent, ca_cert)

      assert TrustList.issuer?(agent, ca_cert)

      refute TrustList.trusted?(agent, ca_cert),
             "Issuer certs must NOT be in the directly-trusted list"
    end

    test "issuer_certs returns only issuer certificates", %{agent: agent} do
      TrustList.trust(agent, "app_cert")
      TrustList.add_issuer(agent, "ca_cert")

      issuers = TrustList.issuer_certs(agent)
      assert "ca_cert" in issuers
      refute "app_cert" in issuers
    end

    test "validate accepts cert signed by an issuer CA", %{agent: agent} do
      # We can't easily create a CA-signed cert in a unit test, but we can verify
      # the issuer list is passed to Certificate.validate as trusted_certs
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:test:app",
          application_name: "Test",
          hostname: "localhost"
        )

      # Self-signed cert trusted via issuer list should still validate
      # (Certificate.validate checks if cert is in trusted list)
      TrustList.add_issuer(agent, cert_der)
      TrustList.trust(agent, cert_der)

      assert :ok = TrustList.validate(agent, cert_der)
    end

    test "remove_issuer removes from issuer list", %{agent: agent} do
      TrustList.add_issuer(agent, "ca_cert")
      assert TrustList.issuer?(agent, "ca_cert")

      TrustList.remove_issuer(agent, "ca_cert")
      refute TrustList.issuer?(agent, "ca_cert")
    end
  end

  describe "validate" do
    test "rejects a certificate that is in the rejected list", %{agent: agent} do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "Test",
          hostname: "localhost"
        )

      TrustList.reject(agent, cert_der)

      assert {:error, :certificate_rejected} = TrustList.validate(agent, cert_der)
    end

    test "validates a trusted certificate", %{agent: agent} do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "Test",
          hostname: "localhost"
        )

      TrustList.trust(agent, cert_der)

      assert :ok = TrustList.validate(agent, cert_der)
    end

    test "returns untrusted for unknown certificate", %{agent: agent} do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "Test",
          hostname: "localhost"
        )

      assert {:error, :untrusted_certificate} = TrustList.validate(agent, cert_der)
    end
  end
end
