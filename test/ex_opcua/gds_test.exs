defmodule ExOpcua.GDSTest do
  use ExUnit.Case, async: true

  alias ExOpcua.GDS.{CertificateManager, TrustList}

  describe "CertificateManager" do
    test "creates manager with self-signed cert" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test"
        )

      assert mgr.application_uri == "urn:test:server"
      assert is_binary(mgr.certificate)
      assert is_binary(mgr.private_key)
    end

    test "generates CSR" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test"
        )

      {:ok, csr} = CertificateManager.generate_csr(mgr)
      assert is_binary(csr)
    end

    test "applies certificate from CA" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test"
        )

      # Simulate receiving a signed certificate (just use the self-signed for test)
      new_cert = mgr.certificate
      {:ok, mgr} = CertificateManager.apply_certificate(mgr, new_cert)
      assert mgr.certificate == new_cert
    end

    test "validates certificate" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test"
        )

      # Self-signed cert should be valid
      assert :ok = CertificateManager.validate(mgr, mgr.certificate)
    end

    test "C10: certificate is valid X.509 DER (Part 12, §7.3)" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test",
          hostname: "localhost"
        )

      # The certificate must be parseable as a standard X.509 DER certificate
      assert is_binary(mgr.certificate)
      otp_cert = :public_key.pkix_decode_cert(mgr.certificate, :otp)
      assert {:OTPCertificate, _, _, _} = otp_cert
    end

    test "C10: private key is valid RSA DER" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test",
          hostname: "localhost"
        )

      # Private key must be valid RSA DER
      key = :public_key.der_decode(:RSAPrivateKey, mgr.private_key)
      assert {:RSAPrivateKey, _, _, _, _, _, _, _, _, _, _} = key
    end

    test "rejects tampered certificate" do
      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:server",
          subject: "/CN=TestServer/O=Test"
        )

      tampered = mgr.certificate <> <<0xFF>>
      assert {:error, _} = CertificateManager.validate(mgr, tampered)
    end
  end

  describe "TrustList" do
    test "creates empty trust list" do
      tl = TrustList.new()
      assert TrustList.trusted_count(tl) == 0
      assert TrustList.issuer_count(tl) == 0
    end

    test "adds and removes trusted certificate" do
      tl = TrustList.new()

      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:peer",
          subject: "/CN=Peer"
        )

      thumbprint = TrustList.thumbprint(mgr.certificate)

      tl = TrustList.add_trusted(tl, mgr.certificate)
      assert TrustList.trusted_count(tl) == 1
      assert TrustList.trusted?(tl, mgr.certificate)

      tl = TrustList.remove_trusted(tl, thumbprint)
      assert TrustList.trusted_count(tl) == 0
      refute TrustList.trusted?(tl, mgr.certificate)
    end

    test "adds issuer certificate" do
      tl = TrustList.new()

      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:ca",
          subject: "/CN=TestCA"
        )

      tl = TrustList.add_issuer(tl, mgr.certificate)
      assert TrustList.issuer_count(tl) == 1
    end

    test "adds and checks CRL" do
      tl = TrustList.new()

      # Simulate a CRL (just a binary blob for now)
      crl = :crypto.strong_rand_bytes(64)
      tl = TrustList.add_crl(tl, crl)
      assert length(TrustList.crls(tl)) == 1
    end

    test "checks trust for known certificate" do
      tl = TrustList.new()

      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:peer",
          subject: "/CN=Peer"
        )

      tl = TrustList.add_trusted(tl, mgr.certificate)
      assert TrustList.trusted?(tl, mgr.certificate)
    end

    test "rejects unknown certificate" do
      tl = TrustList.new()

      {:ok, mgr} =
        CertificateManager.new(
          application_uri: "urn:test:unknown",
          subject: "/CN=Unknown"
        )

      refute TrustList.trusted?(tl, mgr.certificate)
    end
  end
end
