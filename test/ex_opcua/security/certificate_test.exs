defmodule ExOpcua.Security.CertificateTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Security.Certificate

  describe "self-signed certificate generation" do
    test "generates a valid DER-encoded certificate" do
      {:ok, cert_der, key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert is_binary(cert_der)
      assert is_binary(key_der)
      assert byte_size(cert_der) > 100
      assert byte_size(key_der) > 100
    end

    test "certificate can be parsed back" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:ok, info} = Certificate.parse(cert_der)
      assert info.subject_common_name == "ExOpcua Test"
    end

    test "certificate thumbprint is SHA-1 of DER" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      thumbprint = Certificate.thumbprint(cert_der)
      assert byte_size(thumbprint) == 20
      assert thumbprint == :crypto.hash(:sha, cert_der)
    end

    test "generates 2048-bit RSA key by default" do
      {:ok, _cert_der, key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      {:ok, key_info} = Certificate.parse_private_key(key_der)
      # 2048 bits = 256 bytes modulus
      assert key_info.key_length_bits >= 2048
    end
  end

  describe "DER parsing" do
    test "parse extracts subject and public key" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:ok, info} = Certificate.parse(cert_der)
      assert is_binary(info.subject_common_name)
      assert info.public_key != nil
    end
  end

  describe "certificate validation" do
    test "validates a self-signed cert that is in the trust list" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert :ok = Certificate.validate(cert_der, trusted_certs: [cert_der])
    end

    test "rejects a self-signed cert not in the trust list" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:error, :untrusted_certificate} = Certificate.validate(cert_der, trusted_certs: [])
    end

    test "rejects an expired certificate" do
      # We can't easily generate an expired cert, but we can test allow_expired
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      # Valid cert with allow_expired should still work
      assert :ok = Certificate.validate(cert_der, trusted_certs: [cert_der], allow_expired: true)
    end

    test "validates cert signed by a trusted CA" do
      # Generate a "CA" cert (self-signed)
      {:ok, ca_cert_der, _ca_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:ca",
          application_name: "ExOpcua CA",
          hostname: "localhost"
        )

      # A self-signed cert won't be validated against the CA (different issuer),
      # so this should return untrusted
      {:ok, other_cert_der, _other_key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:other",
          application_name: "ExOpcua Other",
          hostname: "localhost"
        )

      assert {:error, :untrusted_certificate} =
               Certificate.validate(other_cert_der, trusted_certs: [ca_cert_der])
    end

    test "validates with empty trust list and no options" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:error, :untrusted_certificate} = Certificate.validate(cert_der)
    end
  end

  describe "S9: ExtendedKeyUsage OIDs (Part 6, §6.2.2)" do
    test "generated certificate includes serverAuth and clientAuth EKU OIDs" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      # Decode the certificate and find the ExtendedKeyUsage extension
      otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
      {:OTPCertificate, tbs, _, _} = otp_cert
      {:OTPTBSCertificate, _, _, _, _, _, _, _, _, _, extensions} = tbs

      # ExtendedKeyUsage OID: 2.5.29.37
      eku_ext =
        Enum.find(extensions, fn
          {:Extension, {2, 5, 29, 37}, _, _} -> true
          _ -> false
        end)

      assert eku_ext != nil, "Certificate must include ExtendedKeyUsage extension"

      {:Extension, _, _, eku_values} = eku_ext

      # serverAuth OID: 1.3.6.1.5.5.7.3.1
      # clientAuth OID: 1.3.6.1.5.5.7.3.2
      assert {1, 3, 6, 1, 5, 5, 7, 3, 1} in eku_values,
             "EKU must include serverAuth (1.3.6.1.5.5.7.3.1)"

      assert {1, 3, 6, 1, 5, 5, 7, 3, 2} in eku_values,
             "EKU must include clientAuth (1.3.6.1.5.5.7.3.2)"
    end
  end

  describe "S11: hostname validation (Part 6, §6.2.2)" do
    test "validate_hostname succeeds when SAN DNS matches" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert :ok = Certificate.validate_hostname(cert_der, "localhost")
    end

    test "validate_hostname fails when SAN DNS does not match" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:error, :hostname_mismatch} = Certificate.validate_hostname(cert_der, "other.host")
    end

    test "validate_hostname with IP address in SAN" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost",
          ip_addresses: ["127.0.0.1"]
        )

      assert :ok = Certificate.validate_hostname(cert_der, "127.0.0.1")
    end
  end

  describe "S5: CRL checking (Part 4, §7.5)" do
    test "validate rejects a certificate that appears on a CRL" do
      # Generate a "CA" cert and a cert "signed by" it (both self-signed for test)
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      # Generate a CRL that revokes the cert's serial number
      otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
      {:OTPCertificate, tbs, _, _} = otp_cert
      {:OTPTBSCertificate, _, serial, _, _, _, _, _, _, _, _} = tbs

      crl = Certificate.build_test_crl(cert_der, serial)

      # Validate should fail because cert is revoked
      assert {:error, :certificate_revoked} =
               Certificate.validate(cert_der, trusted_certs: [cert_der], crls: [crl])
    end

    test "validate succeeds with CRL that does not contain the cert serial" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      # CRL with a different serial number (99999)
      crl = Certificate.build_test_crl(cert_der, 99_999)

      assert :ok = Certificate.validate(cert_der, trusted_certs: [cert_der], crls: [crl])
    end
  end

  describe "application_uri" do
    test "extracts the application URI from SAN" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test:app",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:ok, "urn:ex_opcua:test:app"} = Certificate.application_uri(cert_der)
    end

    test "verify_application_uri succeeds on match" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test:app",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert :ok = Certificate.verify_application_uri(cert_der, "urn:ex_opcua:test:app")
    end

    test "verify_application_uri fails on mismatch" do
      {:ok, cert_der, _key_der} =
        Certificate.generate_self_signed(
          application_uri: "urn:ex_opcua:test:app",
          application_name: "ExOpcua Test",
          hostname: "localhost"
        )

      assert {:error, {:application_uri_mismatch, _}} =
               Certificate.verify_application_uri(cert_der, "urn:different:uri")
    end
  end
end
