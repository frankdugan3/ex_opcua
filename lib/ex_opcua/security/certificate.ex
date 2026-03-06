defmodule ExOpcua.Security.Certificate do
  @moduledoc """
  X.509 certificate generation and parsing for OPC UA.
  Uses Erlang's :public_key module for all crypto operations.

  Generates self-signed Application Instance Certificates per Part 6, Section 6.2.2.
  """

  @doc """
  Generate a self-signed certificate. Supports RSA and ECC keys.

  Options:
  - `:application_uri` (required)
  - `:application_name` (required)
  - `:hostname` (required)
  - `:key_bits` — RSA key bits (default: 2048). Ignored for ECC.
  - `:curve` — ECC named curve (e.g. :secp256r1). When set, generates an ECC cert.
  - `:ip_addresses` — list of IP addresses for SAN
  """
  def generate_self_signed(opts) do
    app_uri = Keyword.fetch!(opts, :application_uri)
    app_name = Keyword.fetch!(opts, :application_name)
    hostname = Keyword.fetch!(opts, :hostname)
    curve = Keyword.get(opts, :curve)

    if curve do
      generate_self_signed_ecc(app_uri, app_name, hostname, curve, opts)
    else
      generate_self_signed_rsa(app_uri, app_name, hostname, opts)
    end
  end

  defp generate_self_signed_rsa(app_uri, app_name, hostname, opts) do
    key_bits = Keyword.get(opts, :key_bits, 2048)
    private_key = :public_key.generate_key({:rsa, key_bits, 65_537})

    serial = :crypto.strong_rand_bytes(16) |> :binary.decode_unsigned()
    not_before = utc_time_now()
    not_after = utc_time_offset(365)
    subject = {:rdnSequence, [[attribute(:commonName, app_name)]]}
    ip_addresses = Keyword.get(opts, :ip_addresses, [])

    san_ext = san_extension(app_uri, hostname, ip_addresses)
    key_usage_ext = key_usage_extension()
    eku_ext = extended_key_usage_extension()

    public_key = extract_public_key(private_key)
    spki = public_key_info(public_key)

    tbs_cert =
      {:OTPTBSCertificate, :v3, serial, {:SignatureAlgorithm, {1, 2, 840, 113_549, 1, 1, 11}, :asn1_NOVALUE}, subject,
       {:Validity, {:utcTime, not_before}, {:utcTime, not_after}}, subject, spki, :asn1_NOVALUE, :asn1_NOVALUE,
       [san_ext, key_usage_ext, eku_ext]}

    cert_der = :public_key.pkix_sign(tbs_cert, private_key)
    key_der = :public_key.der_encode(:RSAPrivateKey, private_key)

    {:ok, cert_der, key_der}
  end

  defp generate_self_signed_ecc(app_uri, app_name, hostname, curve, opts) do
    private_key = :public_key.generate_key({:namedCurve, curve})

    serial = :crypto.strong_rand_bytes(16) |> :binary.decode_unsigned()
    not_before = utc_time_now()
    not_after = utc_time_offset(365)
    subject = {:rdnSequence, [[attribute(:commonName, app_name)]]}
    ip_addresses = Keyword.get(opts, :ip_addresses, [])

    san_ext = san_extension(app_uri, hostname, ip_addresses)
    key_usage_ext = ecc_key_usage_extension()
    eku_ext = extended_key_usage_extension()

    spki = ecc_public_key_info(private_key)
    sig_algo = ecc_signature_algorithm(curve)

    tbs_cert =
      {:OTPTBSCertificate, :v3, serial, sig_algo, subject, {:Validity, {:utcTime, not_before}, {:utcTime, not_after}},
       subject, spki, :asn1_NOVALUE, :asn1_NOVALUE, [san_ext, key_usage_ext, eku_ext]}

    cert_der = :public_key.pkix_sign(tbs_cert, private_key)
    key_der = :public_key.der_encode(:ECPrivateKey, private_key)

    {:ok, cert_der, key_der}
  end

  def thumbprint(cert_der) when is_binary(cert_der) do
    :crypto.hash(:sha, cert_der)
  end

  def parse(cert_der) when is_binary(cert_der) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
    {:OTPCertificate, tbs, _, _} = otp_cert
    {:OTPTBSCertificate, _, _, _, _, _, subject, spki, _, _, _} = tbs

    cn = extract_common_name(subject)
    public_key = extract_spki_key(spki)

    {:ok, %{subject_common_name: cn, public_key: public_key, otp_certificate: otp_cert}}
  end

  @doc """
  Parse a DER-encoded private key. Supports RSA and EC keys.
  Returns `{:ok, %{private_key: key, key_length_bits: bits, key_type: :rsa | :ecc}}`.
  """
  def parse_private_key(key_der) when is_binary(key_der) do
    key = :public_key.der_decode(:RSAPrivateKey, key_der)
    {:RSAPrivateKey, _, modulus, _, _, _, _, _, _, _, _} = key
    bit_size = byte_size(:binary.encode_unsigned(modulus)) * 8
    {:ok, %{private_key: key, key_length_bits: bit_size, key_type: :rsa}}
  rescue
    _ ->
      key = :public_key.der_decode(:ECPrivateKey, key_der)
      {:namedCurve, curve_oid} = elem(key, 3)
      curve = :pubkey_cert_records.namedCurves(curve_oid)
      coord_bits = ec_curve_coord_bits(curve)
      {:ok, %{private_key: key, key_length_bits: coord_bits, key_type: :ecc, curve: curve}}
  end

  @doc """
  Validate a certificate chain. Checks:
  - Certificate is not expired (validity period)
  - Signature is valid (self-signed or signed by a trusted CA)
  - Certificate is in the trust list or signed by a trusted CA
  - Certificate serial is not on any provided CRL (Part 4, §7.5)

  Options:
  - `:trusted_certs` — list of trusted DER-encoded certificates
  - `:allow_expired` — skip expiry check (default: false)
  - `:crls` — list of DER-encoded CRLs to check against (default: [])
  """
  def validate(cert_der, opts \\ []) when is_binary(cert_der) do
    trusted_certs = Keyword.get(opts, :trusted_certs, [])
    allow_expired = Keyword.get(opts, :allow_expired, false)
    crls = Keyword.get(opts, :crls, [])

    with :ok <- validate_expiry(cert_der, allow_expired),
         :ok <- validate_trust(cert_der, trusted_certs) do
      validate_crls(cert_der, crls)
    end
  end

  @doc """
  Extract the Application URI from a certificate's SubjectAlternativeName extension.
  Returns `{:ok, uri}` or `{:error, :no_application_uri}`.
  """
  def application_uri(cert_der) when is_binary(cert_der) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
    {:OTPCertificate, tbs, _, _} = otp_cert
    {:OTPTBSCertificate, _, _, _, _, _, _, _, _, _, extensions} = tbs

    case find_san_uri(extensions) do
      nil -> {:error, :no_application_uri}
      uri -> {:ok, uri}
    end
  end

  @doc """
  Check if a certificate's Application URI matches the expected URI.
  """
  def verify_application_uri(cert_der, expected_uri) when is_binary(cert_der) do
    case application_uri(cert_der) do
      {:ok, ^expected_uri} ->
        :ok

      {:ok, actual} ->
        {:error, {:application_uri_mismatch, expected: expected_uri, actual: actual}}

      {:error, _} = err ->
        err
    end
  end

  @doc """
  Validate that a certificate's SAN contains the given hostname or IP address.
  Per Part 6, §6.2.2: endpoint hostname must match a SAN DNS or IP entry.
  """
  def validate_hostname(cert_der, hostname) when is_binary(cert_der) and is_binary(hostname) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
    {:OTPCertificate, tbs, _, _} = otp_cert
    {:OTPTBSCertificate, _, _, _, _, _, _, _, _, _, extensions} = tbs

    san_entries = extract_san_entries(extensions)

    hostname_cl = to_charlist(hostname)

    matched =
      Enum.any?(san_entries, fn
        {:dNSName, dns} -> dns == hostname_cl
        {:iPAddress, ip} -> to_string(ip) == hostname
        _ -> false
      end)

    if matched, do: :ok, else: {:error, :hostname_mismatch}
  end

  defp extract_san_entries(extensions) when is_list(extensions) do
    Enum.flat_map(extensions, fn
      {:Extension, {2, 5, 29, 17}, _critical, san_values} when is_list(san_values) ->
        san_values

      _ ->
        []
    end)
  end

  defp extract_san_entries(_), do: []

  # --- Private helpers ---

  defp validate_expiry(_cert_der, true), do: :ok

  defp validate_expiry(cert_der, false) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
    {:OTPCertificate, tbs, _, _} = otp_cert
    {:OTPTBSCertificate, _, _, _, _, validity, _, _, _, _, _} = tbs
    {:Validity, {:utcTime, not_before}, {:utcTime, not_after}} = validity

    now = utc_time_now()

    cond do
      now < not_before -> {:error, :certificate_not_yet_valid}
      now > not_after -> {:error, :certificate_expired}
      true -> :ok
    end
  end

  defp validate_crls(_cert_der, []), do: :ok

  defp validate_crls(cert_der, crls) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)
    {:OTPCertificate, tbs, _, _} = otp_cert
    {:OTPTBSCertificate, _, serial, _, _, _, _, _, _, _, _} = tbs

    revoked =
      Enum.any?(crls, fn crl_der ->
        revoked_serials = extract_revoked_serials(crl_der)
        serial in revoked_serials
      end)

    if revoked, do: {:error, :certificate_revoked}, else: :ok
  end

  defp extract_revoked_serials(crl_der) when is_binary(crl_der) do
    {:CertificateList, {:TBSCertList, _, _, _, _, _, revoked_certs, _}, _, _} =
      :public_key.der_decode(:CertificateList, crl_der)

    case revoked_certs do
      :asn1_NOVALUE ->
        []

      entries when is_list(entries) ->
        Enum.map(entries, fn {:TBSCertList_revokedCertificates_SEQOF, serial, _, _} ->
          serial
        end)
    end
  end

  @doc """
  Build a test CRL (Certificate Revocation List) in DER format.
  Used for testing CRL validation. Serial number checking only (no signature verification).
  """
  def build_test_crl(issuer_cert_der, revoked_serial) when is_binary(issuer_cert_der) do
    # Extract the issuer name DER from the certificate's subject field
    cert = :public_key.der_decode(:Certificate, issuer_cert_der)
    {:Certificate, tbs_cert, _, _} = cert
    {:TBSCertificate, _, _, sig_algo, issuer_name, _, _, _, _, _, _} = tbs_cert

    now = utc_time_now()

    revoked_entry =
      {:TBSCertList_revokedCertificates_SEQOF, revoked_serial, {:utcTime, now}, :asn1_NOVALUE}

    tbs_crl =
      {:TBSCertList, :v2, sig_algo, issuer_name, {:utcTime, now}, :asn1_NOVALUE, [revoked_entry], :asn1_NOVALUE}

    # Dummy signature (test CRL — we only check serial number presence, not CRL signature)
    signature = :crypto.strong_rand_bytes(256)

    crl = {:CertificateList, tbs_crl, sig_algo, signature}

    :public_key.der_encode(:CertificateList, crl)
  end

  defp validate_trust(cert_der, trusted_certs) do
    # Check if cert is directly trusted
    if cert_der in trusted_certs do
      :ok
    else
      # Check if cert is self-signed and valid
      case validate_self_signed(cert_der) do
        :ok ->
          # Self-signed but not in trust list
          {:error, :untrusted_certificate}

        {:error, :not_self_signed} ->
          # Try to validate against trusted CA certs
          validate_against_cas(cert_der, trusted_certs)
      end
    end
  end

  defp validate_self_signed(cert_der) do
    otp_cert = :public_key.pkix_decode_cert(cert_der, :otp)

    case :public_key.pkix_is_self_signed(otp_cert) do
      true -> :ok
      false -> {:error, :not_self_signed}
    end
  end

  defp validate_against_cas(_cert_der, []), do: {:error, :untrusted_certificate}

  defp validate_against_cas(cert_der, trusted_certs) do
    result =
      Enum.any?(trusted_certs, fn ca_der ->
        ca_otp = :public_key.pkix_decode_cert(ca_der, :otp)
        {:OTPCertificate, ca_tbs, _, _} = ca_otp
        {:OTPTBSCertificate, _, _, _, _, _, _, ca_spki, _, _, _} = ca_tbs
        ca_key = extract_spki_key(ca_spki)

        try do
          :public_key.pkix_verify(cert_der, ca_key)
        rescue
          _ -> false
        end
      end)

    if result, do: :ok, else: {:error, :untrusted_certificate}
  end

  defp find_san_uri(extensions) when is_list(extensions) do
    Enum.find_value(extensions, fn
      {:Extension, {2, 5, 29, 17}, _critical, san_values} when is_list(san_values) ->
        Enum.find_value(san_values, fn
          {:uniformResourceIdentifier, uri} -> to_string(uri)
          _ -> nil
        end)

      _ ->
        nil
    end)
  end

  defp find_san_uri(_), do: nil

  defp extract_public_key({:RSAPrivateKey, _, modulus, public_exp, _, _, _, _, _, _, _}) do
    {:RSAPublicKey, modulus, public_exp}
  end

  defp public_key_info(public_key) do
    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 113_549, 1, 1, 1}, :asn1_NOVALUE},
     {:RSAPublicKey, elem(public_key, 1), elem(public_key, 2)}}
  end

  defp ecc_public_key_info(ec_key) when elem(ec_key, 0) == :ECPrivateKey do
    {:namedCurve, curve_oid} = elem(ec_key, 3)
    pub_point = elem(ec_key, 4)

    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 10_045, 2, 1}, {:namedCurve, curve_oid}},
     {:ECPoint, pub_point}}
  end

  defp ecc_signature_algorithm(curve) when curve in [:secp256r1, :brainpoolP256r1] do
    # ecdsa-with-SHA256: 1.2.840.10045.4.3.2
    {:SignatureAlgorithm, {1, 2, 840, 10_045, 4, 3, 2}, :asn1_NOVALUE}
  end

  defp ecc_signature_algorithm(curve) when curve in [:secp384r1, :brainpoolP384r1] do
    # ecdsa-with-SHA384: 1.2.840.10045.4.3.3
    {:SignatureAlgorithm, {1, 2, 840, 10_045, 4, 3, 3}, :asn1_NOVALUE}
  end

  defp ecc_key_usage_extension do
    # For ECC: digitalSignature, nonRepudiation, keyAgreement
    {:Extension, {2, 5, 29, 15}, true, [:digitalSignature, :nonRepudiation, :keyAgreement]}
  end

  defp ec_curve_coord_bits(curve) when curve in [:secp256r1, :brainpoolP256r1], do: 256
  defp ec_curve_coord_bits(curve) when curve in [:secp384r1, :brainpoolP384r1], do: 384
  defp ec_curve_coord_bits(_), do: 256

  defp extract_common_name({:rdnSequence, rdn_list}) do
    Enum.find_value(rdn_list, fn attrs ->
      Enum.find_value(attrs, fn
        {:AttributeTypeAndValue, {2, 5, 4, 3}, value} ->
          extract_string_value(value)

        _ ->
          nil
      end)
    end)
  end

  defp extract_string_value(value) when is_binary(value), do: value
  defp extract_string_value({:utf8String, value}), do: to_string(value)
  defp extract_string_value({:printableString, value}), do: to_string(value)
  defp extract_string_value(value) when is_list(value), do: to_string(value)
  defp extract_string_value(_), do: nil

  defp extract_spki_key(
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, {1, 2, 840, 10_045, 2, 1}, params}, {:ECPoint, point}}
       ) do
    {{:ECPoint, point}, params}
  end

  defp extract_spki_key({:OTPSubjectPublicKeyInfo, _, key}), do: key

  defp attribute(:commonName, value) do
    {:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, value}}
  end

  defp san_extension(app_uri, hostname, ip_addresses) do
    # SubjectAlternativeName OID: 2.5.29.17
    # OTPTBSCertificate expects decoded (non-DER) extension values
    san_value =
      [
        {:uniformResourceIdentifier, to_charlist(app_uri)},
        {:dNSName, to_charlist(hostname)}
      ] ++
        Enum.map(ip_addresses, fn ip ->
          {:ok, addr} = :inet.parse_address(to_charlist(ip))
          {:iPAddress, :inet.ntoa(addr)}
        end)

    {:Extension, {2, 5, 29, 17}, false, san_value}
  end

  defp key_usage_extension do
    # KeyUsage OID: 2.5.29.15
    # digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment
    {:Extension, {2, 5, 29, 15}, true, [:digitalSignature, :nonRepudiation, :keyEncipherment, :dataEncipherment]}
  end

  defp extended_key_usage_extension do
    # ExtendedKeyUsage OID: 2.5.29.37
    # serverAuth: 1.3.6.1.5.5.7.3.1, clientAuth: 1.3.6.1.5.5.7.3.2
    {:Extension, {2, 5, 29, 37}, false,
     [
       {1, 3, 6, 1, 5, 5, 7, 3, 1},
       {1, 3, 6, 1, 5, 5, 7, 3, 2}
     ]}
  end

  defp utc_time_now do
    {{y, m, d}, {h, min, s}} = :calendar.universal_time()
    format_utc_time(y, m, d, h, min, s)
  end

  defp utc_time_offset(days) do
    now_secs = :calendar.datetime_to_gregorian_seconds(:calendar.universal_time())
    future = :calendar.gregorian_seconds_to_datetime(now_secs + days * 86_400)
    {{y, m, d}, {h, min, s}} = future
    format_utc_time(y, m, d, h, min, s)
  end

  defp format_utc_time(y, m, d, h, min, s) do
    y2 = rem(y, 100)

    :io_lib.format(~c"~2..0B~2..0B~2..0B~2..0B~2..0B~2..0BZ", [y2, m, d, h, min, s])
    |> IO.iodata_to_binary()
    |> to_charlist()
  end
end
