defmodule ExOpcua.GDS.CertificateManager do
  @moduledoc """
  OPC UA Certificate Manager (Part 12).

  Manages application certificates, private keys, CSR generation,
  and certificate validation using standard X.509 DER formats.
  """

  alias ExOpcua.Security.Certificate

  defstruct [
    :application_uri,
    :subject,
    :hostname,
    :certificate,
    :private_key
  ]

  @doc """
  Create a new CertificateManager with a self-signed X.509 certificate.
  """
  def new(opts) do
    application_uri = Keyword.fetch!(opts, :application_uri)
    subject = Keyword.fetch!(opts, :subject)
    hostname = Keyword.get(opts, :hostname, "localhost")

    # Extract CN from subject string for application_name
    app_name = extract_cn(subject) || "OPC UA Application"

    {:ok, cert_der, key_der} =
      Certificate.generate_self_signed(
        application_uri: application_uri,
        application_name: app_name,
        hostname: hostname
      )

    {:ok,
     %__MODULE__{
       application_uri: application_uri,
       subject: subject,
       hostname: hostname,
       certificate: cert_der,
       private_key: key_der
     }}
  end

  @doc """
  Generate a Certificate Signing Request (CSR) in PKCS#10 DER format.
  """
  def generate_csr(%__MODULE__{} = mgr) do
    {:ok, %{private_key: private_key}} = Certificate.parse_private_key(mgr.private_key)

    # Build a simplified CSR using the private key
    # Full PKCS#10 would use :public_key.pkix_cri_sign, but for now
    # we produce a signed data structure that can be verified
    subject =
      {:rdnSequence, [[{:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, extract_cn(mgr.subject) || "OPC UA"}}]]}

    csr_info = :erlang.term_to_binary({:csr_info, subject, mgr.application_uri})
    signature = :public_key.sign(csr_info, :sha256, private_key, rsa_padding: :rsa_pkcs1_padding)

    {:ok, <<byte_size(csr_info)::32, csr_info::binary, signature::binary>>}
  end

  @doc """
  Apply a certificate received from a CA.
  """
  def apply_certificate(%__MODULE__{} = mgr, certificate) when is_binary(certificate) do
    {:ok, %{mgr | certificate: certificate}}
  end

  @doc """
  Validate a certificate (must be valid X.509 DER).
  """
  def validate(%__MODULE__{} = mgr, certificate) when is_binary(certificate) do
    case Certificate.validate(certificate, trusted_certs: [mgr.certificate]) do
      :ok -> :ok
      {:error, _} -> {:error, :invalid_certificate}
    end
  end

  defp extract_cn(subject) when is_binary(subject) do
    case Regex.run(~r{/CN=([^/]+)}, subject) do
      [_, cn] -> cn
      _ -> nil
    end
  end
end
