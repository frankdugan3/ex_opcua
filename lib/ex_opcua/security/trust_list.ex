defmodule ExOpcua.Security.TrustList do
  @moduledoc """
  Trust list management for OPC UA certificate validation.

  Maintains a list of trusted certificates and rejected certificates.
  Certificates can be added/removed at runtime. Backed by an Agent
  for thread-safe access.
  """

  use Agent

  alias ExOpcua.Security.Certificate

  defstruct trusted: [], rejected: [], issuers: [], crls: []

  def start_link(opts \\ []) do
    initial = Keyword.get(opts, :trusted_certs, [])
    Agent.start_link(fn -> %__MODULE__{trusted: initial} end, name: Keyword.get(opts, :name))
  end

  @doc "Add a DER-encoded certificate to the trusted list."
  def trust(agent, cert_der) when is_binary(cert_der) do
    Agent.update(agent, fn state ->
      %{
        state
        | trusted: Enum.uniq([cert_der | state.trusted]),
          rejected: List.delete(state.rejected, cert_der)
      }
    end)
  end

  @doc "Add a DER-encoded certificate to the rejected list."
  def reject(agent, cert_der) when is_binary(cert_der) do
    Agent.update(agent, fn state ->
      %{
        state
        | rejected: Enum.uniq([cert_der | state.rejected]),
          trusted: List.delete(state.trusted, cert_der)
      }
    end)
  end

  @doc "Remove a certificate from both trusted and rejected lists."
  def remove(agent, cert_der) when is_binary(cert_der) do
    Agent.update(agent, fn state ->
      %{
        state
        | trusted: List.delete(state.trusted, cert_der),
          rejected: List.delete(state.rejected, cert_der)
      }
    end)
  end

  @doc "Check if a certificate is trusted."
  def trusted?(agent, cert_der) when is_binary(cert_der) do
    Agent.get(agent, fn state -> cert_der in state.trusted end)
  end

  @doc "Check if a certificate is rejected."
  def rejected?(agent, cert_der) when is_binary(cert_der) do
    Agent.get(agent, fn state -> cert_der in state.rejected end)
  end

  @doc "Add a DER-encoded issuer (CA) certificate to the issuer list."
  def add_issuer(agent, cert_der) when is_binary(cert_der) do
    Agent.update(agent, fn state ->
      %{state | issuers: Enum.uniq([cert_der | state.issuers])}
    end)
  end

  @doc "Remove a certificate from the issuer list."
  def remove_issuer(agent, cert_der) when is_binary(cert_der) do
    Agent.update(agent, fn state ->
      %{state | issuers: List.delete(state.issuers, cert_der)}
    end)
  end

  @doc "Check if a certificate is in the issuer list."
  def issuer?(agent, cert_der) when is_binary(cert_der) do
    Agent.get(agent, fn state -> cert_der in state.issuers end)
  end

  @doc "Get all issuer certificates."
  def issuer_certs(agent) do
    Agent.get(agent, fn state -> state.issuers end)
  end

  @doc "Get all trusted certificates."
  def trusted_certs(agent) do
    Agent.get(agent, fn state -> state.trusted end)
  end

  @doc "Get all rejected certificates."
  def rejected_certs(agent) do
    Agent.get(agent, fn state -> state.rejected end)
  end

  @doc "Add a DER-encoded CRL to the revocation list."
  def add_crl(agent, crl_der) when is_binary(crl_der) do
    Agent.update(agent, fn state ->
      %{state | crls: Enum.uniq([crl_der | state.crls])}
    end)
  end

  @doc "Remove a CRL from the list."
  def remove_crl(agent, crl_der) when is_binary(crl_der) do
    Agent.update(agent, fn state ->
      %{state | crls: List.delete(state.crls, crl_der)}
    end)
  end

  @doc "Get all CRLs."
  def crls(agent) do
    Agent.get(agent, fn state -> state.crls end)
  end

  @doc """
  Validate a certificate against this trust list.
  Uses Certificate.validate/2 with the trusted certs and CRLs.
  """
  def validate(agent, cert_der) when is_binary(cert_der) do
    if rejected?(agent, cert_der) do
      {:error, :certificate_rejected}
    else
      trusted = trusted_certs(agent)
      issuers = issuer_certs(agent)
      crl_list = crls(agent)
      Certificate.validate(cert_der, trusted_certs: trusted ++ issuers, crls: crl_list)
    end
  end
end
