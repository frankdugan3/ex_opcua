defmodule ExOpcua.GDS.TrustList do
  @moduledoc """
  OPC UA Trust List management (Part 12).

  Manages trusted certificates, issuer certificates, and CRLs.
  """

  defstruct trusted: %{},
            issuers: %{},
            crls: []

  @doc "Create a new empty trust list."
  def new, do: %__MODULE__{}

  @doc "Number of trusted certificates."
  def trusted_count(%__MODULE__{trusted: t}), do: map_size(t)

  @doc "Number of issuer certificates."
  def issuer_count(%__MODULE__{issuers: i}), do: map_size(i)

  @doc "Get all CRLs."
  def crls(%__MODULE__{crls: c}), do: c

  @doc "Compute the SHA-256 thumbprint of a certificate."
  def thumbprint(certificate) when is_binary(certificate) do
    :crypto.hash(:sha256, certificate)
  end

  @doc "Add a trusted application certificate."
  def add_trusted(%__MODULE__{} = tl, certificate) do
    tp = thumbprint(certificate)
    %{tl | trusted: Map.put(tl.trusted, tp, certificate)}
  end

  @doc "Remove a trusted certificate by thumbprint."
  def remove_trusted(%__MODULE__{} = tl, tp) do
    %{tl | trusted: Map.delete(tl.trusted, tp)}
  end

  @doc "Add an issuer (CA) certificate."
  def add_issuer(%__MODULE__{} = tl, certificate) do
    tp = thumbprint(certificate)
    %{tl | issuers: Map.put(tl.issuers, tp, certificate)}
  end

  @doc "Remove an issuer certificate by thumbprint."
  def remove_issuer(%__MODULE__{} = tl, tp) do
    %{tl | issuers: Map.delete(tl.issuers, tp)}
  end

  @doc "Add a Certificate Revocation List."
  def add_crl(%__MODULE__{} = tl, crl) do
    %{tl | crls: [crl | tl.crls]}
  end

  @doc "Check if a certificate is in the trusted list."
  def trusted?(%__MODULE__{} = tl, certificate) do
    tp = thumbprint(certificate)
    Map.has_key?(tl.trusted, tp)
  end
end
