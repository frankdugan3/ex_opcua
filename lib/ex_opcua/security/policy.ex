defmodule ExOpcua.Security.Policy do
  @moduledoc """
  OPC UA Security Policy definitions per Part 6, Table 48 and Part 7.
  Each policy specifies the algorithms for signing, encryption, and key derivation.
  """

  defstruct [
    :uri,
    :symmetric_signature_algorithm,
    :symmetric_encryption_algorithm,
    :asymmetric_signature_algorithm,
    :asymmetric_encryption_algorithm,
    :key_derivation_algorithm,
    :certificate_signature_algorithm,
    :key_algorithm,
    min_asymmetric_key_length: 0,
    max_asymmetric_key_length: 0,
    derived_signature_key_length: 0,
    secure_channel_nonce_length: 0,
    symmetric_signature_length: 0,
    initialization_vector_length: 0,
    legacy_sequence_numbers: false
  ]

  @none_uri "http://opcfoundation.org/UA/SecurityPolicy#None"

  defp policies do
    %{
      "http://opcfoundation.org/UA/SecurityPolicy#None" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#None",
        symmetric_signature_algorithm: nil,
        symmetric_encryption_algorithm: nil,
        asymmetric_signature_algorithm: nil,
        asymmetric_encryption_algorithm: nil,
        key_derivation_algorithm: nil,
        certificate_signature_algorithm: nil,
        key_algorithm: nil
      },
      "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
        symmetric_signature_algorithm: :hmac_sha256,
        symmetric_encryption_algorithm: :aes_256_cbc,
        asymmetric_signature_algorithm: :rsa_pkcs15_sha256,
        asymmetric_encryption_algorithm: :rsa_oaep_sha1,
        key_derivation_algorithm: :p_sha256,
        certificate_signature_algorithm: :sha256_with_rsa,
        key_algorithm: :rsa,
        min_asymmetric_key_length: 2048,
        max_asymmetric_key_length: 4096,
        derived_signature_key_length: 256,
        secure_channel_nonce_length: 32,
        symmetric_signature_length: 256,
        initialization_vector_length: 128,
        legacy_sequence_numbers: true
      },
      "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
        symmetric_signature_algorithm: :hmac_sha256,
        symmetric_encryption_algorithm: :aes_128_cbc,
        asymmetric_signature_algorithm: :rsa_pkcs15_sha256,
        asymmetric_encryption_algorithm: :rsa_oaep_sha1,
        key_derivation_algorithm: :p_sha256,
        certificate_signature_algorithm: :sha256_with_rsa,
        key_algorithm: :rsa,
        min_asymmetric_key_length: 2048,
        max_asymmetric_key_length: 4096,
        derived_signature_key_length: 256,
        secure_channel_nonce_length: 32,
        symmetric_signature_length: 256,
        initialization_vector_length: 128
      },
      "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
        symmetric_signature_algorithm: :hmac_sha256,
        symmetric_encryption_algorithm: :aes_256_cbc,
        asymmetric_signature_algorithm: :rsa_pss_sha256,
        asymmetric_encryption_algorithm: :rsa_oaep_sha256,
        key_derivation_algorithm: :p_sha256,
        certificate_signature_algorithm: :sha256_with_rsa,
        key_algorithm: :rsa,
        min_asymmetric_key_length: 2048,
        max_asymmetric_key_length: 4096,
        derived_signature_key_length: 256,
        secure_channel_nonce_length: 32,
        symmetric_signature_length: 256,
        initialization_vector_length: 128
      },
      # ECC policies (Part 6, Table 48 — new in v1.05)
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256",
        symmetric_signature_algorithm: :hmac_sha256,
        symmetric_encryption_algorithm: :aes_128_cbc,
        asymmetric_signature_algorithm: :ecdsa_sha256,
        asymmetric_encryption_algorithm: :ecies,
        key_derivation_algorithm: :hkdf_sha256,
        certificate_signature_algorithm: :ecdsa_sha256,
        key_algorithm: :ecc,
        derived_signature_key_length: 256,
        secure_channel_nonce_length: 32,
        symmetric_signature_length: 256,
        initialization_vector_length: 128
      },
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384",
        symmetric_signature_algorithm: :hmac_sha384,
        symmetric_encryption_algorithm: :aes_256_cbc,
        asymmetric_signature_algorithm: :ecdsa_sha384,
        asymmetric_encryption_algorithm: :ecies,
        key_derivation_algorithm: :hkdf_sha384,
        certificate_signature_algorithm: :ecdsa_sha384,
        key_algorithm: :ecc,
        derived_signature_key_length: 384,
        secure_channel_nonce_length: 48,
        symmetric_signature_length: 384,
        initialization_vector_length: 128
      },
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1",
        symmetric_signature_algorithm: :hmac_sha256,
        symmetric_encryption_algorithm: :aes_128_cbc,
        asymmetric_signature_algorithm: :ecdsa_sha256,
        asymmetric_encryption_algorithm: :ecies,
        key_derivation_algorithm: :hkdf_sha256,
        certificate_signature_algorithm: :ecdsa_sha256,
        key_algorithm: :ecc,
        derived_signature_key_length: 256,
        secure_channel_nonce_length: 32,
        symmetric_signature_length: 256,
        initialization_vector_length: 128
      },
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1" => %__MODULE__{
        uri: "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1",
        symmetric_signature_algorithm: :hmac_sha384,
        symmetric_encryption_algorithm: :aes_256_cbc,
        asymmetric_signature_algorithm: :ecdsa_sha384,
        asymmetric_encryption_algorithm: :ecies,
        key_derivation_algorithm: :hkdf_sha384,
        certificate_signature_algorithm: :ecdsa_sha384,
        key_algorithm: :ecc,
        derived_signature_key_length: 384,
        secure_channel_nonce_length: 48,
        symmetric_signature_length: 384,
        initialization_vector_length: 128
      }
    }
  end

  def by_uri(uri), do: Map.get(policies(), uri)

  def none?(nil), do: true
  def none?(%__MODULE__{uri: @none_uri}), do: true
  def none?(%__MODULE__{}), do: false

  def ecc?(%__MODULE__{key_algorithm: :ecc}), do: true
  def ecc?(_), do: false

  def all_uris, do: Map.keys(policies())

  def none_uri, do: @none_uri

  @doc "Return the named curve atom for ECC policies."
  def curve(%__MODULE__{uri: uri}) do
    case uri do
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256" -> :secp256r1
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384" -> :secp384r1
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1" -> :brainpoolP256r1
      "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1" -> :brainpoolP384r1
      _ -> nil
    end
  end

  @doc "Return the hash algorithm for the key derivation algorithm."
  def kdf_hash(%__MODULE__{key_derivation_algorithm: :hkdf_sha256}), do: :sha256
  def kdf_hash(%__MODULE__{key_derivation_algorithm: :hkdf_sha384}), do: :sha384
  def kdf_hash(%__MODULE__{key_derivation_algorithm: :p_sha256}), do: :sha256
  def kdf_hash(_), do: nil

  @doc "Return the coordinate byte size for the ECC curve."
  def curve_coord_size(%__MODULE__{} = policy) do
    case curve(policy) do
      c when c in [:secp256r1, :brainpoolP256r1] -> 32
      c when c in [:secp384r1, :brainpoolP384r1] -> 48
      _ -> nil
    end
  end

  @doc "Return the ECDSA signature size in bytes (r || s)."
  def ecdsa_signature_size(%__MODULE__{} = policy) do
    case curve_coord_size(policy) do
      nil -> nil
      n -> n * 2
    end
  end
end
