defmodule ExOpcua.Security.PolicyTest do
  use ExUnit.Case, async: true

  alias ExOpcua.Security.Policy

  describe "policy lookup" do
    test "None policy" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#None")
      assert policy.uri == "http://opcfoundation.org/UA/SecurityPolicy#None"
      assert policy.symmetric_signature_algorithm == nil
      assert policy.symmetric_encryption_algorithm == nil
      assert policy.asymmetric_signature_algorithm == nil
      assert policy.asymmetric_encryption_algorithm == nil
      assert policy.min_asymmetric_key_length == 0
      assert policy.max_asymmetric_key_length == 0
      assert policy.secure_channel_nonce_length == 0
    end

    test "Basic256Sha256 policy" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      assert policy.symmetric_signature_algorithm == :hmac_sha256
      assert policy.symmetric_encryption_algorithm == :aes_256_cbc
      assert policy.asymmetric_signature_algorithm == :rsa_pkcs15_sha256
      assert policy.asymmetric_encryption_algorithm == :rsa_oaep_sha1
      assert policy.derived_signature_key_length == 256
      assert policy.min_asymmetric_key_length == 2048
      assert policy.max_asymmetric_key_length == 4096
      assert policy.key_derivation_algorithm == :p_sha256
      assert policy.secure_channel_nonce_length == 32
      assert policy.symmetric_signature_length == 256
      assert policy.initialization_vector_length == 128
    end

    test "Aes128-Sha256-RsaOaep policy" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep")
      assert policy.symmetric_encryption_algorithm == :aes_128_cbc
      assert policy.asymmetric_signature_algorithm == :rsa_pkcs15_sha256
      assert policy.asymmetric_encryption_algorithm == :rsa_oaep_sha1
      assert policy.derived_signature_key_length == 256
      assert policy.initialization_vector_length == 128
    end

    test "Aes256-Sha256-RsaPss policy" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss")
      assert policy.symmetric_encryption_algorithm == :aes_256_cbc
      assert policy.asymmetric_signature_algorithm == :rsa_pss_sha256
      assert policy.asymmetric_encryption_algorithm == :rsa_oaep_sha256
      assert policy.min_asymmetric_key_length == 2048
      assert policy.max_asymmetric_key_length == 4096
    end

    test "unknown policy returns nil" do
      assert Policy.by_uri("http://unknown/policy") == nil
    end

    test "none? predicate" do
      none = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#None")
      basic = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      assert Policy.none?(none) == true
      assert Policy.none?(basic) == false
    end

    test "S10: policies include certificate_signature_algorithm (Part 6, Table 48)" do
      basic = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")

      assert basic.certificate_signature_algorithm == :sha256_with_rsa,
             "Basic256Sha256 must specify SHA-256 with RSA certificate signature"

      pss = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss")

      assert pss.certificate_signature_algorithm == :sha256_with_rsa,
             "Aes256_Sha256_RsaPss must specify SHA-256 with RSA certificate signature"

      none = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#None")
      assert none.certificate_signature_algorithm == nil
    end

    test "S10: policies include key_algorithm (Part 6, Table 48)" do
      basic = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")
      assert basic.key_algorithm == :rsa

      none = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#None")
      assert none.key_algorithm == nil
    end

    test "all_uris returns known policy URIs" do
      uris = Policy.all_uris()
      assert "http://opcfoundation.org/UA/SecurityPolicy#None" in uris
      assert "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256" in uris
      assert length(uris) >= 4
    end

    test "S8: ECC_nistP256 policy defined" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256")
      assert policy != nil
      assert policy.key_algorithm == :ecc
      assert policy.asymmetric_signature_algorithm == :ecdsa_sha256
      assert policy.secure_channel_nonce_length == 32
    end

    test "S8: ECC_nistP384 policy defined" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384")
      assert policy != nil
      assert policy.key_algorithm == :ecc
      assert policy.asymmetric_signature_algorithm == :ecdsa_sha384
      assert policy.secure_channel_nonce_length == 48
    end

    test "S8: ECC_brainpoolP256r1 policy defined" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1")
      assert policy != nil
      assert policy.key_algorithm == :ecc
      assert policy.asymmetric_signature_algorithm == :ecdsa_sha256
      assert policy.secure_channel_nonce_length == 32
    end

    test "S8: ECC_brainpoolP384r1 policy defined" do
      policy = Policy.by_uri("http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1")
      assert policy != nil
      assert policy.key_algorithm == :ecc
      assert policy.asymmetric_signature_algorithm == :ecdsa_sha384
      assert policy.secure_channel_nonce_length == 48
    end

    test "S8: all_uris includes ECC policies" do
      uris = Policy.all_uris()
      assert "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256" in uris
      assert "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP384" in uris
      assert "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP256r1" in uris
      assert "http://opcfoundation.org/UA/SecurityPolicy#ECC_brainpoolP384r1" in uris
    end
  end
end
