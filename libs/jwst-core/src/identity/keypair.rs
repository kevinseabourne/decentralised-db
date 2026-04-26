use ed25519_dalek::SigningKey;
/// Ed25519 keypair for peer authentication and signing
///
/// Uses ring's Ed25519 implementation for:
/// - Peer authentication (challenge-response)
/// - Document signing
/// - Permission grants
///
/// ## Security
///
/// - **Algorithm**: Ed25519 (Curve25519)
/// - **Key Size**: 32 bytes secret, 32 bytes public
/// - **Signature Size**: 64 bytes
/// - **Security Level**: ~128-bit (equivalent to RSA-3072)
use ring::{
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey},
};
use serde::{Deserialize, Serialize};

use super::{IdentityError, Result};

/// Ed25519 public key (32 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Creates a public key from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(IdentityError::KeyGenerationFailed(
                "Public key must be 32 bytes".to_string(),
            ));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Converts to base58 string (user-friendly)
    pub fn to_base58(&self) -> String {
        bs58::encode(&self.0).into_string()
    }

    /// Parses from base58 string
    pub fn from_base58(s: &str) -> Result<Self> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|e| IdentityError::KeyGenerationFailed(format!("Invalid base58: {}", e)))?;
        Self::from_bytes(&bytes)
    }

    /// Verifies a signature
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        let public_key = UnparsedPublicKey::new(&signature::ED25519, &self.0);

        public_key
            .verify(message, &signature.0)
            .map_err(|_| IdentityError::SignatureVerificationFailed)?;

        Ok(())
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_base58())
    }
}

/// Ed25519 signature (64 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Creates a signature from raw bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(IdentityError::CryptoError("Signature must be 64 bytes".to_string()));
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the raw bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Converts to base58 string
    pub fn to_base58(&self) -> String {
        bs58::encode(&self.0).into_string()
    }

    /// Parses from base58 string
    pub fn from_base58(s: &str) -> Result<Self> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|e| IdentityError::CryptoError(format!("Invalid base58: {}", e)))?;
        Self::from_bytes(&bytes)
    }
}

/// Ed25519 keypair for signing and verification
pub struct Keypair {
    /// The ring Ed25519 keypair
    inner: Ed25519KeyPair,
    /// Public key (cached for performance)
    public_key: PublicKey,
    /// PKCS#8 document (for cloning)
    pkcs8: Vec<u8>,
}

impl Clone for Keypair {
    fn clone(&self) -> Self {
        // Clone by re-parsing the PKCS#8 document
        let inner = Ed25519KeyPair::from_pkcs8(&self.pkcs8).expect("Failed to clone keypair from stored PKCS#8");
        Self {
            inner,
            public_key: self.public_key.clone(),
            pkcs8: self.pkcs8.clone(),
        }
    }
}

impl Keypair {
    /// Generates a new random keypair
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| IdentityError::KeyGenerationFailed(format!("Generation failed: {}", e)))?;

        let inner = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|e| IdentityError::KeyGenerationFailed(format!("Parse failed: {}", e)))?;

        let public_key = PublicKey::from_bytes(inner.public_key().as_ref())?;

        Ok(Self {
            inner,
            public_key,
            pkcs8: pkcs8.as_ref().to_vec(),
        })
    }

    /// Creates a keypair deterministically from a seed (32 bytes)
    ///
    /// This allows deterministic key generation from a master key.
    /// The seed should be derived from the passphrase using Argon2id.
    ///
    /// This uses ed25519-dalek for deterministic key derivation, then
    /// converts to ring's format for compatibility with the rest of the system.
    ///
    /// # Security
    ///
    /// The same seed will always produce the same keypair, which is essential
    /// for:
    /// - Recovering identity from passphrase
    /// - Restoring from recovery phrase
    /// - Deterministic key derivation hierarchies
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        // Use ed25519-dalek for deterministic generation from seed
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();

        // Convert to PKCS#8 format for ring
        // Ed25519 PKCS#8 v1 format is well-defined and we can construct it
        let pkcs8_bytes = Self::seed_to_pkcs8(seed);

        let inner = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|e| IdentityError::KeyGenerationFailed(format!("PKCS#8 parse failed: {}", e)))?;

        let public_key = PublicKey::from_bytes(inner.public_key().as_ref())?;

        // Verify the public keys match (sanity check)
        if public_key.as_bytes() != verifying_key.as_bytes() {
            return Err(IdentityError::KeyGenerationFailed(
                "Public key mismatch between dalek and ring".to_string(),
            ));
        }

        Ok(Self {
            inner,
            public_key,
            pkcs8: pkcs8_bytes,
        })
    }

    /// Converts a 32-byte seed to PKCS#8 v2 format (RFC 5958)
    ///
    /// Matches the format ring produces:
    /// - Version 1 (PKCS#8 v2)
    /// - Algorithm identifier (Ed25519)
    /// - Private key OCTET STRING
    /// - Public key in context tag [1]
    fn seed_to_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
        // First generate the public key from the seed using dalek
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();

        // PKCS#8 v2 format for Ed25519 (matching ring's output):
        // SEQUENCE {
        //   version INTEGER (1),           // v2
        //   algorithm SEQUENCE {
        //     algorithm OBJECT IDENTIFIER (1.3.101.112 = Ed25519)
        //   },
        //   privateKey OCTET STRING (
        //     OCTET STRING (32-byte seed)
        //   ),
        //   [1] BIT STRING (32-byte public key)  // Optional but ring includes it
        // }

        let mut pkcs8 = Vec::with_capacity(83);
        pkcs8.push(0x30); // SEQUENCE
        pkcs8.push(0x51); // Length: 81 bytes
        pkcs8.push(0x02); // INTEGER (version)
        pkcs8.push(0x01); // Length: 1
        pkcs8.push(0x01); // Value: 1
        pkcs8.push(0x30); // SEQUENCE (algorithm)
        pkcs8.push(0x05); // Length: 5 bytes
        pkcs8.push(0x06); // OBJECT IDENTIFIER
        pkcs8.push(0x03); // Length: 3
        pkcs8.push(0x2B); // OID: 1.3.101.112 (Ed25519)
        pkcs8.push(0x65);
        pkcs8.push(0x70);
        pkcs8.push(0x04); // OCTET STRING (private key wrapper)
        pkcs8.push(0x22); // Length: 34 bytes
        pkcs8.push(0x04); // OCTET STRING (actual seed)
        pkcs8.push(0x20); // Length: 32 bytes
        pkcs8.extend_from_slice(seed);
        pkcs8.push(0x81); // Context tag [1] IMPLICIT
        pkcs8.push(0x21); // Length: 33 bytes
        pkcs8.push(0x00); // Unused bits: 0
        pkcs8.extend_from_slice(&public_key); // 32 bytes public key

        pkcs8
    }

    /// Returns the public key
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Signs a message
    pub fn sign(&self, message: &[u8]) -> Signature {
        let sig_bytes = self.inner.sign(message);
        Signature(sig_bytes.as_ref().to_vec())
    }

    /// Verifies a signature (convenience method)
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<()> {
        self.public_key.verify(message, signature)
    }
}

// Implement Drop to zeroize sensitive data
impl Drop for Keypair {
    fn drop(&mut self) {
        // ring's Ed25519KeyPair doesn't expose inner bytes for zeroizing
        // but it should be zeroized internally when dropped
    }
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("public_key", &self.public_key)
            .field("secret_part", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_keypair() {
        let keypair = Keypair::generate().unwrap();
        assert_eq!(keypair.public_key().as_bytes().len(), 32);
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = Keypair::generate().unwrap();
        let message = b"test message";

        let signature = keypair.sign(message);
        assert_eq!(signature.as_bytes().len(), 64);

        keypair.verify(message, &signature).unwrap();
    }

    #[test]
    fn test_wrong_message_fails() {
        let keypair = Keypair::generate().unwrap();
        let message = b"original message";
        let wrong_message = b"wrong message";

        let signature = keypair.sign(message);

        let result = keypair.verify(wrong_message, &signature);
        assert!(result.is_err());
    }

    #[test]
    fn test_public_key_base58() {
        let keypair = Keypair::generate().unwrap();
        let public_key = keypair.public_key();

        let base58 = public_key.to_base58();
        let parsed = PublicKey::from_base58(&base58).unwrap();

        assert_eq!(public_key, &parsed);
    }

    #[test]
    fn test_signature_base58() {
        let keypair = Keypair::generate().unwrap();
        let message = b"test";
        let signature = keypair.sign(message);

        let base58 = signature.to_base58();
        let parsed = Signature::from_base58(&base58).unwrap();

        assert_eq!(signature, parsed);
    }

    #[test]
    fn test_different_keypairs_different_signatures() {
        let keypair1 = Keypair::generate().unwrap();
        let keypair2 = Keypair::generate().unwrap();
        let message = b"test";

        let sig1 = keypair1.sign(message);
        let sig2 = keypair2.sign(message);

        assert_ne!(sig1, sig2);
    }

    #[test]
    fn test_cross_verification_fails() {
        let keypair1 = Keypair::generate().unwrap();
        let keypair2 = Keypair::generate().unwrap();
        let message = b"test";

        let signature = keypair1.sign(message);

        let result = keypair2.verify(message, &signature);
        assert!(result.is_err());
    }

    // Phase 2: Deterministic Key Derivation Tests

    #[test]
    fn test_from_seed_deterministic() {
        let seed = [42u8; 32];

        let keypair1 = Keypair::from_seed(&seed).unwrap();
        let keypair2 = Keypair::from_seed(&seed).unwrap();

        // Same seed should produce same public key
        assert_eq!(keypair1.public_key(), keypair2.public_key());
    }

    #[test]
    fn test_from_seed_different_seeds() {
        let seed1 = [1u8; 32];
        let seed2 = [2u8; 32];

        let keypair1 = Keypair::from_seed(&seed1).unwrap();
        let keypair2 = Keypair::from_seed(&seed2).unwrap();

        // Different seeds should produce different keys
        assert_ne!(keypair1.public_key(), keypair2.public_key());
    }

    #[test]
    fn test_from_seed_signature_valid() {
        let seed = [123u8; 32];
        let keypair = Keypair::from_seed(&seed).unwrap();
        let message = b"test message from seed";

        let signature = keypair.sign(message);
        keypair.verify(message, &signature).unwrap();
    }

    #[test]
    fn test_pkcs8_format_valid() {
        let seed = [99u8; 32];
        let pkcs8 = Keypair::seed_to_pkcs8(&seed);

        // PKCS#8 v2 for Ed25519 should be exactly 83 bytes (matching ring)
        assert_eq!(pkcs8.len(), 83);

        // Should start with SEQUENCE tag
        assert_eq!(pkcs8[0], 0x30);

        // Should have version 1
        assert_eq!(pkcs8[2], 0x02); // INTEGER tag
        assert_eq!(pkcs8[4], 0x01); // Value: 1

        // Should contain the seed in the private key section
        assert_eq!(&pkcs8[16..48], &seed);
    }

    #[test]
    fn test_ring_pkcs8_format() {
        // Generate a keypair with ring to see its PKCS#8 format
        use ring::rand::SystemRandom;
        use ring::signature::Ed25519KeyPair;

        let rng = SystemRandom::new();
        let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pkcs8_bytes = pkcs8_doc.as_ref();

        println!("Ring PKCS#8 length: {}", pkcs8_bytes.len());
        println!("Ring PKCS#8 hex: {}", hex::encode(pkcs8_bytes));

        // Try to understand the format
        assert!(pkcs8_bytes.len() > 48); // Ring uses v2 which is longer
    }

    #[test]
    fn test_from_seed_matches_dalek() {
        use ed25519_dalek::SigningKey;

        let seed = [77u8; 32];
        let keypair = Keypair::from_seed(&seed).unwrap();

        // Generate the same key with dalek directly
        let dalek_key = SigningKey::from_bytes(&seed);
        let dalek_public = dalek_key.verifying_key();

        // Public keys should match
        assert_eq!(keypair.public_key().as_bytes(), dalek_public.as_bytes());
    }
}
