use crate::error::{AuthError, Result};
use crate::types::{KeyType, MasterKey, PrivateKey, PublicKey};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use x25519_dalek::StaticSecret;
use zeroize::Zeroize;

// Standalone helper functions for simplified API

/// Generate a salt for key derivation
pub fn generate_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Derive key from passphrase
pub fn derive_key_from_passphrase(passphrase: &str, salt: &[u8; 32]) -> Result<[u8; 32]> {
    let params = Params::new(32 * 1024, 3, 1, Some(32)).map_err(|e| AuthError::CryptoError(e.to_string()))?;

    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| AuthError::KeyDerivationFailed)?;

    Ok(key)
}

/// Encrypt data with XChaCha20-Poly1305
pub fn encrypt_data(plaintext: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, [u8; 24])> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| AuthError::EncryptionFailed)?;

    let mut nonce_array = [0u8; 24];
    nonce_array.copy_from_slice(nonce.as_ref());

    Ok((ciphertext, nonce_array))
}

/// Decrypt data with XChaCha20-Poly1305
pub fn decrypt_data(ciphertext: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(*nonce);

    let plaintext = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;

    Ok(plaintext)
}

/// Cryptographic provider for all authentication operations
pub struct CryptoProvider {
    config: CryptoConfig,
}

#[derive(Clone)]
pub struct CryptoConfig {
    pub argon2_memory_kb: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            argon2_memory_kb: 32 * 1024,
            argon2_iterations: 3,
            argon2_parallelism: 1,
        }
    }
}

impl CryptoProvider {
    pub fn new(config: CryptoConfig) -> Self {
        Self { config }
    }

    pub fn with_defaults() -> Self {
        Self::new(CryptoConfig::default())
    }

    /// Derive master key from passphrase using Argon2id
    pub fn derive_master_key(&self, passphrase: &str, salt: &[u8]) -> Result<MasterKey> {
        let params = Params::new(
            self.config.argon2_memory_kb,
            self.config.argon2_iterations,
            self.config.argon2_parallelism,
            Some(32),
        )
        .map_err(|e| AuthError::CryptoError(e.to_string()))?;

        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let mut key = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut key)
            .map_err(|_e| AuthError::KeyDerivationFailed)?;

        Ok(MasterKey::from_bytes(key))
    }

    /// Generate a new salt for key derivation
    pub fn generate_salt(&self) -> Vec<u8> {
        let salt = SaltString::generate(&mut OsRng);
        salt.as_str().as_bytes().to_vec()
    }

    /// Generate Ed25519 keypair for signing
    pub fn generate_ed25519_keypair(&self) -> (PrivateKey, PublicKey) {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();

        let private = PrivateKey {
            key_type: KeyType::Ed25519,
            key_data: signing_key.to_bytes().to_vec(),
        };

        let public = PublicKey {
            key_type: KeyType::Ed25519,
            key_data: BASE64.encode(verifying_key.to_bytes()),
        };

        (private, public)
    }

    /// Generate X25519 keypair for encryption
    pub fn generate_x25519_keypair(&self) -> (PrivateKey, PublicKey) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public_key = x25519_dalek::PublicKey::from(&secret);

        let private = PrivateKey {
            key_type: KeyType::X25519,
            key_data: secret.to_bytes().to_vec(),
        };

        let public = PublicKey {
            key_type: KeyType::X25519,
            key_data: BASE64.encode(public_key.to_bytes()),
        };

        (private, public)
    }

    /// Sign data with Ed25519 private key
    pub fn sign(&self, private_key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
        if private_key.key_type != KeyType::Ed25519 {
            return Err(AuthError::CryptoError("Invalid key type for signing".into()));
        }

        let key_bytes: [u8; 32] = private_key
            .key_data
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::CryptoError("Invalid key length".into()))?;

        let signing_key = SigningKey::from_bytes(&key_bytes);
        let signature = signing_key.sign(data);

        Ok(signature.to_bytes().to_vec())
    }

    /// Verify signature with Ed25519 public key
    pub fn verify(&self, public_key: &PublicKey, data: &[u8], signature: &[u8]) -> Result<()> {
        if public_key.key_type != KeyType::Ed25519 {
            return Err(AuthError::CryptoError("Invalid key type for verification".into()));
        }

        let key_bytes = BASE64
            .decode(&public_key.key_data)
            .map_err(|e| AuthError::CryptoError(e.to_string()))?;

        let key_array: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::CryptoError("Invalid key length".into()))?;

        let verifying_key = VerifyingKey::from_bytes(&key_array)?;

        let sig_array: [u8; 64] = signature
            .try_into()
            .map_err(|_| AuthError::CryptoError("Invalid signature length".into()))?;

        let signature = Signature::from_bytes(&sig_array);

        verifying_key
            .verify(data, &signature)
            .map_err(|_| AuthError::SignatureVerificationFailed)
    }

    /// Encrypt data using XChaCha20-Poly1305
    pub fn encrypt(&self, key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let cipher = XChaCha20Poly1305::new(key.into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| AuthError::EncryptionFailed)?;

        Ok((nonce.to_vec(), ciphertext))
    }

    /// Decrypt data using XChaCha20-Poly1305
    pub fn decrypt(&self, key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new(key.into());

        let nonce_array: [u8; 24] = nonce
            .try_into()
            .map_err(|_| AuthError::CryptoError("Invalid nonce length".into()))?;

        let nonce = XNonce::from(nonce_array);

        let plaintext = cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;

        Ok(plaintext)
    }

    /// Hash data using BLAKE3
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        let mut hasher = Hasher::new();
        hasher.update(data);
        hasher.finalize().as_bytes().to_vec()
    }

    /// Hash password for storage (for security questions)
    pub fn hash_password(&self, password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();

        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| AuthError::CryptoError(e.to_string()))?;

        Ok(password_hash.to_string())
    }

    /// Verify hashed password
    pub fn verify_password(&self, password: &str, hash: &str) -> Result<()> {
        let parsed = PasswordHash::new(hash).map_err(|e| AuthError::CryptoError(e.to_string()))?;

        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .map_err(|_| AuthError::InvalidSecurityAnswer)
    }

    /// Generate secure random bytes
    pub fn random_bytes(&self, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        OsRng.fill_bytes(&mut bytes);
        bytes
    }

    /// Derive encryption key from master key
    pub fn derive_encryption_key(&self, master_key: &MasterKey, context: &[u8]) -> [u8; 32] {
        let mut hasher = Hasher::new_keyed(master_key.as_bytes());
        hasher.update(context);
        let hash = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&hash.as_bytes()[..32]);
        key
    }
}

/// Helper function to derive master key
pub fn derive_master_key(passphrase: &str, salt: &[u8]) -> Result<MasterKey> {
    let provider = CryptoProvider::with_defaults();
    provider.derive_master_key(passphrase, salt)
}

/// Helper function to generate keypair
pub fn generate_keypair() -> (PrivateKey, PublicKey) {
    let provider = CryptoProvider::with_defaults();
    provider.generate_ed25519_keypair()
}

/// Securely wipe memory
pub fn secure_wipe<T: Zeroize>(mut data: T) {
    data.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let provider = CryptoProvider::with_defaults();
        let salt = provider.generate_salt();
        let key1 = provider.derive_master_key("test_password", &salt).unwrap();
        let key2 = provider.derive_master_key("test_password", &salt).unwrap();

        // Same password and salt should produce same key
        assert_eq!(key1.as_bytes(), key2.as_bytes());

        // Different password should produce different key
        let key3 = provider.derive_master_key("different_password", &salt).unwrap();
        assert_ne!(key1.as_bytes(), key3.as_bytes());
    }

    #[test]
    fn test_signing_and_verification() {
        let provider = CryptoProvider::with_defaults();
        let (private_key, public_key) = provider.generate_ed25519_keypair();

        let data = b"test data to sign";
        let signature = provider.sign(&private_key, data).unwrap();

        // Verification should succeed
        assert!(provider.verify(&public_key, data, &signature).is_ok());

        // Verification with wrong data should fail
        let wrong_data = b"wrong data";
        assert!(provider.verify(&public_key, wrong_data, &signature).is_err());
    }

    #[test]
    fn test_encryption_and_decryption() {
        let provider = CryptoProvider::with_defaults();
        let key = provider.random_bytes(32);
        let key_array: [u8; 32] = key.try_into().unwrap();

        let plaintext = b"secret message";
        let (nonce, ciphertext) = provider.encrypt(&key_array, plaintext).unwrap();

        // Decryption should recover original plaintext
        let decrypted = provider.decrypt(&key_array, &nonce, &ciphertext).unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);

        // Decryption with wrong key should fail
        let wrong_key = provider.random_bytes(32);
        let wrong_key_array: [u8; 32] = wrong_key.try_into().unwrap();
        assert!(provider.decrypt(&wrong_key_array, &nonce, &ciphertext).is_err());
    }

    #[test]
    fn test_password_hashing() {
        let provider = CryptoProvider::with_defaults();
        let password = "secure_password";

        let hash = provider.hash_password(password).unwrap();

        // Verification should succeed
        assert!(provider.verify_password(password, &hash).is_ok());

        // Wrong password should fail
        assert!(provider.verify_password("wrong_password", &hash).is_err());
    }
}
