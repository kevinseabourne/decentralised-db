//! Message Signing with Ed25519
//!
//! Provides cryptographic signing for device sync messages using ed25519-dalek.
//! This prevents malicious apps from impersonating other apps on the device.
//!
//! Security Model:
//! - Each app derives a keypair from its identity (deterministic)
//! - All messages are signed with the app's private key
//! - Daemon verifies signatures before broadcasting
//! - Prevents impersonation attacks
//!
//! Key Material:
//! - Each app session gets a random Ed25519 keypair.
//! - The register message carries the public key and proves private-key possession.
//! - The daemon binds that public key to the registered app_id for the connection.

use crate::types::MessageEnvelope;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Error, Debug)]
pub enum SigningError {
    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Missing signature")]
    MissingSignature,

    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),

    #[error("Signing failed: {0}")]
    SigningFailed(String),

    #[error("App not registered")]
    AppNotRegistered,
}

pub type SigningResult<T> = Result<T, SigningError>;

/// Signing context for an app
pub struct SigningContext {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    app_id: String,
}

impl SigningContext {
    /// Create a signing context for an app session.
    ///
    /// `workspace_id` and `user_id` are accepted for API compatibility, but key
    /// material is intentionally random so public identifiers cannot forge keys.
    pub fn new(app_id: &str, _workspace_id: &str, _user_id: &str) -> SigningResult<Self> {
        let rng = SystemRandom::new();
        let mut seed = [0u8; 32];
        rng.fill(&mut seed)
            .map_err(|_| SigningError::KeyDerivation("secure random generation failed".to_string()))?;
        Self::from_seed(app_id, seed)
    }

    /// Create signing context from a caller-owned seed.
    ///
    /// Useful for tests or clients that persist private key material themselves.
    pub fn from_seed(app_id: &str, seed: [u8; 32]) -> SigningResult<Self> {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            signing_key,
            verifying_key,
            app_id: app_id.to_string(),
        })
    }

    /// Sign a message (returns base64-encoded signature)
    pub fn sign(&self, message: &[u8]) -> SigningResult<String> {
        let signature = self.signing_key.sign(message);
        Ok(base64.encode(signature.to_bytes()))
    }

    /// Get verifying key (public key) as base64
    pub fn verifying_key_base64(&self) -> String {
        base64.encode(self.verifying_key.as_bytes())
    }

    /// Get app ID
    pub fn app_id(&self) -> &str {
        &self.app_id
    }
}

impl Drop for SigningContext {
    fn drop(&mut self) {
        // Zeroize sensitive key material
        self.signing_key.to_bytes().zeroize();
    }
}

/// Registry of app public keys for verification
pub struct KeyRegistry {
    /// Map of app_id → verifying key
    keys: HashMap<String, VerifyingKey>,
}

impl KeyRegistry {
    pub fn new() -> Self {
        Self { keys: HashMap::new() }
    }

    /// Register an app's public key
    pub fn register(&mut self, app_id: String, verifying_key: VerifyingKey) {
        self.keys.insert(app_id, verifying_key);
    }

    /// Register from base64-encoded public key
    pub fn register_base64(&mut self, app_id: String, key_base64: &str) -> SigningResult<()> {
        let verifying_key = verifying_key_from_base64(key_base64)?;
        self.register(app_id, verifying_key);
        Ok(())
    }

    /// Verify a signed message
    pub fn verify(&self, app_id: &str, message: &[u8], signature_base64: &str) -> SigningResult<()> {
        // Get app's public key
        let verifying_key = self.keys.get(app_id).ok_or(SigningError::AppNotRegistered)?;

        // Decode signature
        let signature_bytes = base64
            .decode(signature_base64)
            .map_err(|_| SigningError::InvalidSignature)?;

        let signature = Signature::from_bytes(&signature_bytes.try_into().map_err(|_| SigningError::InvalidSignature)?);

        // Verify signature
        verifying_key
            .verify(message, &signature)
            .map_err(|_| SigningError::InvalidSignature)?;

        Ok(())
    }

    /// Unregister an app (on disconnect)
    pub fn unregister(&mut self, app_id: &str) {
        self.keys.remove(app_id);
    }

    /// Check if app is registered
    pub fn is_registered(&self, app_id: &str) -> bool {
        self.keys.contains_key(app_id)
    }

    /// Get number of registered apps
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Check if registry is empty
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl Default for KeyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

fn verifying_key_from_base64(key_base64: &str) -> SigningResult<VerifyingKey> {
    let key_bytes = base64
        .decode(key_base64)
        .map_err(|e| SigningError::KeyDerivation(format!("Invalid base64: {}", e)))?;

    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| SigningError::KeyDerivation("Invalid key length".to_string()))?;

    VerifyingKey::from_bytes(&key_array).map_err(|e| SigningError::KeyDerivation(format!("Invalid key: {}", e)))
}

/// Return the canonical bytes covered by an envelope signature.
pub fn envelope_signing_bytes(envelope: &MessageEnvelope) -> SigningResult<Vec<u8>> {
    let mut signed = envelope.clone();
    signed.signature = None;
    serde_json::to_vec(&signed).map_err(|e| SigningError::SigningFailed(format!("JSON serialization failed: {}", e)))
}

/// Sign an entire message envelope with its `signature` field omitted.
pub fn sign_envelope(context: &SigningContext, envelope: &MessageEnvelope) -> SigningResult<String> {
    let signing_bytes = envelope_signing_bytes(envelope)?;
    context.sign(&signing_bytes)
}

/// Verify an envelope signature against a base64-encoded public key.
pub fn verify_envelope_signature(key_base64: &str, envelope: &MessageEnvelope) -> SigningResult<()> {
    let signature_base64 = envelope.signature.as_deref().ok_or(SigningError::MissingSignature)?;
    let verifying_key = verifying_key_from_base64(key_base64)?;
    let signing_bytes = envelope_signing_bytes(envelope)?;

    let signature_bytes = base64
        .decode(signature_base64)
        .map_err(|_| SigningError::InvalidSignature)?;
    let signature = Signature::from_bytes(&signature_bytes.try_into().map_err(|_| SigningError::InvalidSignature)?);

    verifying_key
        .verify(&signing_bytes, &signature)
        .map_err(|_| SigningError::InvalidSignature)
}

/// Helper to sign a JSON message payload
pub fn sign_json_payload(context: &SigningContext, payload: &serde_json::Value) -> SigningResult<String> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| SigningError::SigningFailed(format!("JSON serialization failed: {}", e)))?;

    context.sign(&json_bytes)
}

/// Helper to verify a JSON message payload
pub fn verify_json_payload(
    registry: &KeyRegistry,
    app_id: &str,
    payload: &serde_json::Value,
    signature: &str,
) -> SigningResult<()> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| SigningError::SigningFailed(format!("JSON serialization failed: {}", e)))?;

    registry.verify(app_id, &json_bytes, signature)
}

// Add base64 crate dependency
use base64::{engine::general_purpose::STANDARD as base64, Engine as _};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_generation_is_random_by_default() {
        let ctx1 = SigningContext::new("app1", "workspace1", "user1").unwrap();
        let ctx2 = SigningContext::new("app1", "workspace1", "user1").unwrap();

        // Public identifiers must not be enough to recreate an app's private key.
        assert_ne!(ctx1.verifying_key_base64(), ctx2.verifying_key_base64());
    }

    #[test]
    fn test_seeded_key_generation_is_deterministic() {
        let seed = [7u8; 32];
        let ctx1 = SigningContext::from_seed("app1", seed).unwrap();
        let ctx2 = SigningContext::from_seed("app1", seed).unwrap();

        assert_eq!(ctx1.verifying_key_base64(), ctx2.verifying_key_base64());
    }

    #[test]
    fn test_key_derivation_unique() {
        let ctx1 = SigningContext::new("app1", "workspace1", "user1").unwrap();
        let ctx2 = SigningContext::new("app2", "workspace1", "user1").unwrap();

        // Different app IDs should derive different keys
        assert_ne!(ctx1.verifying_key_base64(), ctx2.verifying_key_base64());
    }

    #[test]
    fn test_sign_and_verify() {
        let context = SigningContext::new("test_app", "test_workspace", "test_user").unwrap();
        let message = b"Hello, device sync!";

        // Sign message
        let signature = context.sign(message).unwrap();

        // Create registry and register the app
        let mut registry = KeyRegistry::new();
        registry.register(context.app_id().to_string(), context.verifying_key);

        // Verify signature
        assert!(registry.verify("test_app", message, &signature).is_ok());
    }

    #[test]
    fn test_verify_wrong_signature_fails() {
        let context = SigningContext::new("test_app", "test_workspace", "test_user").unwrap();
        let message = b"Original message";
        let signature = context.sign(message).unwrap();

        let mut registry = KeyRegistry::new();
        registry.register(context.app_id().to_string(), context.verifying_key);

        // Different message should fail verification
        let different_message = b"Modified message";
        assert!(registry.verify("test_app", different_message, &signature).is_err());
    }

    #[test]
    fn test_verify_wrong_app_fails() {
        let ctx1 = SigningContext::new("app1", "workspace1", "user1").unwrap();
        let ctx2 = SigningContext::new("app2", "workspace1", "user1").unwrap();

        let message = b"Test message";
        let signature = ctx1.sign(message).unwrap();

        let mut registry = KeyRegistry::new();
        registry.register(ctx1.app_id().to_string(), ctx1.verifying_key);
        registry.register(ctx2.app_id().to_string(), ctx2.verifying_key);

        // app2's key should not verify app1's signature
        assert!(registry.verify("app2", message, &signature).is_err());
    }

    #[test]
    fn test_sign_json_payload() {
        let context = SigningContext::new("test_app", "test_workspace", "test_user").unwrap();
        let payload = serde_json::json!({
            "docId": "doc123",
            "data": {"value": 42}
        });

        let signature = sign_json_payload(&context, &payload).unwrap();

        let mut registry = KeyRegistry::new();
        registry.register(context.app_id().to_string(), context.verifying_key);

        assert!(verify_json_payload(&registry, "test_app", &payload, &signature).is_ok());
    }

    #[test]
    fn test_register_base64_roundtrip() {
        let context = SigningContext::new("test_app", "test_workspace", "test_user").unwrap();
        let key_base64 = context.verifying_key_base64();

        let mut registry = KeyRegistry::new();
        registry.register_base64("test_app".to_string(), &key_base64).unwrap();

        let message = b"test";
        let signature = context.sign(message).unwrap();

        assert!(registry.verify("test_app", message, &signature).is_ok());
    }
}
