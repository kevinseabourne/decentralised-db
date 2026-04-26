//! Hardware Key Authentication Support
//!
//! Implements YubiKey and FIDO2 hardware key authentication for enterprise security

use crate::error::{AuthError, Result};
use crate::types::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{info, warn};

/// Hardware key types supported
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum HardwareKeyType {
    YubiKey,
    FIDO2,
    SmartCard,
}

/// Hardware key registration data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareKeyRegistration {
    pub key_id: String,
    pub key_type: HardwareKeyType,
    pub public_key: Vec<u8>,
    pub attestation_cert: Option<Vec<u8>>,
    pub counter: u32,
    pub registered_at: chrono::DateTime<chrono::Utc>,
    pub label: String,
}

/// Hardware key manager for YubiKey and FIDO2 support
pub struct HardwareKeyManager {
    registrations: HashMap<String, Vec<HardwareKeyRegistration>>,
}

impl HardwareKeyManager {
    /// Create a new hardware key manager
    pub fn new() -> Result<Self> {
        Ok(Self {
            registrations: HashMap::new(),
        })
    }

    fn verify_yubikey_registration(&self, otp: &str) -> Result<()> {
        let _ = otp;
        warn!("YubiKey OTP verification is disabled in the secure runtime");
        Err(AuthError::HardwareKeyError(
            "YubiKey OTP verification is not supported in the secure runtime".into(),
        ))
    }

    fn verify_yubikey_authentication(&self, otp: &str, _identity_id: &IdentityId) -> Result<()> {
        let _ = otp;
        warn!("YubiKey OTP verification is disabled in the secure runtime");
        Err(AuthError::HardwareKeyError(
            "YubiKey OTP verification is not supported in the secure runtime".into(),
        ))
    }

    /// Register a new YubiKey for an identity
    pub async fn register_yubikey(
        &mut self,
        identity_id: &IdentityId,
        otp: &str,
        label: String,
    ) -> Result<HardwareKeyRegistration> {
        info!("Registering YubiKey");

        // Extract public ID from OTP (first 12 chars)
        if otp.len() < 44 {
            return Err(AuthError::HardwareKeyError(
                "Invalid YubiKey OTP format (must be 44 characters)".into(),
            ));
        }

        let public_id = &otp[..12];
        self.verify_yubikey_registration(otp)?;

        // Check if this key is already registered
        if let Some(keys) = self.registrations.get(&identity_id.to_string()) {
            if keys.iter().any(|k| k.key_id == public_id) {
                return Err(AuthError::HardwareKeyError("YubiKey already registered".into()));
            }
        }

        let registration = HardwareKeyRegistration {
            key_id: public_id.to_string(),
            key_type: HardwareKeyType::YubiKey,
            public_key: public_id.as_bytes().to_vec(),
            attestation_cert: None,
            counter: 0,
            registered_at: chrono::Utc::now(),
            label,
        };

        self.registrations
            .entry(identity_id.to_string())
            .or_default()
            .push(registration.clone());

        info!("YubiKey registered successfully");
        Ok(registration)
    }

    /// Authenticate with YubiKey OTP
    pub async fn authenticate_yubikey(&self, identity_id: &IdentityId, otp: &str) -> Result<()> {
        info!("Authenticating with YubiKey");

        // Validate OTP format
        if otp.len() != 44 {
            return Err(AuthError::HardwareKeyError(
                "Invalid YubiKey OTP format (must be 44 characters)".into(),
            ));
        }

        // Extract public ID from OTP
        let public_id = &otp[..12];

        // Get registered keys for this identity
        let keys = self
            .registrations
            .get(&identity_id.to_string())
            .ok_or_else(|| AuthError::HardwareKeyError("No hardware keys registered".into()))?;

        // Check if this key is registered
        let registered = keys
            .iter()
            .any(|k| k.key_type == HardwareKeyType::YubiKey && k.key_id == public_id);

        if !registered {
            return Err(AuthError::HardwareKeyError(format!(
                "YubiKey {} not registered for this identity",
                public_id
            )));
        }

        self.verify_yubikey_authentication(otp, identity_id)
    }

    /// List all registered hardware keys for an identity
    pub fn list_keys(&self, identity_id: &IdentityId) -> Vec<HardwareKeyInfo> {
        self.registrations
            .get(&identity_id.to_string())
            .map(|keys| {
                keys.iter()
                    .map(|k| HardwareKeyInfo {
                        key_id: k.key_id.clone(),
                        key_type: k.key_type.clone(),
                        label: k.label.clone(),
                        registered_at: k.registered_at,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Remove a hardware key for an identity
    pub fn remove_key(&mut self, identity_id: &IdentityId, key_id: &str) -> Result<()> {
        let keys = self
            .registrations
            .get_mut(&identity_id.to_string())
            .ok_or_else(|| AuthError::HardwareKeyError("No hardware keys registered".into()))?;

        let original_len = keys.len();
        keys.retain(|k| k.key_id != key_id);

        if keys.len() == original_len {
            return Err(AuthError::HardwareKeyError(format!(
                "Hardware key {} not found",
                key_id
            )));
        }

        info!("Hardware key removed");
        Ok(())
    }
}

/// Public info about a registered hardware key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareKeyInfo {
    pub key_id: String,
    pub key_type: HardwareKeyType,
    pub label: String,
    pub registered_at: chrono::DateTime<chrono::Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn yubikey_registration_fails_closed_without_compiled_support() {
        let mut manager = HardwareKeyManager::new().unwrap();
        let identity = IdentityId("did:octo:test".to_string());
        let otp = "cclgbghrtvjkcckdtnbgihlctjdidtknbfuujrtdthtd";

        let error = manager
            .register_yubikey(&identity, otp, "test".to_string())
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            AuthError::HardwareKeyError(message)
                if message == "YubiKey OTP verification is not supported in the secure runtime"
        ));
    }

    #[tokio::test]
    async fn yubikey_authentication_fails_closed_without_compiled_support() {
        let mut manager = HardwareKeyManager::new().unwrap();
        let identity = IdentityId("did:octo:test".to_string());
        let otp = "cclgbghrtvjkcckdtnbgihlctjdidtknbfuujrtdthtd";

        manager.registrations.insert(
            identity.to_string(),
            vec![HardwareKeyRegistration {
                key_id: otp[..12].to_string(),
                key_type: HardwareKeyType::YubiKey,
                public_key: otp.as_bytes()[..12].to_vec(),
                attestation_cert: None,
                counter: 0,
                registered_at: chrono::Utc::now(),
                label: "test".to_string(),
            }],
        );

        let error = manager.authenticate_yubikey(&identity, otp).await.unwrap_err();

        assert!(matches!(
            error,
            AuthError::HardwareKeyError(message)
                if message == "YubiKey OTP verification is not supported in the secure runtime"
        ));
    }
}
