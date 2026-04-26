/// Passphrase derivation using Argon2id
///
/// Derives a master key from a user's passphrase using Argon2id,
/// which is resistant to GPU/ASIC attacks.
///
/// ## Security Parameters
///
/// - **Algorithm**: Argon2id (hybrid mode)
/// - **Memory**: 64 MB (65536 KB)
/// - **Iterations**: 3
/// - **Parallelism**: 4 threads
/// - **Output**: 32 bytes (256 bits)
///
/// These parameters provide strong security while maintaining
/// reasonable performance on commodity hardware (~100-500ms).
use argon2::{password_hash::SaltString, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::{IdentityError, Result};

/// Passphrase derivation configuration
#[derive(Debug, Clone)]
pub struct PassphraseDerivation {
    /// Memory cost in KB (default: 65536 = 64 MB)
    pub memory_cost: u32,
    /// Time cost (iterations, default: 3)
    pub time_cost: u32,
    /// Parallelism (threads, default: 4)
    pub parallelism: u32,
}

impl Default for PassphraseDerivation {
    fn default() -> Self {
        Self {
            memory_cost: 65536, // 64 MB
            time_cost: 3,
            parallelism: 4,
        }
    }
}

impl PassphraseDerivation {
    /// Derives a 32-byte master key from a passphrase
    ///
    /// # Arguments
    ///
    /// * `passphrase` - User's passphrase (should be strong)
    /// * `salt` - Optional salt (if None, generates random salt)
    ///
    /// # Returns
    ///
    /// Returns `(master_key, salt)` tuple where:
    /// - `master_key`: 32-byte key (auto-zeroized on drop)
    /// - `salt`: Salt used (store this for later derivation)
    ///
    /// # Security
    ///
    /// - The master key is wrapped in `Zeroizing` to ensure it's
    ///   wiped from memory when dropped
    /// - Never log or store the passphrase or master key
    /// - Always use the same salt for the same user
    ///
    /// # Example
    ///
    /// ```rust
    /// use jwst_core::identity::PassphraseDerivation;
    ///
    /// # async fn run() -> jwst_core::identity::Result<()> {
    /// let config = PassphraseDerivation::default();
    /// let (key, salt) = config.derive("my-secure-passphrase", None).await?;
    /// # let _ = (&*key, salt);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn derive(&self, passphrase: &str, salt: Option<&str>) -> Result<(Zeroizing<[u8; 32]>, String)> {
        // Validate passphrase
        if passphrase.is_empty() {
            return Err(IdentityError::InvalidPassphrase(
                "Passphrase cannot be empty".to_string(),
            ));
        }

        if passphrase.len() < 8 {
            return Err(IdentityError::InvalidPassphrase(
                "Passphrase must be at least 8 characters".to_string(),
            ));
        }

        // Get or generate salt
        let salt = match salt {
            Some(s) => {
                SaltString::from_b64(s).map_err(|e| IdentityError::CryptoError(format!("Invalid salt: {}", e)))?
            }
            None => {
                // Use argon2's built-in random generator
                use argon2::password_hash::rand_core::OsRng;
                SaltString::generate(&mut OsRng)
            }
        };

        // Configure Argon2id
        let params = Params::new(
            self.memory_cost,
            self.time_cost,
            self.parallelism,
            Some(32), // Output length: 32 bytes
        )
        .map_err(|e| IdentityError::CryptoError(format!("Invalid params: {}", e)))?;

        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, params);

        // Derive key (blocking operation, run in thread pool)
        let passphrase = passphrase.to_string();
        let salt_string = salt.to_string();

        tokio::task::spawn_blocking(move || {
            let mut output = Zeroizing::new([0u8; 32]);

            argon2
                .hash_password_into(passphrase.as_bytes(), salt_string.as_bytes(), &mut *output)
                .map_err(|e| IdentityError::CryptoError(format!("Key derivation failed: {}", e)))?;

            Ok((output, salt_string))
        })
        .await
        .map_err(|e| IdentityError::CryptoError(format!("Task join error: {}", e)))?
    }

    /// Derives a key with custom parameters (advanced usage)
    pub fn with_custom_params(memory_kb: u32, iterations: u32, parallelism: u32) -> Self {
        Self {
            memory_cost: memory_kb,
            time_cost: iterations,
            parallelism,
        }
    }

    /// Fast derivation for testing (NOT FOR PRODUCTION)
    #[cfg(test)]
    pub fn fast_test() -> Self {
        Self {
            memory_cost: 1024, // 1 MB
            time_cost: 1,
            parallelism: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_derive_with_passphrase() {
        let config = PassphraseDerivation::fast_test();
        let (key, salt) = config.derive("test-passphrase", None).await.unwrap();

        assert_eq!(key.len(), 32);
        assert!(!salt.is_empty());

        // Verify deterministic derivation with same salt
        let (key2, _) = config.derive("test-passphrase", Some(&salt)).await.unwrap();
        assert_eq!(&*key, &*key2);
    }

    #[tokio::test]
    async fn test_different_passphrases_different_keys() {
        use argon2::password_hash::rand_core::OsRng;

        let config = PassphraseDerivation::fast_test();
        let salt_str = SaltString::generate(&mut OsRng).to_string();

        let (key1, _) = config.derive("passphrase1", Some(&salt_str)).await.unwrap();
        let (key2, _) = config.derive("passphrase2", Some(&salt_str)).await.unwrap();

        assert_ne!(&*key1, &*key2);
    }

    #[tokio::test]
    async fn test_empty_passphrase_fails() {
        let config = PassphraseDerivation::default();
        let result = config.derive("", None).await;

        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), IdentityError::InvalidPassphrase(_)));
    }

    #[tokio::test]
    async fn test_short_passphrase_fails() {
        let config = PassphraseDerivation::default();
        let result = config.derive("short", None).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_key_is_zeroized() {
        use zeroize::Zeroize;

        let config = PassphraseDerivation::fast_test();
        let (mut key, _) = config.derive("test-passphrase-long", None).await.unwrap();

        // Manually zeroize to test
        key.zeroize();
        assert_eq!(&*key, &[0u8; 32]);
    }
}
