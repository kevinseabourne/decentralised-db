// Recovery phrase module for simplified account recovery
// Uses BIP39 mnemonics for familiar UX, integrates with password managers

use crate::crypto::{decrypt_data, derive_key_from_passphrase, encrypt_data, generate_salt};
use crate::error::AuthError;
use bip39::Mnemonic;
use chrono::{DateTime, Duration, Utc};
use rand::{thread_rng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Recovery phrase configuration
pub struct RecoveryConfig {
    /// Number of words in recovery phrase (12, 15, 18, 21, or 24)
    pub word_count: usize,
    /// Whether to require security questions after delay
    pub require_security_questions: bool,
    /// Delay before requiring security questions (default 48 hours)
    pub security_questions_delay: Duration,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            word_count: 24, // 256-bit entropy for maximum security
            require_security_questions: true,
            security_questions_delay: Duration::hours(48),
        }
    }
}

/// Recovery phrase with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryPhrase {
    /// The mnemonic phrase (encrypted when stored)
    #[serde(skip_serializing_if = "Option::is_none")]
    phrase: Option<String>,

    /// Encrypted phrase for storage
    phrase_encrypted: Option<Vec<u8>>,
    phrase_salt: Option<[u8; 32]>,
    phrase_nonce: Option<[u8; 24]>,

    /// User confirmations
    pub saved_confirmed: bool,
    pub save_method: Option<SaveMethod>,

    /// Metadata
    pub created_at: DateTime<Utc>,
    pub last_verified: Option<DateTime<Utc>>,
    pub recovery_test_completed: bool,
}

/// How the user saved their recovery phrase
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SaveMethod {
    PasswordManager(String), // Which password manager
    Downloaded,
    Written,
    Copied,
    QrCode,
    Unknown,
}

/// Security questions for additional recovery option
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityQuestions {
    pub questions: Vec<SecurityQuestion>,
    pub answers_hash: Vec<u8>,
    pub setup_at: DateTime<Utc>,
    pub reminder_snoozed_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityQuestion {
    pub question: String,
    pub answer_hash: Vec<u8>,
    pub hint: Option<String>,
}

/// Password manager detection result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordManagerInfo {
    pub name: String,
    pub deep_link: String,
    pub detected: bool,
}

impl RecoveryPhrase {
    /// Generate a new recovery phrase
    pub fn generate(config: &RecoveryConfig) -> Result<Self, AuthError> {
        // Determine entropy size based on word count
        let entropy_bytes = match config.word_count {
            12 => 16, // 128 bits
            15 => 20, // 160 bits
            18 => 24, // 192 bits
            21 => 28, // 224 bits
            24 => 32, // 256 bits
            _ => return Err(AuthError::ValidationFailed("Invalid word count".into())),
        };

        // Generate random entropy
        let mut entropy = vec![0u8; entropy_bytes];
        thread_rng().fill_bytes(&mut entropy);

        // Create mnemonic from entropy
        let mnemonic = Mnemonic::from_entropy(&entropy).map_err(|_| AuthError::KeyGenerationFailed)?;

        // Clear entropy
        entropy.zeroize();

        Ok(Self {
            phrase: Some(mnemonic.to_string()),
            phrase_encrypted: None,
            phrase_salt: None,
            phrase_nonce: None,
            saved_confirmed: false,
            save_method: None,
            created_at: Utc::now(),
            last_verified: None,
            recovery_test_completed: false,
        })
    }

    /// Encrypt the recovery phrase for storage
    pub fn encrypt(&mut self, password: &str) -> Result<(), AuthError> {
        if let Some(phrase) = &self.phrase {
            let salt = generate_salt();
            let key = derive_key_from_passphrase(password, &salt)?;

            let (encrypted, nonce) = encrypt_data(phrase.as_bytes(), &key)?;

            self.phrase_encrypted = Some(encrypted);
            self.phrase_salt = Some(salt);
            self.phrase_nonce = Some(nonce);

            // Clear plaintext phrase after encryption
            self.phrase = None;

            Ok(())
        } else {
            Err(AuthError::ValidationFailed("No phrase to encrypt".into()))
        }
    }

    /// Decrypt the recovery phrase
    pub fn decrypt(&mut self, password: &str) -> Result<String, AuthError> {
        match (&self.phrase_encrypted, &self.phrase_salt, &self.phrase_nonce) {
            (Some(encrypted), Some(salt), Some(nonce)) => {
                let key = derive_key_from_passphrase(password, salt)?;
                let decrypted = decrypt_data(encrypted, nonce, &key)?;
                let phrase = String::from_utf8(decrypted).map_err(|e| AuthError::DecryptionFailed(e.to_string()))?;

                // Temporarily store for use
                self.phrase = Some(phrase.clone());

                Ok(phrase)
            }
            _ => Err(AuthError::ValidationFailed("No encrypted phrase found".into())),
        }
    }

    /// Verify a recovery phrase matches
    pub fn verify(&self, input_phrase: &str) -> Result<bool, AuthError> {
        // Parse input phrase
        let input_mnemonic =
            Mnemonic::parse(input_phrase).map_err(|_| AuthError::ValidationFailed("Invalid recovery phrase".into()))?;

        // Compare with stored phrase (decrypt if needed)
        if let Some(phrase) = &self.phrase {
            Ok(phrase == &input_mnemonic.to_string())
        } else {
            // Would need password to decrypt and compare
            Err(AuthError::ValidationFailed(
                "Phrase is encrypted, password required".into(),
            ))
        }
    }

    /// Get phrase as word array for display
    pub fn get_words(&self) -> Option<Vec<String>> {
        self.phrase
            .as_ref()
            .map(|p| p.split_whitespace().map(|s| s.to_string()).collect())
    }

    /// Format phrase for clipboard/password manager
    pub fn format_for_clipboard(&self) -> Option<String> {
        self.phrase.clone()
    }

    /// Generate QR code data for password managers
    pub fn generate_qr_data(&self, user_id: &str) -> Option<String> {
        self.phrase.as_ref().map(|p| {
            serde_json::json!({
                "type": "recovery_phrase",
                "service": "DecentralisedDB",
                "user": user_id,
                "phrase": p,
                "version": 1,
                "created": self.created_at.to_rfc3339(),
            })
            .to_string()
        })
    }

    /// Mark phrase as saved
    pub fn confirm_saved(&mut self, method: SaveMethod) {
        self.saved_confirmed = true;
        self.save_method = Some(method);
        self.last_verified = Some(Utc::now());
    }
}

/// Detect installed password managers
pub fn detect_password_managers() -> Vec<PasswordManagerInfo> {
    let managers = vec![
        PasswordManagerInfo {
            name: "1Password".into(),
            deep_link: "onepassword://save".into(),
            detected: false, // Would check if app is installed
        },
        PasswordManagerInfo {
            name: "Bitwarden".into(),
            deep_link: "bitwarden://add-item".into(),
            detected: false,
        },
        PasswordManagerInfo {
            name: "LastPass".into(),
            deep_link: "lastpass://add".into(),
            detected: false,
        },
        PasswordManagerInfo {
            name: "Dashlane".into(),
            deep_link: "dashlane://add".into(),
            detected: false,
        },
        PasswordManagerInfo {
            name: "Apple Keychain".into(),
            deep_link: "".into(), // Uses system API
            detected: cfg!(target_os = "macos") || cfg!(target_os = "ios"),
        },
    ];

    // In production, would check if apps are installed
    // For now, return list with detection status
    managers
}

/// Generate deep link for password manager
pub fn generate_password_manager_link(
    manager: &PasswordManagerInfo,
    user_email: &str,
    password: &str,
    recovery_phrase: &str,
) -> String {
    // Format entry for password manager
    let entry = serde_json::json!({
        "title": "DecentralisedDB Account",
        "username": user_email,
        "password": password,
        "notes": format!("Recovery Phrase:\n{}\n\nSave this securely - it's the only way to recover your account if you forget your password.", recovery_phrase),
        "url": "https://decentralisedDB.app",
    });

    // Generate deep link based on manager
    match manager.name.as_str() {
        "1Password" => format!(
            "{}?entry={}",
            manager.deep_link,
            urlencoding::encode(&entry.to_string())
        ),
        "Bitwarden" => format!("{}?data={}", manager.deep_link, urlencoding::encode(&entry.to_string())),
        _ => manager.deep_link.clone(),
    }
}

/// Security reminder system
pub struct SecurityReminder {
    pub user_id: String,
    pub account_created: DateTime<Utc>,
    pub phrase_saved: bool,
    pub questions_setup: bool,
    pub last_reminder: Option<DateTime<Utc>>,
}

impl SecurityReminder {
    /// Check if reminders are needed
    pub fn check_reminders(&self) -> Vec<ReminderType> {
        let mut reminders = Vec::new();
        let now = Utc::now();
        let age = now - self.account_created;

        // Reminder to confirm phrase saved (after 24 hours)
        if !self.phrase_saved && age > Duration::hours(24) {
            reminders.push(ReminderType::ConfirmPhraseSaved);
        }

        // Reminder to set up security questions (after 48 hours)
        if !self.questions_setup && age > Duration::hours(48) {
            reminders.push(ReminderType::SetupSecurityQuestions);
        }

        // Monthly reminder to test recovery
        if let Some(last) = self.last_reminder {
            if now - last > Duration::days(30) {
                reminders.push(ReminderType::TestRecovery);
            }
        }

        reminders
    }
}

#[derive(Debug, Clone)]
pub enum ReminderType {
    ConfirmPhraseSaved,
    SetupSecurityQuestions,
    TestRecovery,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_recovery_phrase() {
        let config = RecoveryConfig::default();
        let phrase = RecoveryPhrase::generate(&config).unwrap();

        assert!(phrase.phrase.is_some());
        let words = phrase.get_words().unwrap();
        assert_eq!(words.len(), config.word_count);
    }

    #[test]
    fn test_encrypt_decrypt_phrase() {
        let config = RecoveryConfig::default();
        let mut phrase = RecoveryPhrase::generate(&config).unwrap();
        let original = phrase.phrase.clone().unwrap();

        // Encrypt
        phrase.encrypt("test_password").unwrap();
        assert!(phrase.phrase.is_none());
        assert!(phrase.phrase_encrypted.is_some());

        // Decrypt
        let decrypted = phrase.decrypt("test_password").unwrap();
        assert_eq!(decrypted, original);
    }

    #[test]
    fn test_verify_phrase() {
        let config = RecoveryConfig::default();
        let phrase = RecoveryPhrase::generate(&config).unwrap();
        let phrase_string = phrase.phrase.clone().unwrap();

        assert!(phrase.verify(&phrase_string).unwrap());
        assert!(!phrase.verify("wrong phrase here").unwrap_or(false));
    }

    #[test]
    fn test_password_manager_detection() {
        let managers = detect_password_managers();
        assert!(!managers.is_empty());

        // On macOS, Apple Keychain should be detected
        #[cfg(target_os = "macos")]
        {
            let keychain = managers.iter().find(|m| m.name == "Apple Keychain");
            assert!(keychain.unwrap().detected);
        }
    }
}
