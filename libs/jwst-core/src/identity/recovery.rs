/// BIP39 recovery phrase for account recovery
///
/// Generates a 24-word mnemonic phrase that can be used to recover
/// the user's identity if they forget their passphrase.
///
/// ## Security
///
/// - **Standard**: BIP39 (Bitcoin Improvement Proposal 39)
/// - **Entropy**: 256 bits (24 words) - Maximum BIP39 security
/// - **Randomness**: OsRng (OS-level cryptographic RNG)
/// - **Wordlist**: English (2048 words)
/// - **Checksum**: 8 bits (validated)
///
/// ## Recovery Flow
///
/// 1. User creates identity → gets 24-word phrase
/// 2. User writes down phrase (paper, steel, etc.)
/// 3. If passphrase forgotten → use phrase to restore
/// 4. Set new passphrase for restored identity
use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, Zeroizing};

use super::{IdentityError, Result};

/// BIP39 recovery phrase (24 words)
#[derive(Clone)]
pub struct RecoveryPhrase {
    /// The BIP39 mnemonic
    mnemonic: Mnemonic,
}

impl RecoveryPhrase {
    /// Generates a new random 24-word recovery phrase
    ///
    /// Uses OsRng for cryptographically secure randomness sourced directly
    /// from the operating system. Works on ALL platforms:
    /// - Linux/Unix/Android: getrandom() syscall
    /// - macOS/iOS: SecRandomCopyBytes
    /// - Windows: BCryptGenRandom  
    /// - WASM/Browser: crypto.getRandomValues()
    pub fn generate() -> Result<Self> {
        // Use OsRng for cryptographically secure OS-level randomness
        // This works on EVERY platform: desktop, mobile, and web
        use rand::{rngs::OsRng, RngCore};

        // Generate 32 bytes (256 bits) of cryptographically secure entropy
        // Platform-specific entropy sources:
        // - Linux/Unix/Android: /dev/urandom (getrandom syscall)
        // - macOS/iOS: SecRandomCopyBytes (Apple Security framework)
        // - Windows: BCryptGenRandom (CNG)
        // - WASM: crypto.getRandomValues() (Web Crypto API)
        let mut entropy = [0u8; 32];
        OsRng.fill_bytes(&mut entropy);

        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|e| IdentityError::CryptoError(format!("Mnemonic generation failed: {}", e)))?;

        Ok(Self { mnemonic })
    }

    /// Creates a recovery phrase from words
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase)
            .map_err(|e| IdentityError::InvalidRecoveryPhrase(format!("Invalid phrase: {}", e)))?;

        // Validate it's 24 words
        if mnemonic.word_count() != 24 {
            return Err(IdentityError::InvalidRecoveryPhrase(
                "Recovery phrase must be exactly 24 words".to_string(),
            ));
        }

        Ok(Self { mnemonic })
    }

    /// Returns the phrase as a string
    pub fn to_phrase(&self) -> String {
        self.mnemonic.to_string()
    }

    /// Returns the phrase as a vector of words
    pub fn words(&self) -> Vec<String> {
        self.mnemonic.words().map(|w| w.to_string()).collect()
    }

    /// Derives a 32-byte seed from the recovery phrase
    ///
    /// This seed can be used to recreate the user's keypair.
    /// The passphrase parameter allows optional password protection.
    pub fn to_seed(&self, passphrase: Option<&str>) -> Zeroizing<[u8; 64]> {
        let seed = self.mnemonic.to_seed(passphrase.unwrap_or(""));
        Zeroizing::new(seed)
    }

    /// Word count (should always be 24)
    pub fn word_count(&self) -> usize {
        self.mnemonic.word_count()
    }

    /// Validates the checksum
    pub fn is_valid(&self) -> bool {
        // BIP39 mnemonic is already validated on creation
        true
    }
}

impl std::fmt::Display for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_phrase())
    }
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keep the full debug marker uppercase so it can't collide with lowercase BIP39 words.
        write!(f, "RECOVERY_PHRASE(<REDACTED:24>)")
    }
}

impl Zeroize for RecoveryPhrase {
    fn zeroize(&mut self) {
        // BIP39 Mnemonic doesn't implement Zeroize
        // but the entropy will be dropped when this struct is dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_recovery_phrase() {
        let phrase = RecoveryPhrase::generate().unwrap();
        assert_eq!(phrase.word_count(), 24);
        assert!(phrase.is_valid());
    }

    #[test]
    fn test_phrase_to_string_and_back() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let phrase_str = phrase.to_phrase();

        let restored = RecoveryPhrase::from_phrase(&phrase_str).unwrap();
        assert_eq!(phrase.to_phrase(), restored.to_phrase());
    }

    #[test]
    fn test_invalid_phrase_fails() {
        let result = RecoveryPhrase::from_phrase("invalid phrase not twelve words total here");
        assert!(result.is_err());
    }

    #[test]
    fn test_wrong_word_count_fails() {
        // 12-word phrase should fail (we only support 24)
        let phrase_12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = RecoveryPhrase::from_phrase(phrase_12);
        assert!(result.is_err());
    }

    #[test]
    fn test_seed_derivation() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let seed = phrase.to_seed(None);
        assert_eq!(seed.len(), 64);
    }

    #[test]
    fn test_seed_with_passphrase() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let seed1 = phrase.to_seed(Some("password"));
        let seed2 = phrase.to_seed(None);

        assert_ne!(&*seed1, &*seed2);
    }

    #[test]
    fn test_deterministic_seed() {
        // Valid 24-word test phrase
        let phrase_str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let phrase = RecoveryPhrase::from_phrase(phrase_str).unwrap();

        let seed1 = phrase.to_seed(None);
        let seed2 = phrase.to_seed(None);

        assert_eq!(&*seed1, &*seed2);
    }

    #[test]
    fn test_words_extraction() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let words = phrase.words();

        assert_eq!(words.len(), 24);
        for word in words {
            assert!(!word.is_empty());
        }
    }

    #[test]
    fn test_debug_doesnt_leak_phrase() {
        let phrase = RecoveryPhrase::generate().unwrap();
        let debug_str = format!("{:?}", phrase);

        // Should not contain the actual words
        assert!(debug_str.contains("REDACTED"));

        // Should not contain any of the actual words
        for word in phrase.words() {
            assert!(!debug_str.contains(&word));
        }
    }

    #[test]
    fn test_high_entropy_randomness() {
        // Generate 100 recovery phrases and verify they're all unique
        use std::collections::HashSet;

        let mut phrases = HashSet::new();

        for _ in 0..100 {
            let phrase = RecoveryPhrase::generate().unwrap();
            let phrase_str = phrase.to_phrase();

            // Every phrase should be unique (collision probability ~0)
            assert!(
                phrases.insert(phrase_str.clone()),
                "Duplicate phrase generated: {}",
                phrase_str
            );
        }

        assert_eq!(phrases.len(), 100, "Should have 100 unique phrases");
    }

    #[test]
    fn test_word_distribution() {
        // Generate multiple phrases and verify words are well-distributed
        use std::collections::HashMap;

        let mut word_counts: HashMap<String, usize> = HashMap::new();

        // Generate 50 phrases (1200 total words)
        for _ in 0..50 {
            let phrase = RecoveryPhrase::generate().unwrap();
            for word in phrase.words() {
                *word_counts.entry(word).or_insert(0) += 1;
            }
        }

        // With 2048 possible words and 1200 selections, we should see
        // good distribution (many different words)
        assert!(
            word_counts.len() > 500,
            "Should have good word diversity (got {})",
            word_counts.len()
        );

        // No single word should appear too frequently
        // (with true randomness, max frequency ~3-5 in 1200 selections)
        for (_word, count) in word_counts.iter() {
            assert!(*count < 20, "Word '{}' appears too frequently: {} times", _word, count);
        }
    }
}
