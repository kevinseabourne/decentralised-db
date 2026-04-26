use ring::{aead::{Aad, LessSafeKey, Nonce, AES_256_GCM, NONCE_LEN}, rand::{SecureRandom, SystemRandom}};
use zeroize::{Zeroize, Zeroizing};
use tokio::task;

// High-level async wrapper for AES-GCM encryption with auto-nonce.
// Generic over input types for reusability (e.g., &[u8], Vec<u8>).
// Comments explain for junior devs: This prevents nonce reuse by generating fresh ones securely.
pub async fn encrypt<T: AsRef<[u8]> + Send + 'static>(key: &[u8; 32], plaintext: T) -> Result<Vec<u8>, anyhow::Error> {
    task::spawn_blocking(move || {
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes).map_err(|_| anyhow::anyhow!("RNG failure"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        
        let key = LessSafeKey::new(AES_256_GCM, key);
        let mut ciphertext = plaintext.as_ref().to_vec();
        key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut ciphertext)
            .map_err(|_| anyhow::anyhow!("Encryption failed"))?;
        
        // Prepend nonce to output for decryption
        let mut output = nonce.as_ref().to_vec();
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }).await?
}

// Similar decrypt function with zeroize for key handling.
// Zeroize ensures keys are wiped from memory after use to prevent leaks.
pub async fn decrypt<T: AsRef<[u8]> + Send + 'static>(mut key: Zeroizing<[u8; 32]>, ciphertext: T) -> Result<Vec<u8>, anyhow::Error> {
    task::spawn_blocking(move || {
        let data = ciphertext.as_ref();
        let (nonce_bytes, ct) = data.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce_bytes).map_err(|_| anyhow::anyhow!("Invalid nonce"))?;
        
        let key = LessSafeKey::new(AES_256_GCM, &*key);
        let mut plaintext = ct.to_vec();
        key.open_in_place(nonce, Aad::empty(), &mut plaintext)
            .map_err(|_| anyhow::anyhow!("Decryption failed"))?;
        
        Ok(plaintext)
    }).await?
    // Key is auto-zeroized on drop via Zeroizing
}

// Add more helpers as needed (e.g., key derivation, zero-copy streams).

#[cfg(test)]
mod tests {
    use super::*;
    use ring::constant_time::verify_slices_are_equal;
    
    #[test]
    fn test_constant_time() {
        let a = [1u8; 32];
        let b = [1u8; 32];
        verify_slices_are_equal(&a, &b).unwrap();  // Example check
    }
}

// For fuzz: Run with cargo fuzz (setup in Cargo.toml if needed)
fn fuzz_encrypt_decrypt(input: &[u8]) {
    let key = [0u8; 32];
    if let Ok(enc) = encrypt(&key, input).await {
        let _ = decrypt(Zeroizing::new(key), enc).await;
    }
}

// Optional quantum hybrid (add kyber dep if enabled)
#[cfg(feature = "quantum")]
use kyber;
