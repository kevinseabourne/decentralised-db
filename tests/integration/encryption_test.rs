//! Enterprise-Grade Integration Tests for Zero-Knowledge Encryption
//! 
//! These tests verify the complete encryption pipeline works correctly
//! under various conditions including edge cases and failure scenarios.

use jwst_cloud::{
    document_storage_zk::{DocumentMetadata, ZeroKnowledgeDocumentStorage},
    key_vault::{KeyVault, KeyAlgorithm},
    zero_knowledge::{ZeroKnowledgeEncryption},
};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;
use chrono::Utc;

/// Test configuration for consistent test behavior
struct TestConfig {
    test_user_id: Uuid,
    test_passphrase: String,
    test_workspace: String,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            test_user_id: Uuid::new_v4(),
            test_passphrase: "test-passphrase-".to_string() + &Uuid::new_v4().to_string(),
            test_workspace: "test-workspace-".to_string() + &Uuid::new_v4().to_string(),
        }
    }
}

// ============ Core Encryption Tests ============

#[tokio::test]
async fn test_zero_knowledge_encryption_full_cycle() {
    let config = TestConfig::default();
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    
    // Test data
    let sensitive_data = b"This is highly sensitive medical data that must be protected";
    
    // Initialize user
    service.initialize_user(config.test_user_id, &config.test_passphrase)
        .await
        .expect("Failed to initialize user");
    
    // Derive user key
    let user_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).expect("Failed to derive key");
    
    // Encrypt data
    let encrypted_blob = service.encrypt_for_cloud(sensitive_data, &user_key)
        .expect("Failed to encrypt data");
    
    // Verify encryption
    assert_ne!(encrypted_blob.ciphertext, base64::encode(sensitive_data));
    assert!(encrypted_blob.metadata.zero_knowledge);
    assert_eq!(encrypted_blob.original_size, sensitive_data.len());
    
    // Decrypt data
    let decrypted = service.decrypt_from_cloud(&encrypted_blob, &user_key)
        .expect("Failed to decrypt data");
    
    assert_eq!(sensitive_data.to_vec(), decrypted);
    
    // Verify wrong passphrase fails
    let wrong_key = ZeroKnowledgeEncryption::derive_user_key(
        "wrong-passphrase",
        config.test_user_id
    ).expect("Failed to derive wrong key");
    
    let decrypt_result = service.decrypt_from_cloud(&encrypted_blob, &wrong_key);
    assert!(decrypt_result.is_err(), "Decryption should fail with wrong key");
}

#[tokio::test]
async fn test_admin_cannot_decrypt_user_data() {
    let config = TestConfig::default();
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    
    let user_data = b"User's private diary entry";
    
    // User encrypts their data
    service.initialize_user(config.test_user_id, &config.test_passphrase).await.unwrap();
    let user_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).unwrap();
    
    let encrypted = service.encrypt_for_cloud(user_data, &user_key).unwrap();
    
    // Simulate admin trying to decrypt without passphrase
    // Admin might have a different user ID or master key
    let admin_id = Uuid::new_v4();
    let admin_passphrase = "admin-master-key";
    let admin_key = ZeroKnowledgeEncryption::derive_user_key(admin_passphrase, admin_id).unwrap();
    
    // Admin CANNOT decrypt user data
    let admin_decrypt_result = service.decrypt_from_cloud(&encrypted, &admin_key);
    assert!(admin_decrypt_result.is_err(), "Admin should NOT be able to decrypt user data");
    
    // Verify the encryption proof
    let proof = service.generate_proof(&encrypted);
    assert!(!proof.admin_can_read, "Proof must show admin cannot read");
    assert!(proof.is_encrypted);
}

// ============ Document Storage Tests ============

#[tokio::test]
async fn test_document_storage_encryption() {
    let storage = ZeroKnowledgeDocumentStorage::new().await
        .expect("Failed to create storage");
    
    let config = TestConfig::default();
    
    // Create test document
    let metadata = DocumentMetadata {
        document_id: Uuid::new_v4(),
        workspace_id: config.test_workspace.clone(),
        owner_id: config.test_user_id.to_string(),
        title: "Test Document".to_string(),
        document_type: "text".to_string(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        size_bytes: 1024,
        is_shared: false,
        collaborators: vec![],
    };
    
    let content = b"This is the document content that should be encrypted";
    
    // Store document
    storage.store_document(&metadata, content, &config.test_passphrase)
        .await
        .expect("Failed to store document");
    
    // Retrieve document
    let retrieved = storage.get_document(
        metadata.document_id,
        &config.test_user_id.to_string(),
        &config.test_passphrase
    ).await.expect("Failed to retrieve document");
    
    assert!(retrieved.is_some());
    let (retrieved_meta, retrieved_content) = retrieved.unwrap();
    
    assert_eq!(metadata.document_id, retrieved_meta.document_id);
    assert_eq!(content.to_vec(), retrieved_content);
    
    // Try with wrong passphrase
    let wrong_result = storage.get_document(
        metadata.document_id,
        &config.test_user_id.to_string(),
        "wrong-passphrase"
    ).await;
    
    assert!(wrong_result.is_err(), "Should fail with wrong passphrase");
}

// ============ Key Vault Tests ============

#[tokio::test]
async fn test_key_vault_security() {
    let vault = KeyVault::new().await.expect("Failed to create vault");
    let config = TestConfig::default();
    
    // Generate a data encryption key
    let data_key = vec![0u8; 32]; // 256-bit key
    
    // Derive user's wrapping key from passphrase
    let salt = KeyVault::generate_salt();
    let algorithm = KeyAlgorithm::default();
    let wrapping_key = KeyVault::derive_key_from_passphrase(
        &config.test_passphrase,
        &salt,
        &algorithm
    ).expect("Failed to derive wrapping key");
    
    // Wrap the data key
    let wrapped = KeyVault::wrap_key(&data_key, &wrapping_key)
        .expect("Failed to wrap key");
    
    // Store wrapped key
    vault.store_wrapped_key(config.test_user_id, &wrapped)
        .await
        .expect("Failed to store wrapped key");
    
    // Retrieve wrapped key
    let retrieved = vault.get_wrapped_key(config.test_user_id)
        .await
        .expect("Failed to retrieve key")
        .expect("Key should exist");
    
    // Unwrap with correct passphrase
    let unwrap_key = KeyVault::derive_key_from_passphrase(
        &config.test_passphrase,
        &salt,
        &algorithm
    ).expect("Failed to derive unwrap key");
    
    let unwrapped = KeyVault::unwrap_key(&retrieved, &unwrap_key)
        .expect("Failed to unwrap key");
    
    assert_eq!(data_key, unwrapped);
    
    // Try unwrapping with wrong passphrase
    let wrong_key = KeyVault::derive_key_from_passphrase(
        "wrong-passphrase",
        &salt,
        &algorithm
    ).expect("Failed to derive wrong key");
    
    let wrong_result = KeyVault::unwrap_key(&retrieved, &wrong_key);
    assert!(wrong_result.is_err(), "Should fail with wrong passphrase");
}

// ============ Stress Tests ============

#[tokio::test]
async fn test_concurrent_encryption_operations() {
    let service = Arc::new(ZeroKnowledgeEncryption::new().await.unwrap());
    let config = Arc::new(TestConfig::default());
    
    // Initialize user once
    service.initialize_user(config.test_user_id, &config.test_passphrase)
        .await
        .expect("Failed to initialize user");
    
    // Spawn multiple concurrent encryption tasks
    let mut handles = vec![];
    
    for i in 0..100 {
        let service_clone = Arc::clone(&service);
        let config_clone = Arc::clone(&config);
        
        let handle = tokio::spawn(async move {
            let data = format!("Concurrent test data {}", i);
            let user_key = ZeroKnowledgeEncryption::derive_user_key(
                &config_clone.test_passphrase,
                config_clone.test_user_id
            ).expect("Failed to derive key");
            
            let encrypted = service_clone.encrypt_for_cloud(data.as_bytes(), &user_key)
                .expect("Failed to encrypt");
            
            let decrypted = service_clone.decrypt_from_cloud(&encrypted, &user_key)
                .expect("Failed to decrypt");
            
            assert_eq!(data.as_bytes(), decrypted.as_slice());
        });
        
        handles.push(handle);
    }
    
    // Wait for all tasks to complete
    for handle in handles {
        handle.await.expect("Task failed");
    }
}

// ============ Edge Cases ============

#[tokio::test]
async fn test_empty_data_encryption() {
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    let config = TestConfig::default();
    
    service.initialize_user(config.test_user_id, &config.test_passphrase).await.unwrap();
    let user_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).unwrap();
    
    // Test empty data
    let empty_data = b"";
    let encrypted = service.encrypt_for_cloud(empty_data, &user_key).unwrap();
    let decrypted = service.decrypt_from_cloud(&encrypted, &user_key).unwrap();
    
    assert_eq!(empty_data.to_vec(), decrypted);
}

#[tokio::test]
async fn test_large_data_encryption() {
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    let config = TestConfig::default();
    
    service.initialize_user(config.test_user_id, &config.test_passphrase).await.unwrap();
    let user_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).unwrap();
    
    // Test 10MB of data
    let large_data = vec![42u8; 10 * 1024 * 1024];
    let encrypted = service.encrypt_for_cloud(&large_data, &user_key).unwrap();
    
    assert_eq!(encrypted.original_size, large_data.len());
    
    let decrypted = service.decrypt_from_cloud(&encrypted, &user_key).unwrap();
    assert_eq!(large_data, decrypted);
}

// ============ Security Tests ============

#[tokio::test]
async fn test_timing_attack_resistance() {
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    let config = TestConfig::default();
    
    service.initialize_user(config.test_user_id, &config.test_passphrase).await.unwrap();
    
    // Measure time for correct passphrase
    let start_correct = std::time::Instant::now();
    let correct_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).unwrap();
    let correct_duration = start_correct.elapsed();
    
    // Measure time for incorrect passphrase
    let start_wrong = std::time::Instant::now();
    let wrong_key = ZeroKnowledgeEncryption::derive_user_key(
        "wrong-passphrase-that-is-different",
        config.test_user_id
    ).unwrap();
    let wrong_duration = start_wrong.elapsed();
    
    // Times should be similar (within 20%) to prevent timing attacks
    let diff = (correct_duration.as_millis() as f64 - wrong_duration.as_millis() as f64).abs();
    let avg = (correct_duration.as_millis() + wrong_duration.as_millis()) as f64 / 2.0;
    let percent_diff = (diff / avg) * 100.0;
    
    assert!(
        percent_diff < 20.0,
        "Key derivation time difference too large: {}%",
        percent_diff
    );
}

// ============ Recovery Tests ============

#[tokio::test]
async fn test_key_rotation() {
    let vault = KeyVault::new().await.unwrap();
    let config = TestConfig::default();
    
    let old_passphrase = &config.test_passphrase;
    let new_passphrase = "new-secure-passphrase-2024";
    
    // Initial key setup
    let data_key = vec![1u8; 32];
    let salt = KeyVault::generate_salt();
    let algorithm = KeyAlgorithm::default();
    
    let old_wrapping_key = KeyVault::derive_key_from_passphrase(
        old_passphrase,
        &salt,
        &algorithm
    ).unwrap();
    
    let wrapped = KeyVault::wrap_key(&data_key, &old_wrapping_key).unwrap();
    vault.store_wrapped_key(config.test_user_id, &wrapped).await.unwrap();
    
    // Rotate key
    vault.rotate_user_key(
        config.test_user_id,
        old_passphrase,
        new_passphrase
    ).await.expect("Failed to rotate key");
    
    // Verify old passphrase no longer works
    let retrieved = vault.get_wrapped_key(config.test_user_id).await.unwrap().unwrap();
    let old_key_attempt = KeyVault::derive_key_from_passphrase(
        old_passphrase,
        &salt,
        &algorithm
    ).unwrap();
    
    assert!(
        KeyVault::unwrap_key(&retrieved, &old_key_attempt).is_err(),
        "Old passphrase should not work after rotation"
    );
}

// ============ Performance Tests ============

#[tokio::test]
async fn test_encryption_performance() {
    let service = ZeroKnowledgeEncryption::new().await.unwrap();
    let config = TestConfig::default();
    
    service.initialize_user(config.test_user_id, &config.test_passphrase).await.unwrap();
    let user_key = ZeroKnowledgeEncryption::derive_user_key(
        &config.test_passphrase,
        config.test_user_id
    ).unwrap();
    
    // Test data sizes
    let sizes = vec![
        1024,           // 1 KB
        10 * 1024,      // 10 KB
        100 * 1024,     // 100 KB
        1024 * 1024,    // 1 MB
    ];
    
    for size in sizes {
        let data = vec![0u8; size];
        let start = std::time::Instant::now();
        
        let encrypted = service.encrypt_for_cloud(&data, &user_key).unwrap();
        let encrypt_time = start.elapsed();
        
        let start = std::time::Instant::now();
        let _decrypted = service.decrypt_from_cloud(&encrypted, &user_key).unwrap();
        let decrypt_time = start.elapsed();
        
        println!(
            "Size: {} KB | Encrypt: {:?} | Decrypt: {:?}",
            size / 1024,
            encrypt_time,
            decrypt_time
        );
        
        // Performance assertions (adjust based on your requirements)
        assert!(
            encrypt_time.as_millis() < 100,
            "Encryption too slow for {} bytes: {:?}",
            size,
            encrypt_time
        );
        assert!(
            decrypt_time.as_millis() < 100,
            "Decryption too slow for {} bytes: {:?}",
            size,
            decrypt_time
        );
    }
}