use jwst_auth::identity::IdentityManager;
use jwst_auth::storage::VaultStorage;
use std::sync::Arc;
use tempfile::TempDir;

#[tokio::test]
async fn test_identity_lifecycle() {
    // Create temp directory for test storage
    let temp = TempDir::new().unwrap();
    let storage = Arc::new(VaultStorage::new(temp.path().to_path_buf()));

    // Create identity manager with isolated storage
    let manager = IdentityManager::with_storage(storage);

    // Test passphrase and security questions
    let passphrase = "my-secure-passphrase-123!";
    let security_questions = vec![
        ("What is your favorite color?".to_string(), "blue".to_string()),
        ("What is your pet's name?".to_string(), "fluffy".to_string()),
    ];

    // Create identity
    let identity = manager
        .create_identity(passphrase, Some("Test User".to_string()), security_questions.clone())
        .await
        .unwrap();

    // Verify identity fields
    assert!(identity.identity_id.to_string().starts_with("did:octo:"));
    assert_eq!(identity.metadata.display_name, Some("Test User".to_string()));
    assert!(identity.master_key.is_some());
    assert!(identity.private_keys.is_some());
    assert!(identity.recovery_phrase.is_some());
    assert_eq!(identity.devices.len(), 1);

    let identity_id = identity.identity_id.clone();

    // Lock identity
    manager.lock_identity().await.unwrap();

    // Verify identity is locked
    assert!(manager.current_identity().await.is_none());

    // Unlock identity with correct passphrase
    let unlocked = manager.unlock_identity(&identity_id, passphrase).await.unwrap();

    assert_eq!(unlocked.identity_id, identity_id);
    assert_eq!(unlocked.metadata.display_name, Some("Test User".to_string()));

    // Try unlocking with wrong passphrase
    let wrong_result = manager.unlock_identity(&identity_id, "wrong-passphrase").await;

    assert!(wrong_result.is_err());

    // List identities
    let identities = manager.list_identities().await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0], identity_id);

    // Delete identity
    manager.delete_identity(&identity_id).await.unwrap();

    // Verify identity is deleted
    let identities = manager.list_identities().await.unwrap();
    assert_eq!(identities.len(), 0);

    // Try to unlock deleted identity
    let deleted_result = manager.unlock_identity(&identity_id, passphrase).await;

    assert!(deleted_result.is_err());
}

#[tokio::test]
async fn test_multiple_identities() {
    let temp = TempDir::new().unwrap();
    let storage = Arc::new(VaultStorage::new(temp.path().to_path_buf()));
    let manager = IdentityManager::with_storage(storage);

    // Create first identity
    let identity1 = manager
        .create_identity("password1", Some("User 1".to_string()), vec![])
        .await
        .unwrap();

    let id1 = identity1.identity_id.clone();

    // Lock first identity
    manager.lock_identity().await.unwrap();

    // Create second identity
    let identity2 = manager
        .create_identity("password2", Some("User 2".to_string()), vec![])
        .await
        .unwrap();

    let id2 = identity2.identity_id.clone();

    // List should show both identities
    let identities = manager.list_identities().await.unwrap();
    assert_eq!(identities.len(), 2);
    assert!(identities.contains(&id1));
    assert!(identities.contains(&id2));

    // Current identity should be identity2
    let current = manager.current_identity().await.unwrap();
    assert_eq!(current.identity_id, id2);

    // Switch to identity1
    manager.lock_identity().await.unwrap();
    manager.unlock_identity(&id1, "password1").await.unwrap();

    let current = manager.current_identity().await.unwrap();
    assert_eq!(current.identity_id, id1);

    // Clean up
    manager.delete_identity(&id1).await.unwrap();
    manager.delete_identity(&id2).await.unwrap();
}

#[tokio::test]
async fn test_recovery_phrase() {
    let temp = TempDir::new().unwrap();
    let storage = Arc::new(VaultStorage::new(temp.path().to_path_buf()));
    let manager = IdentityManager::with_storage(storage);

    // Create identity
    let identity = manager.create_identity("test-password", None, vec![]).await.unwrap();

    // Recovery phrase should be 24 words
    let recovery_phrase = identity.recovery_phrase.clone().unwrap();
    let words: Vec<&str> = recovery_phrase.split_whitespace().collect();
    assert_eq!(words.len(), 24);

    // Each word should be non-empty
    for word in words {
        assert!(!word.is_empty());
    }
}

#[tokio::test]
async fn test_security_questions() {
    let temp = TempDir::new().unwrap();
    let storage = Arc::new(VaultStorage::new(temp.path().to_path_buf()));
    let manager = IdentityManager::with_storage(storage);

    let questions = vec![
        ("Question 1?".to_string(), "answer1".to_string()),
        ("Question 2?".to_string(), "answer2".to_string()),
        ("Question 3?".to_string(), "answer3".to_string()),
    ];

    // Create identity with security questions
    let identity = manager
        .create_identity("password", Some("Test User".to_string()), questions.clone())
        .await
        .unwrap();

    // Security questions should be stored (but answers should be hashed)
    // This would require exposing the questions in the API
    // For now just verify the identity was created successfully
    assert!(identity.identity_id.to_string().starts_with("did:octo:"));
}
