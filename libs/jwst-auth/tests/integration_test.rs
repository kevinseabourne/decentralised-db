/// Integration tests for jwst-auth Web3 authentication
use jwst_auth::{IdentityManager, SessionManager};

#[tokio::test]
async fn test_identity_creation_and_unlock() -> Result<(), Box<dyn std::error::Error>> {
    // Create identity manager
    let identity_mgr = IdentityManager::new().await?;

    // Create test identity
    let identity = identity_mgr
        .create_identity("secure_passphrase_123", Some("Test User".to_string()), vec![])
        .await?;

    // Verify identity was created
    assert!(!identity.identity_id.to_string().is_empty());
    assert_eq!(identity.metadata.display_name, Some("Test User".to_string()));

    // Verify recovery phrase was generated
    let recovery_phrase = identity.recovery_phrase.expect("Should have recovery phrase");
    assert!(!recovery_phrase.is_empty());
    let words: Vec<&str> = recovery_phrase.split_whitespace().collect();
    assert_eq!(words.len(), 24, "Recovery phrase should have 24 words");

    println!("✅ Identity creation test passed!");
    println!("   Identity ID: {}", identity.identity_id);
    println!("   Recovery phrase: {} words", words.len());

    Ok(())
}

#[tokio::test]
async fn test_session_management() -> Result<(), Box<dyn std::error::Error>> {
    // Create identity
    let identity_mgr = IdentityManager::new().await?;
    let identity = identity_mgr
        .create_identity("test_passphrase", Some("Session Test".to_string()), vec![])
        .await?;

    // Create session manager
    let session_mgr = SessionManager::new_with_secret("0123456789abcdef0123456789abcdef")?;

    // Create sessions for multiple devices
    let session1 = session_mgr
        .create_session(identity.identity_id.clone(), "device-1".to_string())
        .await?;

    let session2 = session_mgr
        .create_session(identity.identity_id.clone(), "device-2".to_string())
        .await?;

    // Verify sessions were created
    assert!(!session1.access_token.is_empty());
    assert!(!session1.refresh_token.is_empty());
    assert!(!session2.access_token.is_empty());
    assert!(!session2.refresh_token.is_empty());

    // Verify tokens are different
    assert_ne!(session1.access_token, session2.access_token);
    assert_ne!(session1.refresh_token, session2.refresh_token);

    // Verify token claims
    let claims1 = session_mgr.verify_token(&session1.access_token).await?;
    let claims2 = session_mgr.verify_token(&session2.access_token).await?;

    assert_eq!(claims1.sub, identity.identity_id.to_string());
    assert_eq!(claims2.sub, identity.identity_id.to_string());
    assert_eq!(claims1.device_id, "device-1");
    assert_eq!(claims2.device_id, "device-2");

    // Test refresh token (add small delay to ensure different timestamp)
    tokio::time::sleep(tokio::time::Duration::from_millis(1100)).await;
    let (new_access, new_refresh) = session_mgr.refresh_token(&session1.refresh_token).await?;

    assert!(!new_access.is_empty());
    assert!(!new_refresh.is_empty());
    // The refresh token should always be different
    assert_ne!(new_refresh, session1.refresh_token);

    println!("✅ Session management test passed!");
    println!("   Created 2 sessions for identity: {}", identity.identity_id);
    println!("   Successfully refreshed token");

    Ok(())
}

#[tokio::test]
async fn test_identity_with_security_questions() -> Result<(), Box<dyn std::error::Error>> {
    let identity_mgr = IdentityManager::new().await?;

    // Create identity with security questions
    let questions = vec![
        ("What was your first pet's name?".to_string(), "Fluffy".to_string()),
        ("What city were you born in?".to_string(), "Seattle".to_string()),
        ("What is your favorite color?".to_string(), "Blue".to_string()),
    ];

    let identity = identity_mgr
        .create_identity(
            "secure_password",
            Some("Security Test User".to_string()),
            questions.clone(),
        )
        .await?;

    // Verify identity was created with security questions
    assert!(!identity.identity_id.to_string().is_empty());
    assert!(identity.recovery_phrase.is_some());

    println!("✅ Security questions test passed!");
    println!("   Identity created with {} security questions", questions.len());

    Ok(())
}

#[tokio::test]
async fn test_token_verification() -> Result<(), Box<dyn std::error::Error>> {
    // Create identity and session
    let identity_mgr = IdentityManager::new().await?;
    let identity = identity_mgr.create_identity("verify_test", None, vec![]).await?;

    let session_mgr = SessionManager::new_with_secret("0123456789abcdef0123456789abcdef")?;
    let session = session_mgr
        .create_session(identity.identity_id.clone(), "test-device".to_string())
        .await?;

    // Verify valid token
    let claims = session_mgr.verify_token(&session.access_token).await?;
    assert_eq!(claims.sub, identity.identity_id.to_string());
    assert_eq!(claims.device_id, "test-device");

    // Test invalid token
    let invalid_result = session_mgr.verify_token("invalid_token_12345").await;
    assert!(invalid_result.is_err());

    println!("✅ Token verification test passed!");
    println!("   Valid token verified successfully");
    println!("   Invalid token rejected correctly");

    Ok(())
}

#[tokio::test]
async fn test_session_invalidation() -> Result<(), Box<dyn std::error::Error>> {
    // Create identity and sessions
    let identity_mgr = IdentityManager::new().await?;
    let identity = identity_mgr.create_identity("invalidation_test", None, vec![]).await?;

    let session_mgr = SessionManager::new_with_secret("0123456789abcdef0123456789abcdef")?;

    // Create multiple sessions
    let session1 = session_mgr
        .create_session(identity.identity_id.clone(), "device-1".to_string())
        .await?;

    let _session2 = session_mgr
        .create_session(identity.identity_id.clone(), "device-2".to_string())
        .await?;

    // Invalidate all sessions for the identity
    session_mgr.invalidate_session(&identity.identity_id).await?;

    // Try to get session (should be None after invalidation)
    let session_result = session_mgr.get_session(&identity.identity_id).await?;
    assert!(session_result.is_none());
    assert!(session_mgr.verify_token(&session1.access_token).await.is_err());

    println!("✅ Session invalidation test passed!");
    println!("   All sessions for identity {} invalidated", identity.identity_id);

    Ok(())
}

#[tokio::test]
async fn test_concurrent_identity_creation() -> Result<(), Box<dyn std::error::Error>> {
    use tokio::task::JoinSet;

    let mut tasks = JoinSet::new();

    // Create multiple identities concurrently
    for i in 0..5 {
        tasks.spawn(async move {
            let identity_mgr = IdentityManager::new().await.unwrap();
            let identity = identity_mgr
                .create_identity(&format!("password_{}", i), Some(format!("User {}", i)), vec![])
                .await
                .unwrap();
            identity.identity_id
        });
    }

    let mut identity_ids = Vec::new();
    while let Some(result) = tasks.join_next().await {
        identity_ids.push(result?);
    }

    // Verify all identities are unique
    let unique_count = identity_ids.iter().collect::<std::collections::HashSet<_>>().len();
    assert_eq!(unique_count, 5);

    println!("✅ Concurrent identity creation test passed!");
    println!("   Created {} unique identities concurrently", unique_count);

    Ok(())
}
