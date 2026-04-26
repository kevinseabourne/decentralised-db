//! Demonstrates using local storage for password history
//!
//! This example shows how all password history and recovery data
//! is stored locally on the user's device, never synced to any server.

use jwst_auth::{
    passphrase_history::RotationReason, LocalAuthStorage, PassphraseHistory, RecoverySessionManager,
    SecurityQuestionsManager,
};
use std::collections::HashMap;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    println!("🔐 Local Storage Demo for DecentralisedDB");
    println!("=========================================");
    println!();

    // Initialize local storage - this creates a SQLite database at ~/.decentralisedDB/auth.db
    println!("📁 Initializing local storage...");
    let local_storage = Arc::new(LocalAuthStorage::init().await?);
    println!("✅ Local database created at: {:?}", local_storage.db_path());
    println!();

    // Create managers using local storage
    let passphrase_history = PassphraseHistory::new(local_storage.clone());
    let recovery_sessions = RecoverySessionManager::new(local_storage.clone());
    let security_questions = SecurityQuestionsManager::new(local_storage.clone());

    // Demo identity ID
    let identity_id = "demo_user_123";

    // === PASSPHRASE HISTORY DEMO ===
    println!("📝 Password History Demo");
    println!("------------------------");

    // Add initial passphrase to history
    println!("Adding initial passphrase to history...");
    passphrase_history
        .add_passphrase(identity_id, "MyFirstSecurePassword123!", RotationReason::Initial)
        .await?;
    println!("✅ Initial passphrase stored locally");

    // Simulate password change
    println!("Simulating password change...");
    passphrase_history
        .add_passphrase(
            identity_id,
            "MyNewEvenMoreSecurePassword456!",
            RotationReason::UserChange,
        )
        .await?;
    println!("✅ New passphrase added to history");

    // Verify old password
    println!("\nVerifying old passphrase...");
    let match_result = passphrase_history
        .verify_historical_passphrase(identity_id, "MyFirstSecurePassword123!")
        .await?;

    match match_result {
        jwst_auth::passphrase_history::HistoricalMatch::Found(age) => {
            println!("✅ Old passphrase recognized!");
            if let jwst_auth::passphrase_history::PasswordAge::Previous { days_ago, .. } = age {
                println!("   This password was used {} days ago", days_ago);
            }
        }
        _ => println!("❌ Password not found in history"),
    }

    // === SECURITY QUESTIONS DEMO ===
    println!("\n🔐 Security Questions Demo");
    println!("--------------------------");

    let questions = vec![
        ("What was your first pet's name?".to_string(), "fluffy".to_string()),
        ("What city were you born in?".to_string(), "new york".to_string()),
        ("What is your mother's maiden name?".to_string(), "smith".to_string()),
        ("What was your first car?".to_string(), "honda civic".to_string()),
        ("What is your favorite color?".to_string(), "blue".to_string()),
    ];

    println!("Setting up 5 security questions...");
    security_questions.set_questions(identity_id, questions).await?;
    println!("✅ Security questions stored locally (answers are hashed)");

    // Get questions for display
    let stored_questions = security_questions.get_questions(identity_id).await?;
    println!("\nStored questions:");
    for (i, q) in stored_questions.iter().enumerate() {
        println!("  {}. {}", i + 1, q);
    }

    // Verify some answers
    println!("\nVerifying answers...");
    let mut answers = HashMap::new();
    answers.insert(1, "fluffy".to_string());
    answers.insert(2, "new york".to_string());
    answers.insert(3, "wrong answer".to_string());
    answers.insert(4, "honda civic".to_string());

    let correct_count = security_questions.verify_answers(identity_id, answers).await?;
    println!("✅ Verified {}/5 answers correctly", correct_count);
    if correct_count >= 3 {
        println!("   Recovery threshold met (3+ correct)");
    }

    // === RECOVERY SESSION DEMO ===
    println!("\n🔄 Recovery Session Demo");
    println!("------------------------");

    println!("Creating recovery session...");
    let session = recovery_sessions
        .create_session(identity_id, Some("192.168.1.1"), Some("Mozilla/5.0"))
        .await?;

    println!("✅ Recovery session created");
    println!("   Session ID: {}", session.id);
    println!("   Token: {}", &session.token[..20]);
    println!("   Expires in: 30 minutes");
    println!("   Current step: {:?}", session.current_step);

    // Simulate session progress
    println!("\nSimulating recovery progress...");
    recovery_sessions
        .update_session(
            &session.token,
            jwst_auth::passphrase_history::SessionUpdate::PasswordVerified,
        )
        .await?;
    println!("✅ Password step completed");

    // Get updated session
    let updated_session = recovery_sessions.get_session(&session.token).await?;
    println!("   Current step: {:?}", updated_session.current_step);
    println!("   Steps completed: {:?}", updated_session.steps_completed);

    // === CLEANUP DEMO ===
    println!("\n🧹 Data Cleanup Demo");
    println!("--------------------");

    println!("Running cleanup of expired data...");
    local_storage.cleanup_expired_data().await?;
    println!("✅ Expired sessions and old attempts cleaned up");

    println!("\n✨ Demo completed!");
    println!("All data stored locally at: {:?}", local_storage.db_path());
    println!("This data NEVER leaves your device!");

    Ok(())
}
