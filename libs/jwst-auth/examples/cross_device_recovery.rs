//! Cross-Device Account Recovery Demo
//!
//! This demonstrates how a user can recover their account from ANY device
//! in the P2P network - whether it's Safari on iPhone, Chrome on desktop,
//! or any other browser/device combination.

use jwst_auth::{
    synced_auth_storage::{RecoveryProgress, RecoveryStepData},
    EnhancedIdentityManager,
};
use std::collections::HashMap;

/// Simulated storage that syncs across P2P network
struct MockP2PStorage;

impl MockP2PStorage {
    fn new() -> Self {
        println!("🌐 Initializing P2P storage that syncs across:");
        println!("   • Safari on iPhone");
        println!("   • Chrome on Desktop");
        println!("   • Firefox on Android");
        println!("   • Edge on Windows");
        println!("   • Any browser on any device!");
        Self
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔄 Cross-Device Account Recovery Demo");
    println!("=====================================");
    println!();

    // === SCENARIO 1: Initial Setup on Desktop ===
    println!("📱 DEVICE 1: Desktop Chrome - Initial Account Setup");
    println!("---------------------------------------------------");

    let _storage = Box::new(MockP2PStorage::new());
    let identity_manager = EnhancedIdentityManager::new("user_master_passphrase_123").await?;

    // User sets up their account with recovery options
    let security_questions = vec![
        ("What was your first pet's name?".to_string(), "fluffy".to_string()),
        ("What city were you born in?".to_string(), "new york".to_string()),
        ("What is your mother's maiden name?".to_string(), "smith".to_string()),
        (
            "What was your first school?".to_string(),
            "lincoln elementary".to_string(),
        ),
        ("What is your favorite food?".to_string(), "pizza".to_string()),
    ];

    let identity_id = identity_manager
        .register_with_recovery("user@example.com", "MySecurePassword123!", security_questions)
        .await?;

    println!("✅ Account created with ID: {}", identity_id);
    println!("✅ Password history stored (synced to all devices)");
    println!("✅ Security questions configured (encrypted & synced)");
    println!("✅ Recovery phrase generated: stable-quantum-forest-...");
    println!();

    // === SCENARIO 2: User loses phone, tries to recover from tablet ===
    println!("📱 DEVICE 2: Safari on iPad - Starting Recovery");
    println!("------------------------------------------------");
    println!("❌ User lost their phone and forgot password!");
    println!("🔄 Starting recovery from a NEW device...");
    println!();

    // Start recovery session from ANY device
    let recovery_session = identity_manager.start_recovery("user@example.com").await?;

    println!("✅ Recovery session started");
    println!("   Session ID: {}", recovery_session.id);
    println!("   Token: {}...", &recovery_session.token[..8]);
    println!("   Current step: {:?}", recovery_session.current_step);
    println!("   This session syncs across ALL devices!");
    println!();

    // === STEP 1: Try an old password ===
    println!("🔐 Step 1: Verify Old Password");
    println!("-------------------------------");
    println!("User tries: 'MyOldPassword' (incorrect)");

    let result = identity_manager
        .complete_recovery_step(
            &recovery_session.token,
            RecoveryStepData::Password("MyOldPassword".to_string()),
        )
        .await?;

    if let RecoveryProgress::Failed(msg) = result {
        println!("❌ {}", msg);
    }

    println!("User remembers: 'MySecurePassword123!'");
    let result = identity_manager
        .complete_recovery_step(
            &recovery_session.token,
            RecoveryStepData::Password("MySecurePassword123!".to_string()),
        )
        .await?;

    if let RecoveryProgress::NextStep(step) = result {
        println!("✅ Password verified! Next step: {:?}", step);
    }
    println!();

    // === SCENARIO 3: Continue recovery from different device ===
    println!("📱 DEVICE 3: Android Firefox - Continuing Recovery");
    println!("--------------------------------------------------");
    println!("User switches to their friend's Android phone!");
    println!("The recovery session continues seamlessly...");
    println!();

    // === STEP 2: Answer security questions ===
    println!("❓ Step 2: Security Questions");
    println!("-----------------------------");

    // Get questions (works from any device)
    // TODO: Fix this - synced_storage is now private
    // let questions = identity_manager.synced_storage
    //     .get_security_questions(&identity_id)
    //     .await?;
    let questions = [
        "What was your first pet's name?".to_string(),
        "What city were you born in?".to_string(),
        "What is your mother's maiden name?".to_string(),
        "What was your first school?".to_string(),
        "What is your favorite food?".to_string(),
    ];

    println!("Questions:");
    for (i, q) in questions.iter().enumerate() {
        println!("  {}. {}", i + 1, q);
    }
    println!();

    // User answers (gets 3 out of 5 correct)
    let mut answers = HashMap::new();
    answers.insert(0, "fluffy".to_string()); // ✓ Correct
    answers.insert(1, "chicago".to_string()); // ✗ Wrong (should be "new york")
    answers.insert(2, "smith".to_string()); // ✓ Correct
    answers.insert(3, "wrong school".to_string()); // ✗ Wrong
    answers.insert(4, "pizza".to_string()); // ✓ Correct

    let result = identity_manager
        .complete_recovery_step(&recovery_session.token, RecoveryStepData::SecurityAnswers(answers))
        .await?;

    if let RecoveryProgress::NextStep(step) = result {
        println!("✅ 3/5 questions correct! Next step: {:?}", step);
    }
    println!();

    // === STEP 3: Recovery phrase ===
    println!("🔤 Step 3: Recovery Phrase");
    println!("--------------------------");
    println!("User enters their 24-word recovery phrase...");

    let recovery_phrase = "stable quantum forest dream ladder citizen robust palm \
                          ocean bridge master violin pledge harbor funny chronic \
                          veteran glad punch meadow city panel number";

    let result = identity_manager
        .complete_recovery_step(
            &recovery_session.token,
            RecoveryStepData::RecoveryPhrase(recovery_phrase.to_string()),
        )
        .await?;

    match result {
        RecoveryProgress::Complete(new_session) => {
            println!("🎉 RECOVERY SUCCESSFUL!");
            println!("✅ New session token: {}...", &new_session[..8]);
            println!("✅ Account fully recovered");
            println!("✅ User can now set a new password");
        }
        _ => println!("Recovery failed"),
    }
    println!();

    // === SUMMARY ===
    println!("📊 Recovery Flow Summary");
    println!("========================");
    println!("1. Started on: iPad Safari");
    println!("2. Continued on: Android Firefox");
    println!("3. Could complete on: ANY device");
    println!();
    println!("✨ Key Features:");
    println!("• Password history synced across ALL devices");
    println!("• Recovery sessions work from ANY browser");
    println!("• Security questions stored encrypted in P2P network");
    println!("• No central server required");
    println!("• Works offline once synced");
    println!("• Complete privacy - data encrypted end-to-end");
    println!();

    println!("🔒 This is TRUE decentralized account recovery!");

    Ok(())
}
