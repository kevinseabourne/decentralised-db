//! Account Management Example
//!
//! Demonstrates how to:
//! - List all accounts on the device
//! - View storage usage per account
//! - Assess deletion risk before removing accounts
//! - Safely delete accounts with warnings

use jwst_auth::{DeletionRisk, IdentityManager, RiskLevel};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔐 Account Management Demo");
    println!("========================\n");

    // Initialize identity manager
    let manager = IdentityManager::new().await?;

    // === SCENARIO 1: Create multiple test accounts ===
    println!("📱 Creating test accounts...\n");

    // Account 1: With recovery phrase
    let identity1 = manager
        .create_identity(
            "my-first-passphrase",
            Some("Alice's Account".to_string()),
            vec![
                ("Favorite color?".to_string(), "blue".to_string()),
                ("First pet?".to_string(), "fluffy".to_string()),
                ("Birth city?".to_string(), "NYC".to_string()),
                ("First school?".to_string(), "Lincoln Elementary".to_string()),
                ("Favorite food?".to_string(), "pizza".to_string()),
            ],
        )
        .await?;

    println!("✅ Created Account 1:");
    println!("   Identity ID: {}", identity1.identity_id);
    println!("   Display Name: {:?}", identity1.metadata.display_name);
    println!(
        "   Recovery Phrase: {} words",
        identity1.recovery_phrase.as_ref().unwrap().split_whitespace().count()
    );
    println!();

    // Account 2: Different passphrase
    let identity2 = manager
        .create_identity(
            "my-second-passphrase",
            Some("Bob's Account".to_string()),
            vec![
                ("Favorite color?".to_string(), "green".to_string()),
                ("First pet?".to_string(), "rex".to_string()),
                ("Birth city?".to_string(), "LA".to_string()),
                ("First school?".to_string(), "Washington High".to_string()),
                ("Favorite food?".to_string(), "tacos".to_string()),
            ],
        )
        .await?;

    println!("✅ Created Account 2:");
    println!("   Identity ID: {}", identity2.identity_id);
    println!("   Display Name: {:?}", identity2.metadata.display_name);
    println!();

    // === SCENARIO 2: List all accounts on device ===
    println!("📋 Listing all accounts on this device...\n");

    let accounts = manager.list_account_info().await?;

    println!("Found {} account(s):\n", accounts.len());

    for (idx, account) in accounts.iter().enumerate() {
        println!("Account {}:", idx + 1);
        println!("  Identity ID: {}", account.identity_id);
        println!(
            "  Display Name: {}",
            account.display_name.as_ref().unwrap_or(&"(locked)".to_string())
        );
        println!("  Devices: {}", account.device_count);
        println!("  Storage: {}", account.format_storage_size());
        println!("  Created: {}", account.created_at.format("%Y-%m-%d %H:%M:%S"));
        println!("  Updated: {}", account.last_updated.format("%Y-%m-%d %H:%M:%S"));
        println!(
            "  Status: {}",
            if account.is_current {
                "🔓 Unlocked"
            } else {
                "🔒 Locked"
            }
        );
        println!();
    }

    println!(
        "💾 Total storage used: {}",
        accounts.iter().map(|a| a.storage_size_bytes).sum::<usize>() as f64 / 1024.0 / 1024.0
    );
    println!();

    // === SCENARIO 3: Check deletion risk for each account ===
    println!("⚠️  Checking deletion risk for each account...\n");

    for (idx, account) in accounts.iter().enumerate() {
        let risk = manager.get_deletion_risk(&account.identity_id).await?;

        println!("Account {}: {}", idx + 1, account.identity_id);
        print_deletion_risk(&risk);
        println!();
    }

    // === SCENARIO 4: Safe deletion workflow ===
    println!("🗑️  Safe Deletion Workflow Demo\n");

    // Try to delete account 1
    let account_to_delete = &accounts[0];
    println!("Attempting to delete: {}", account_to_delete.identity_id);
    println!();

    // Step 1: Check deletion risk
    let risk = manager.get_deletion_risk(&account_to_delete.identity_id).await?;

    println!("{}", risk.warning_message);
    println!();

    // Step 2: Ask for confirmation based on risk
    match risk.risk_level {
        RiskLevel::Critical => {
            println!("❌ CRITICAL: Cannot delete without confirmation!");
            println!("   User must:");
            println!("   1. Confirm they have saved the recovery phrase");
            println!("   2. Type 'DELETE' to confirm");
            println!("   3. Re-enter passphrase");
        }
        RiskLevel::High => {
            println!("⚠️  HIGH RISK: Require extra confirmation");
            println!("   User must type 'DELETE' to confirm");
        }
        RiskLevel::Medium => {
            println!("⚠️  MEDIUM RISK: Show warning but allow deletion");
        }
        RiskLevel::Low => {
            println!("✅ LOW RISK: Safe to delete");
        }
    }
    println!();

    // Step 3: Perform deletion (commented out for demo)
    // if user_confirmed {
    //     manager.delete_identity(&account_to_delete.identity_id).await?;
    //     println!("✅ Account deleted successfully");
    // }

    println!("(Deletion skipped for demo purposes)");
    println!();

    // === SCENARIO 5: Best Practices ===
    println!("📚 Best Practices for Account Management\n");
    println!("✅ DO:");
    println!("  • List accounts regularly to free up storage");
    println!("  • Check deletion risk before removing accounts");
    println!("  • Save recovery phrases before deleting critical accounts");
    println!("  • Keep at least 2-3 devices synced for backup");
    println!("  • Test recovery flow before relying on it");
    println!();
    println!("❌ DON'T:");
    println!("  • Delete the only device with an account without recovery phrase");
    println!("  • Remove accounts without checking device count");
    println!("  • Skip the deletion risk assessment");
    println!("  • Delete accounts while they're actively syncing");
    println!();

    Ok(())
}

/// Helper to print deletion risk information
fn print_deletion_risk(risk: &DeletionRisk) {
    let risk_emoji = match risk.risk_level {
        RiskLevel::Critical => "🔴",
        RiskLevel::High => "🟠",
        RiskLevel::Medium => "🟡",
        RiskLevel::Low => "🟢",
    };

    println!("  Risk Level: {} {:?}", risk_emoji, risk.risk_level);
    println!(
        "  Only Device: {}",
        if risk.is_only_device { "Yes ⚠️" } else { "No ✅" }
    );
    println!("  Device Count: {}", risk.device_count);
    println!(
        "  Has Backups: {}",
        if risk.has_backup_devices {
            "Yes ✅"
        } else {
            "No ⚠️"
        }
    );
}
