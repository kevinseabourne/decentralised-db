// Example demonstrating the simplified recovery phrase system
// Run with: cargo run --example recovery_phrase_demo -p jwst-auth

use jwst_auth::recovery_phrase::{
    detect_password_managers, generate_password_manager_link, RecoveryConfig, RecoveryPhrase, SaveMethod,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔐 DecentralisedDB Recovery Phrase Demo\n");

    // Step 1: Generate recovery phrase
    println!("1. Generating recovery phrase...");
    let config = RecoveryConfig::default(); // 12 words by default
    let mut recovery = RecoveryPhrase::generate(&config)?;

    // Display the phrase
    if let Some(words) = recovery.get_words() {
        println!("\n📝 Your Recovery Phrase:");
        println!("{}", "=".repeat(50));
        for (i, word) in words.iter().enumerate() {
            print!("{:2}. {:10} ", i + 1, word);
            if (i + 1) % 3 == 0 {
                println!();
            }
        }
        println!("{}", "=".repeat(50));
    }

    // Step 2: Show password manager options
    println!("\n2. Save to Password Manager (Recommended)");
    let managers = detect_password_managers();

    println!("\n📱 Available Password Managers:");
    for manager in &managers {
        let status = if manager.detected { "✅" } else { "  " };
        println!("{} {}", status, manager.name);
    }

    // Simulate saving to password manager
    if let Some(clipboard_text) = recovery.format_for_clipboard() {
        println!("\n📋 Recovery phrase ready to copy:");
        println!("   {}", clipboard_text);
        println!("\n   [Copy All] button would copy this to clipboard");
    }

    // Generate QR code data
    if let Some(qr_data) = recovery.generate_qr_data("user@example.com") {
        println!("\n📱 QR Code Data (for mobile password managers):");
        println!("   Length: {} chars", qr_data.len());
        println!("   [Show QR] button would display scannable code");
    }

    // Step 3: Show deep links for password managers
    if let Some(bitwarden) = managers.iter().find(|m| m.name == "Bitwarden") {
        let link = generate_password_manager_link(
            bitwarden,
            "user@example.com",
            "MyStr0ngP@ssw0rd",
            &recovery.format_for_clipboard().unwrap(),
        );
        println!("\n🔗 Bitwarden deep link (truncated):");
        println!("   {}...", &link[..100.min(link.len())]);
    }

    // Step 4: Encrypt for storage
    println!("\n3. Encrypting phrase for secure storage...");
    let password = "user_password_123";
    recovery.encrypt(password)?;
    println!("   ✅ Phrase encrypted and ready to store");

    // Step 5: Mark as saved
    recovery.confirm_saved(SaveMethod::PasswordManager("Bitwarden".to_string()));
    println!("   ✅ Marked as saved in Bitwarden");

    // Step 6: Later - decrypt and verify
    println!("\n4. Recovery Test (decrypt and verify)...");
    let decrypted = recovery.decrypt(password)?;
    println!("   ✅ Successfully decrypted");

    // Verify the phrase
    if recovery.verify(&decrypted)? {
        println!("   ✅ Recovery phrase verified successfully!");
    }

    // Show UX recommendations
    println!("\n💡 UX Best Practices:");
    println!("   • Make copying to password manager one-click");
    println!("   • Detect installed password managers");
    println!("   • Provide QR codes for mobile users");
    println!("   • Remind users after 24 hours to confirm saved");
    println!("   • Optional security questions after 48 hours");
    println!("   • Never force complex seed phrase anxiety");

    Ok(())
}
