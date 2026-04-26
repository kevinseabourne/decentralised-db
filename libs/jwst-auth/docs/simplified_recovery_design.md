# DecentralisedDB Simplified Recovery Design

## Core Philosophy
Keep it simple, secure, and familiar. Users already understand passwords and backup codes from other services.

## Primary Authentication & Recovery Flow

### 1. Initial Setup (Required)
```typescript
interface InitialSetup {
  // Step 1: Create strong password
  password: string; // Min 12 chars, complexity requirements
  
  // Step 2: Generate recovery phrase
  recoveryPhrase: string[]; // 12 words from BIP39 wordlist
  
  // Step 3: Security questions (can defer for 48 hours)
  securityQuestions?: SecurityQuestion[]; // 3 questions
}
```

### 2. Recovery Phrase UX (Modern Approach)
```typescript
interface RecoveryPhraseUX {
  // Make it EASY to save securely
  display(): {
    words: string[];
    copyButton: "Copy All Words";
    downloadButton: "Download as Text";
    qrCode: "QR Code for Password Managers";
  };
  
  // Smart detection
  detectPasswordManager(): boolean; // Check if 1Password, Bitwarden, etc installed
  
  // One-click save options
  saveOptions: {
    "Copy to Clipboard": () => void;
    "Save to Password Manager": () => void; // Deep link to password manager
    "Download Encrypted File": () => void;
    "Print Recovery Card": () => void;
  };
}
```

### 3. User Flow

```markdown
## Account Creation

1. Create Password
   - Strong password requirements
   - Password strength meter
   - "Use suggested strong password" option

2. Save Recovery Phrase
   ┌─────────────────────────────────────┐
   │ Your Recovery Phrase                │
   │                                     │
   │ 1. apple    5. guitar   9. sunset  │
   │ 2. brave    6. happy   10. table   │
   │ 3. chair    7. island  11. umbrella│
   │ 4. dance    8. jungle  12. victory │
   │                                     │
   │ [Copy All] [Save to 1Password] 🔐  │
   │ [Download] [Show QR Code]           │
   └─────────────────────────────────────┘
   
   ⚠️ This is the ONLY way to recover your account if you forget your password.
   
   Recommended: Save in your password manager
   ✓ 1Password  ✓ Bitwarden  ✓ LastPass  ✓ Apple Keychain

3. Security Questions (Optional, but required after 48 hours)
   - Set up now for easier recovery
   - Or remind me in 2 days
```

## Password Manager Integration

### Deep Linking
```typescript
// Detect installed password managers
const passwordManagers = {
  '1password': 'onepassword://save',
  'bitwarden': 'bitwarden://add-item',
  'lastpass': 'lastpass://add',
  'dashlane': 'dashlane://add',
  'keeper': 'keeper://add'
};

function saveToPasswordManager(recoveryPhrase: string[]) {
  const detected = detectPasswordManager();
  if (detected) {
    // Format for password manager
    const entry = {
      title: "DecentralisedDB Recovery Phrase",
      username: userEmail,
      password: password,
      notes: `Recovery Phrase:\n${recoveryPhrase.join(' ')}\n\nSecurity Questions: ${questionsUrl}`,
      url: "decentralisedDB.app"
    };
    
    // Deep link to password manager
    openPasswordManager(detected, entry);
  } else {
    // Fallback to clipboard
    copyToClipboard(recoveryPhrase.join(' '));
    showToast("Copied! Now paste in your password manager");
  }
}
```

### QR Code for Mobile Password Managers
```typescript
function generateRecoveryQR(phrase: string[]): QRCode {
  // Generate QR that password managers can scan
  const data = {
    type: 'recovery',
    service: 'DecentralisedDB',
    phrase: phrase.join(' '),
    timestamp: Date.now()
  };
  return QRCode.generate(JSON.stringify(data));
}
```

## Recovery Methods

### Method 1: Password + Device (Most Common)
- User has password and their device
- Direct login, no recovery needed

### Method 2: Password Forgotten + Recovery Phrase
```typescript
async function recoverWithPhrase(phrase: string[]) {
  // 1. Verify recovery phrase
  const isValid = await verifyPhrase(phrase);
  
  // 2. Let user set new password
  const newPassword = await promptNewPassword();
  
  // 3. Re-encrypt vault with new password
  await reencryptVault(newPassword);
  
  // 4. Login user
  return login(newPassword);
}
```

### Method 3: Password Forgotten + Security Questions (If Set)
```typescript
async function recoverWithQuestions(answers: string[]) {
  // 1. Verify answers (with rate limiting)
  const isValid = await verifyAnswers(answers);
  
  // 2. If valid, show recovery phrase
  const phrase = await decryptRecoveryPhrase(answers);
  
  // 3. Continue with phrase recovery
  return recoverWithPhrase(phrase);
}
```

## Smart Reminders

### Progressive Security Nudges
```typescript
class SecurityReminder {
  // After account creation
  async checkSecuritySetup() {
    const setup = await getSecurityStatus();
    
    if (!setup.phraseConfirmed) {
      after(hours(24), () => {
        notify("Did you save your recovery phrase? Confirm to secure your account");
      });
    }
    
    if (!setup.questionsSet) {
      after(days(2), () => {
        notify("Add security questions for easier recovery", {
          action: "Set up now",
          snooze: days(1)
        });
      });
    }
    
    if (!setup.passwordManagerDetected) {
      notify("Tip: Save your recovery phrase in a password manager for safekeeping");
    }
  }
}
```

## Implementation Details

### Storage Structure
```rust
// In jwst-auth/src/recovery.rs
pub struct Recovery {
    // Recovery phrase (encrypted with password)
    phrase_encrypted: Vec<u8>,
    phrase_salt: [u8; 32],
    phrase_nonce: [u8; 24],
    
    // Security questions (optional)
    questions: Option<Vec<SecurityQuestion>>,
    answers_hash: Option<Vec<u8>>, // Argon2id hash
    
    // Metadata
    phrase_saved_confirmed: bool,
    questions_reminder_snoozed_until: Option<DateTime>,
    last_recovery_test: Option<DateTime>,
}

pub struct SecurityQuestion {
    question: String,
    answer_hash: Vec<u8>, // Individual answer hash
    hint: Option<String>, // Optional hint
}
```

### Database Schema
```sql
-- Simplified recovery table
CREATE TABLE user_recovery (
  user_id UUID PRIMARY KEY,
  
  -- Recovery phrase (encrypted)
  phrase_encrypted BYTEA NOT NULL,
  phrase_salt BYTEA NOT NULL,
  phrase_nonce BYTEA NOT NULL,
  
  -- Security questions (optional)
  questions JSONB,
  answers_hash BYTEA,
  
  -- User confirmations
  phrase_saved_confirmed BOOLEAN DEFAULT FALSE,
  phrase_save_method TEXT, -- 'password_manager', 'downloaded', 'written', etc
  
  -- Reminders
  questions_reminder_sent_at TIMESTAMP,
  questions_reminder_snoozed_until TIMESTAMP,
  
  -- Security
  last_recovery_attempt TIMESTAMP,
  recovery_attempt_count INTEGER DEFAULT 0,
  
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

## UX Copy Examples

### When Showing Recovery Phrase
```
Your Recovery Phrase - Save It Now! 🔐

[12 words displayed]

This is like a master key to your account. Save it somewhere secure:

✅ Best: Password manager (1Password, Bitwarden, etc.)
✅ Good: Write it down and store securely
❌ Never: Screenshot, email, or cloud notes

[Copy to Password Manager] [I've Saved It Securely]
```

### Password Manager Not Detected
```
💡 Pro Tip: Using a Password Manager?

Password managers are the safest way to store your recovery phrase.
Popular options:
• 1Password
• Bitwarden (free & open source)
• LastPass
• Dashlane

Copy your phrase and add it to your password manager now:
[Copy Recovery Phrase]
```

### After 48 Hours Without Security Questions
```
⚠️ Finish Securing Your Account

Adding security questions makes recovery easier if you forget your password.
Takes only 2 minutes.

[Set Up Security Questions] [Remind Me Tomorrow]

Note: This will become required in 24 hours.
```

## Benefits of This Approach

1. **Familiar UX** - Users understand passwords and backup codes
2. **Password Manager Friendly** - One-click save to 1Password, Bitwarden, etc.
3. **No Seed Phrase Anxiety** - Positioned as "recovery phrase" not "crypto seed"
4. **Progressive Security** - Can defer security questions but nudged to complete
5. **Simple Recovery** - Just need phrase OR password + questions
6. **No Complex Dependencies** - No guardian systems or multiple devices required

## Migration from Current System

Since we already have passphrase-based auth, we can:

1. **Keep existing passphrase system** as the password
2. **Add recovery phrase generation** from the password entropy
3. **Add password manager integration** for easy saving
4. **Add optional security questions** with smart reminders
5. **Improve UX** around recovery phrase presentation and saving

## Next Steps

1. **Update jwst-auth** to support recovery phrases
2. **Add password manager detection and deep linking**
3. **Implement security question system**
4. **Create reminder/nudge system**
5. **Build recovery flow UI**
6. **Add recovery testing feature**
