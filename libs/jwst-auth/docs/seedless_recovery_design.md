# DecentralisedDB Seedless Recovery System Design

## Overview
A secure, user-friendly recovery system that avoids seed phrases while maintaining Web3 principles of self-custody.

## Core Principles
1. **No centralized key storage** - Keys never leave user control
2. **Multiple recovery paths** - Prevent single points of failure  
3. **Progressive security** - Start simple, add security over time
4. **Clear user communication** - Users understand the trade-offs

## Recovery Methods (User Chooses 2+ During Setup)

### 1. Device Pairing (Primary Method)
```typescript
interface DevicePairing {
  // Encrypted key exchange between devices
  pairNewDevice(existingDevice: Device): Promise<void> {
    // 1. Generate ephemeral ECDH keys on both devices
    // 2. Display QR code on existing device
    // 3. Scan QR on new device
    // 4. Establish encrypted channel
    // 5. Transfer encrypted vault
    // 6. Verify fingerprint match
  }
}
```

**User Experience:**
- "Add a backup device" prominently shown during onboarding
- One-tap pairing via QR code
- Works offline via QR codes or online via encrypted relay

### 2. Social Recovery (2-of-3 Guardians)
```typescript
interface SocialRecovery {
  guardians: Guardian[];
  threshold: number; // e.g., 2 of 3
  
  setupGuardian(contact: string): Promise<Guardian> {
    // 1. Generate recovery shard using Shamir's Secret Sharing
    // 2. Encrypt shard with guardian's public key
    // 3. Send via secure channel (Signal, WhatsApp, etc.)
    // 4. Guardian stores in their DecentralisedDB app
  }
  
  recover(guardianShards: Shard[]): Promise<Vault> {
    // Reconstruct key from threshold shards
  }
}
```

**User Experience:**
- "Choose trusted contacts" with phone/email import
- Guardians get notification to store recovery shard
- Recovery requires 2 of 3 guardians to approve

### 3. Cloud Backup (Optional, Privacy-Preserving)
```typescript
interface CloudBackup {
  // Encrypted with key derived from user's answers
  securityQuestions: Question[];
  
  backup(vault: Vault): Promise<void> {
    // 1. User answers 3 security questions
    // 2. Derive key from answers using Argon2id
    // 3. Encrypt vault with derived key
    // 4. Store encrypted blob in iCloud/Google Drive
    // 5. Store metadata hash on our server for verification
  }
  
  recover(): Promise<Vault> {
    // 1. User answers security questions
    // 2. Derive key from answers
    // 3. Fetch encrypted blob from cloud
    // 4. Decrypt and restore
  }
}
```

**Key Innovation:** The encryption key is derived from security answers, not stored anywhere. Without correct answers, the backup is useless.

### 4. Hardware Security Key (Power Users)
```typescript
interface HardwareBackup {
  // For users who want Tangem-like experience
  supportedDevices: ['YubiKey', 'Tangem', 'Ledger'];
  
  backupToHardware(device: HardwareDevice): Promise<void> {
    // Store encrypted vault on hardware device
  }
}
```

### 5. Time-Delayed Recovery (Last Resort)
```typescript
interface TimeDelayedRecovery {
  // Dead man's switch approach
  delayPeriod: Duration; // e.g., 30 days
  
  initiateRecovery(email: string, additionalProof: Proof): Promise<void> {
    // 1. Start recovery countdown
    // 2. Notify all paired devices
    // 3. If no cancellation within period, allow recovery
    // 4. Require extensive identity verification
  }
}
```

**Security:** Original device can cancel anytime. Email alone is never sufficient.

## Implementation Priority

### Phase 1: MVP (Weeks 1-2)
1. **Device Pairing** - Core recovery method
2. **Passphrase Backup** - Simple fallback
3. **Clear UX warnings** about recovery importance

### Phase 2: Social Layer (Weeks 3-4)
1. **Guardian system** with Shamir's Secret Sharing
2. **Secure guardian communication**
3. **Recovery approval flow**

### Phase 3: Cloud Integration (Weeks 5-6)
1. **Privacy-preserving cloud backup**
2. **Security questions key derivation**
3. **Multi-cloud support** (iCloud, Google Drive, Dropbox)

## User Onboarding Flow

```markdown
1. Create Identity
   ↓
2. "Secure Your Account" (Required)
   - Option A: Add another device (recommended)
   - Option B: Save recovery phrase (traditional)
   - Option C: Add trusted contacts (social)
   ↓
3. "Add Extra Security" (Optional)
   - Add cloud backup
   - Add hardware key
   - Enable time-delayed recovery
   ↓
4. Recovery Test (Recommended)
   - Simulate recovery to verify it works
```

## Key Differences from Tangem

| Feature | Tangem | DecentralisedDB |
|---------|---------|-----------|
| Primary Backup | Physical cards | Device pairing |
| Key Storage | Hardware secure element | Encrypted software vault |
| Recovery Options | Cards only | Multiple methods |
| Cost | $50-70 for card set | Free (software) |
| Accessibility | Requires NFC | Works on any device |

## Security Analysis

### Attack Vectors and Mitigations

1. **Single Device Loss**
   - Mitigation: Require 2+ recovery methods
   - Cannot be bypassed without user explicitly accepting risk

2. **Email Compromise**
   - Mitigation: Email alone NEVER sufficient
   - Always requires additional factors

3. **Guardian Collusion**
   - Mitigation: Threshold signatures (2-of-3)
   - Optional: Require original device approval

4. **Cloud Provider Hack**
   - Mitigation: Client-side encryption
   - Key derived from user knowledge, not stored

5. **Phishing**
   - Mitigation: Recovery always requires multiple factors
   - Time delays on sensitive operations

## User Communication

### During Setup
```
⚠️ Important: Account Recovery Setup

Without recovery options, losing your device means losing your account forever.
This is how Web3 works - you control your data, but also the responsibility.

Choose at least 2 recovery methods:
✓ Another device you own
✓ Trusted contacts who can help
✓ Secure cloud backup
✓ Written recovery phrase

[Continue] [Learn More]
```

### For Single Device Users
```
⚠️ Critical Warning

You currently have only 1 device with no recovery options.
If you lose this device, your account cannot be recovered.

Add recovery now:
[Add Another Device] [Add Trusted Contacts] [Save Recovery Phrase]

[I Understand the Risk, Continue Anyway]
```

## Database Schema Updates

```sql
-- Recovery methods table
CREATE TABLE recovery_methods (
  user_id UUID PRIMARY KEY,
  device_pairing_enabled BOOLEAN DEFAULT false,
  guardian_recovery_enabled BOOLEAN DEFAULT false,
  cloud_backup_enabled BOOLEAN DEFAULT false,
  hardware_key_enabled BOOLEAN DEFAULT false,
  time_delay_enabled BOOLEAN DEFAULT false,
  recovery_test_completed BOOLEAN DEFAULT false,
  last_recovery_test TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Guardian relationships
CREATE TABLE recovery_guardians (
  id UUID PRIMARY KEY,
  user_id UUID REFERENCES users(id),
  guardian_identifier TEXT, -- encrypted email/phone
  shard_hash TEXT, -- hash of encrypted shard
  added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_approval TIMESTAMP,
  status TEXT CHECK (status IN ('pending', 'active', 'revoked'))
);

-- Recovery attempts log
CREATE TABLE recovery_attempts (
  id UUID PRIMARY KEY,
  user_identifier TEXT,
  method TEXT,
  status TEXT,
  ip_address TEXT,
  user_agent TEXT,
  attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

## Next Steps

1. **Implement Device Pairing** (Week 1)
   - QR code generation/scanning
   - Encrypted key transfer
   - Offline support

2. **Add Guardian System** (Week 2)
   - Shamir's Secret Sharing
   - Secure messaging integration
   - Approval workflows

3. **Cloud Backup** (Week 3)
   - Security question UI
   - Key derivation
   - Cloud provider integration

4. **User Testing** (Week 4)
   - Test recovery flows
   - Gather feedback
   - Iterate on UX

## Conclusion

This system provides Tangem-like seamless experience while maintaining Web3 principles:
- **No seed phrases** for mainstream users
- **Multiple recovery options** for resilience
- **Progressive security** that grows with user needs
- **Clear communication** about trade-offs
- **Privacy-first** with no centralized key storage

The key insight: Instead of forcing users to manage seed phrases or buy hardware cards, we provide multiple software-based recovery paths that are secure, private, and user-friendly.
