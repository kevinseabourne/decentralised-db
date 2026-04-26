# Privacy Mode Migration Guide

## Overview

DecentralisedDB supports three privacy modes that you can transition between as your privacy needs evolve. This guide explains how to safely migrate between modes without losing data.

## Privacy Modes

### 🌐 Cloud Mode
- **Best for**: Maximum convenience and accessibility
- **Data Storage**: Encrypted data stored in Cloudflare D1 (small docs) and ScyllaDB (large docs)
- **Access**: Available from any device with internet
- **Authentication**: Cloud-based vault with passphrase

### 🔄 Hybrid Mode
- **Best for**: Balance between convenience and privacy
- **Data Storage**: Critical data local + encrypted cloud backup
- **Access**: Works offline, syncs when online
- **Authentication**: Dual authentication (local + cloud)

### 🔒 Privacy-First Mode
- **Best for**: Maximum privacy and zero-knowledge
- **Data Storage**: 100% local storage + P2P sync only
- **Access**: Offline-first, no cloud storage
- **Authentication**: Local-only vault, recovery phrase required

## Migration Paths

### ✅ Supported Transitions

```
Cloud → Hybrid → Privacy-First
  └────────────→ Privacy-First (direct)
```

### ❌ Unsupported Transitions

You **cannot** downgrade from Privacy-First back to Cloud/Hybrid without re-uploading data.

## Pre-Migration Checklist

Before starting any migration:

- [ ] **Backup your recovery phrase** - Write down your 24-word recovery phrase
- [ ] **Verify all devices synced** - Ensure all devices have latest data
- [ ] **Check available storage** - Ensure sufficient local disk space
- [ ] **Test passphrase** - Verify you can unlock your vault
- [ ] **Note active devices** - List all devices that need updating
- [ ] **Enable 2FA** - Two-factor authentication recommended
- [ ] **Stable internet** - Required for Cloud/Hybrid migrations

## Migration Scenarios

### Scenario 1: Cloud → Privacy-First

**Use Case**: Moving from convenience to maximum privacy

**What Happens**:
1. ✅ All private data moved to local storage
2. ✅ Cloud authentication vault deleted
3. ✅ Encrypted backups downloaded
4. ❌ Public data in cloud is deleted
5. ✅ P2P sync enabled for all devices

**Time Estimate**: 5-30 minutes (depends on data size)

**Step-by-Step**:

```typescript
import { CloudAuthClient, PrivacyMode } from '@decentraliseddb/auth';

const client = new CloudAuthClient('https://your-api.example.com');

// Step 1: Start migration
const { migrationId } = await client.startMigration(
  PrivacyMode.Cloud,
  PrivacyMode.PrivacyFirst,
  {
    deleteCloudAuth: true,      // Delete cloud vault
    migratePrivateData: true,    // Download private data
    migrateHybridData: true,     // Download hybrid data
    keepLocalBackup: true,       // Keep backup for 30 days
  }
);

// Step 2: Monitor progress
const unsubscribe = client.subscribeToMigration(
  migrationId,
  (progress) => {
    console.log(`Phase: ${progress.phase}`);
    console.log(`Progress: ${progress.percentComplete}%`);
    console.log(`Docs: ${progress.currentDocument}/${progress.totalDocuments}`);
    console.log(`ETA: ${progress.estimatedTimeRemaining}s`);
  },
  (error) => {
    console.error('Migration error:', error);
  }
);

// Step 3: Get final report
const report = await client.getMigrationReport(migrationId);
console.log('Migrated documents:', report.migratedDocuments);
console.log('Failed documents:', report.failedDocuments);
console.log('Deleted from cloud:', report.deletedFromCloud);
```

**Post-Migration**:
- Update all devices to Privacy-First mode
- Verify P2P sync is working
- Test offline access
- Securely store recovery phrase

### Scenario 2: Cloud → Hybrid

**Use Case**: Want offline access while keeping cloud backup

**What Happens**:
1. ✅ Local storage initialized
2. ✅ Private data stored locally
3. ✅ Hybrid data dual-written (local + cloud)
4. ✅ Public data stays in cloud
5. ✅ Offline mode enabled

**Time Estimate**: 10-45 minutes

**Step-by-Step**:

```typescript
const { migrationId } = await client.startMigration(
  PrivacyMode.Cloud,
  PrivacyMode.Hybrid,
  {
    deleteCloudAuth: false,      // Keep cloud vault
    migratePrivateData: true,    // Make private data local-only
    migrateHybridData: true,     // Setup dual-write
    keepLocalBackup: true,
  }
);
```

**Post-Migration**:
- Verify both local and cloud access work
- Test offline mode
- Configure sync frequency
- Monitor storage usage

### Scenario 3: Hybrid → Privacy-First

**Use Case**: Removing cloud dependency completely

**What Happens**:
1. ✅ Cloud copies deleted
2. ✅ Local data preserved
3. ✅ P2P sync configured
4. ✅ Cloud authentication removed
5. ⚠️ **Point of no return**

**Time Estimate**: 5-15 minutes

```typescript
const { migrationId } = await client.startMigration(
  PrivacyMode.Hybrid,
  PrivacyMode.PrivacyFirst,
  {
    deleteCloudAuth: true,       // Delete cloud vault
    migratePrivateData: false,   // Already local
    migrateHybridData: true,     // Stop cloud writes
    keepLocalBackup: false,      // No cloud backup needed
  }
);
```

## Migration Phases

Every migration goes through six phases:

### 1. Preparing (5-10%)
- Analyzes current data
- Creates migration plan
- Estimates time and storage
- Creates checkpoint

**What you see**: "Analyzing your data..."

### 2. BackingUp (10-25%)
- Creates local backup
- Verifies backup integrity
- Creates checkpoint

**What you see**: "Creating safety backup..."

### 3. Migrating (25-75%)
- Moves data between storage backends
- Encrypts/decrypts as needed
- Updates document classifications
- Creates checkpoint after each batch

**What you see**: "Migrating documents... (45/120)"

### 4. Verifying (75-85%)
- Checks data integrity
- Verifies all documents accessible
- Confirms encryption correct
- Creates checkpoint

**What you see**: "Verifying data integrity..."

### 5. Finalizing (85-95%)
- Deletes old data (if requested)
- Updates configuration
- Removes cloud authentication (if requested)
- Creates final checkpoint

**What you see**: "Finalizing migration..."

### 6. Completed (100%)
- Migration complete
- Generates final report
- Cleanup temporary files

**What you see**: "Migration successful!"

## Rollback & Recovery

### Automatic Checkpoints

Checkpoints are created automatically:
- Before migration starts
- After each phase completes
- Every 100 documents migrated
- Before any destructive operation

### Manual Rollback

If migration fails or you want to abort:

```typescript
// Migrations can be rolled back at any checkpoint
// This happens automatically on error
const report = await client.getMigrationReport(migrationId);

if (report.failedDocuments > 0) {
  console.log('Migration had errors:', report.errors);
  // System automatically rolled back to last checkpoint
}
```

### Recovery Scenarios

**Scenario**: Migration interrupted (network failure, power loss)
- **Solution**: Migration resumes from last checkpoint
- **Data Loss**: None - checkpoints preserve state

**Scenario**: Device offline during migration
- **Solution**: Migration queued, executes when online
- **Data Loss**: None - queued operations preserved

**Scenario**: Insufficient storage space
- **Solution**: Migration paused, clear space, resume
- **Data Loss**: None - can resume from current phase

## Data Classification During Migration

### Private Data
```
Cloud Mode     → Downloaded to local storage
Hybrid Mode    → Kept in local storage
Privacy-First  → Remains in local storage
```

### Hybrid Data
```
Cloud Mode     → Dual-write enabled (local + cloud)
Hybrid Mode    → Already dual-written
Privacy-First  → Cloud copy deleted, local preserved
```

### Public Data
```
Cloud Mode     → Stays in cloud
Hybrid Mode    → Stays in cloud
Privacy-First  → DELETED (no public data in privacy-first)
```

## Best Practices

### Before Migration

1. **Test on non-production first** - Use test workspace
2. **Backup recovery phrase** - Write it down securely
3. **Verify device sync** - All devices have latest data
4. **Check storage space** - 2x current data size recommended
5. **Stable network** - Don't migrate on mobile data

### During Migration

1. **Don't close app** - Keep app open until complete
2. **Don't add data** - Wait until migration finishes
3. **Monitor progress** - Watch for errors
4. **Keep device powered** - Plug in to avoid battery death
5. **Stay online** - For Cloud/Hybrid migrations

### After Migration

1. **Verify data access** - Open some documents
2. **Test all devices** - Update each device's mode
3. **Configure P2P** - If using Privacy-First
4. **Update SDK version** - Ensure compatibility
5. **Monitor sync** - Ensure devices communicating

## Troubleshooting

### "Insufficient Storage Space"

**Cause**: Not enough local disk space  
**Solution**:
```bash
# Check available space
df -h ~

# Free up space
# Then retry migration
```

### "Authentication Failed"

**Cause**: Wrong passphrase or expired session  
**Solution**:
```typescript
// Re-authenticate
await client.setAuthToken(newToken);
```

### "Migration Stuck at 50%"

**Cause**: Network issues or large documents  
**Solution**:
- Check internet connection
- Wait longer (large docs take time)
- Check migration report for errors

### "Device Not Syncing After Migration"

**Cause**: Privacy mode mismatch between devices  
**Solution**:
```typescript
// Update all devices to same mode
// On each device:
await db.settings.setPrivacyMode('privacy-first');
```

### "Lost Recovery Phrase"

**Cause**: Didn't backup before migration  
**Solution**:
- If still have access: Export new recovery phrase
- If lost access: **Data is unrecoverable** (by design)

## Performance Expectations

### Small Dataset (<1GB)
- **Migration Time**: 5-15 minutes
- **Bandwidth Used**: ~1-2GB (with encryption overhead)
- **Storage Needed**: 2x current size during migration

### Medium Dataset (1-10GB)
- **Migration Time**: 15-45 minutes
- **Bandwidth Used**: ~10-20GB
- **Storage Needed**: 2x current size + 500MB buffer

### Large Dataset (>10GB)
- **Migration Time**: 1-3 hours
- **Bandwidth Used**: ~20-60GB
- **Storage Needed**: 2x current size + 2GB buffer

## Security Considerations

### Cloud → Privacy-First

**What gets deleted**:
- ✅ Cloud authentication vault
- ✅ Encrypted document ciphertexts
- ✅ User identity records
- ✅ Session tokens

**What remains**:
- ❌ Nothing in cloud (except anonymous logs)
- ✅ All data on local device
- ✅ P2P encryption keys

### Data in Transit

All migration traffic is:
- ✅ TLS 1.3 encrypted
- ✅ Certificate pinned
- ✅ Integrity verified (HMAC)
- ✅ Chunked and streamed

### Zero-Knowledge Guarantee

During migration:
- ✅ Server never sees decrypted data
- ✅ Encryption keys never leave device
- ✅ All encryption client-side
- ✅ Server only stores ciphertexts

## FAQ

**Q: Can I cancel a migration mid-way?**  
A: No, but it will rollback automatically on error. Best to let it complete.

**Q: What happens to shared documents?**  
A: In Privacy-First mode, sharing uses P2P only. Cloud sharing stops.

**Q: How long is the backup kept?**  
A: Local backup kept for 30 days, then auto-deleted if migration successful.

**Q: Can I migrate back from Privacy-First?**  
A: No. Privacy-First is one-way. You'd need to re-upload everything.

**Q: What if I have multiple devices?**  
A: Migrate one device first, verify it works, then migrate others.

**Q: Does migration affect other users?**  
A: No. Each user's data is isolated. Your migration doesn't affect others.

**Q: Can I use the app during migration?**  
A: Read-only access is available. Don't create/edit until complete.

**Q: What happens to API keys?**  
A: Cloud → Privacy-First deletes cloud API keys. Regenerate for P2P auth.

## Support

If you encounter issues:

1. Check migration report for errors
2. Review troubleshooting section above
3. Check system logs: `~/.decentralisedDB/logs/migration.log`
4. Contact support with migration ID

**Emergency Recovery**:
```typescript
// Get migration report
const report = await client.getMigrationReport(migrationId);
console.log('Errors:', report.errors);

// Check checkpoint availability
const checkpoints = await client.listCheckpoints(migrationId);
console.log('Available rollback points:', checkpoints);
```

---

**Last Updated**: 2025-01-23  
**Version**: 1.0.0  
**Status**: Production Ready
