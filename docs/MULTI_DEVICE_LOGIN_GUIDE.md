# Multi-Device Login Visual Guide

> Status: current supporting guide. The canonical current contract still lives in [Current Product Surface](./CURRENT_PRODUCT_SURFACE.md) and [README.md](../README.md).
>
> This guide is useful for recovery and multi-device mental models, but do not infer unsupported auth methods from older adjacent docs.

## Quick Decision Tree

```
┌─────────────────────────────────────────┐
│  Want to login on a new device?        │
└─────────────────┬───────────────────────┘
                  │
        ┌─────────┴─────────┐
        │ Do you have your  │
        │ 24-word recovery  │
        │ phrase?           │
        └─────┬─────────────┘
              │
     ┌────────┴────────┐
     │                 │
    YES               NO
     │                 │
     ▼                 ▼
┌─────────────┐  ┌─────────────────────┐
│ METHOD 1    │  │ Do you remember     │
│ Recovery    │  │ your passphrase?    │
│ Phrase      │  └──────┬──────────────┘
│             │         │
│ ✅ Works    │    ┌────┴────┐
│   offline   │    │         │
│ ⚡ Instant   │   YES       NO
│ 🎯 Best!    │    │         │
└─────────────┘    ▼         ▼
              ┌──────────┐  ┌──────────────┐
              │ METHOD 2 │  │ METHOD 3     │
              │ P2P Sync │  │ Multi-Step   │
              │          │  │ Recovery     │
              │ ⚠️ Need  │  │              │
              │   other  │  │ ⚠️ Need      │
              │   device │  │   other      │
              │   online │  │   device     │
              └──────────┘  └──────────────┘
```

---

## Scenario 1: Normal Login (Best Case) ✅

**You have your recovery phrase saved**

```
┌─────────────────┐
│   New Device    │
│   (iPad)        │
└────────┬────────┘
         │
         │ 1. Enter 24-word recovery phrase
         │ 2. Set new passphrase (can be different!)
         │
         ▼
┌─────────────────┐
│   ✅ Logged In! │
│   Same account  │
│   New device    │
└─────────────────┘

⏱️  Time: ~2 seconds
📡 Network: Not needed
🔒 Security: Maximum
```

---

## Scenario 2: P2P Sync (Requires Other Device) ⚠️

**You don't have recovery phrase, but have another device nearby**

```
┌─────────────────┐          ┌─────────────────┐
│   New Device    │          │   Old Device    │
│   (iPad)        │          │   (iPhone)      │
│   🆕 Not setup  │          │   🟢 Online     │
│                 │          │   🔓 Logged in  │
└────────┬────────┘          └────────┬────────┘
         │                            │
         │ 1. Enter passphrase        │
         │ 2. Search P2P network      │
         │                            │
         │ 3. Request vault sync ────>│
         │                            │
         │ <──── 4. Sync vault data   │
         │                            │
         ▼                            │
┌─────────────────┐                  │
│   ✅ Logged In! │                  │
│   Synced from   │                  │
│   iPhone        │                  │
└─────────────────┘                  │
                                     │
         ⚠️ iPhone must remain ──────┘
            powered on & logged in
            during sync!

⏱️  Time: ~10-30 seconds (depending on data size)
📡 Network: Required (same WiFi or internet)
🔒 Security: High (encrypted P2P)
⚠️  Dependency: Requires other device online
```

---

## Scenario 3: Multi-Step Recovery (Last Resort) 🛡️

**You lost recovery phrase AND forgot passphrase**

```
┌─────────────────┐          ┌─────────────────┐
│   New Device    │          │   Old Device    │
│   (iPad)        │          │   (iPhone)      │
│   🆕 Not setup  │          │   🟢 Online     │
│                 │          │   🔓 Logged in  │
└────────┬────────┘          └────────┬────────┘
         │                            │
         │ 1. Start recovery          │
         │                            │
         │ 2. Fetch password history ─>│
         │                            │
         │ <── 3. Try old passwords   │
         │                            │
         │ 4. Answer security Qs      │
         │    (3 out of 5 correct)    │
         │                            │
         │ 5. Enter recovery phrase   │
         │    (you must have this!)   │
         │                            │
         ▼                            │
┌─────────────────┐                  │
│   ✅ Logged In! │                  │
│   Account       │                  │
│   recovered     │                  │
└─────────────────┘                  │
                                     │
         ⚠️ iPhone must remain ──────┘
            online for password
            history sync

⏱️  Time: ~2-5 minutes (multi-step process)
📡 Network: Required
🔒 Security: Maximum (multi-factor)
⚠️  Dependency: Requires other device + recovery phrase
```

---

## What Happens If...?

### ❓ All my devices are offline?

**Option 1:** Use Method 1 (Recovery Phrase)
- ✅ Works completely offline
- No other devices needed

**Option 2:** Wait until one device comes online
- Then use Method 2 or 3

---

### ❓ I lost my recovery phrase?

**If you have another device logged in:**
1. Log into that device
2. Go to Settings → Security → Recovery Phrase
3. View and save your recovery phrase
4. Now use Method 1 on new device

**If you lost all devices:**
- ❌ Cannot recover account
- This is zero-knowledge security
- No backdoor exists (by design)

---

### ❓ I want to use the same passphrase on all devices?

**Bad idea for security, but possible:**

```typescript
// Device 1 (original)
const identity = await DecentralisedDB.createIdentity({
    passphrase: "same-passphrase-everywhere",
});

// Show the recovery phrase once in a secure UI and require the user to store it offline.
// Do not log it or persist it in analytics/crash reporting.

// Device 2 (new)
const restored = await DecentralisedDB.loginOnNewDevice({
    recoveryPhrase: identity.recoveryPhrase,
    newPassphrase: "same-passphrase-everywhere", // ⚠️ Same passphrase
});
```

**Why different passphrases are better:**
- If one device is compromised, others remain safe
- Lost/stolen device doesn't expose all devices
- Can revoke single device without changing everything

---

### ❓ Can I login without ANY other devices online?

**Yes! Use Method 1 (Recovery Phrase)**

This is the primary design. Your 24-word recovery phrase is the source of truth for your identity. You don't need any other devices.

**Methods 2 and 3 are fallbacks** for when you don't have the recovery phrase handy.

---

## Best Practices

### ✅ DO:

1. **Always save your recovery phrase immediately**
   - Write on paper
   - Store in 2-3 safe locations
   - Test recovery before production

2. **Use Method 1 as your primary login**
   - Fastest
   - Works offline
   - No dependencies

3. **Use different passphrases per device**
   - Better security
   - Isolates breaches

4. **Keep at least 2-3 devices synced**
   - Backup for Methods 2 and 3
   - Redundancy for data

### ❌ DON'T:

1. **Don't rely only on Method 2 or 3**
   - They require other devices online
   - Save your recovery phrase!

2. **Don't store recovery phrase digitally**
   - No screenshots
   - No email
   - No cloud backup
   - Paper only

3. **Don't assume P2P sync is instant**
   - Can take 10-30 seconds
   - Requires stable connection
   - Other device must stay online

---

## Quick Reference

| Method | Offline? | Other Device? | Recovery Phrase? | Original Passphrase? | Speed |
|--------|----------|---------------|------------------|----------------------|-------|
| **1. Recovery Phrase** | ✅ Yes | ❌ No | ✅ Yes | ❌ No | ⚡ Instant |
| **2. P2P Sync** | ❌ No | ✅ **Yes** | ❌ No | ✅ Yes | 🐌 Slow |
| **3. Multi-Step** | ❌ No | ✅ **Yes** | ✅ Yes | ❌ No | 🐌 Slow |

**🎯 Recommendation: Method 1 is the best for 99% of use cases!**

---

## Real-World Examples

### Example 1: Setting up new iPhone

```typescript
// Your existing device: MacBook Pro (already logged in)
// Your new device: iPhone 15 Pro (fresh)

// Option A: Use recovery phrase (BEST)
const identity = await DecentralisedDB.loginOnNewDevice({
    recoveryPhrase: "your 24 words here...",
    newPassphrase: "iphone-passphrase",
    deviceName: "iPhone 15 Pro",
});
// ✅ Done in 2 seconds!

// Option B: Use P2P sync (if you don't have recovery phrase handy)
// 1. Make sure MacBook is on and logged in
// 2. Make sure both devices on same WiFi
const identity = await DecentralisedDB.loginWithPassphrase({
    passphrase: "macbook-passphrase",
});
// ✅ Done in 10-30 seconds (syncing from MacBook)
```

### Example 2: Lost phone, setting up replacement

```typescript
// Old phone: iPhone 14 (lost/stolen)
// New phone: iPhone 15 (replacement)

// Option A: Use recovery phrase (BEST)
const identity = await DecentralisedDB.loginOnNewDevice({
    recoveryPhrase: "your 24 words from safe...",
    newPassphrase: "new-iphone-passphrase",
    deviceName: "iPhone 15",
});
// ✅ Account recovered!
// ✅ Old iPhone (lost) can be revoked remotely

// Option B: Can't use P2P (old phone is lost!)
// Option C: Can't use multi-step (need old phone for password history)
// ⚠️ Recovery phrase is your ONLY option!
```

---

**Last Updated:** 2025-01-14  
**For Questions:** See [README.md](../README.md) or [Start Here](./START_HERE.md)
