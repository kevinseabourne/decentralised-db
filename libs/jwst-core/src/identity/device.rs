/// Device management for multi-device identity
///
/// Allows a single user identity to be used across multiple devices,
/// each with its own device-specific keypair.
///
/// ## Architecture
///
/// ```text
/// User Identity (Master Keypair)
///   ├── Device 1 (Laptop)
///   ├── Device 2 (Phone)
///   └── Device 3 (Tablet)
/// ```
///
/// Each device has:
/// - Unique device ID
/// - Device-specific keypair
/// - Signature from master keypair (proof of ownership)
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::{IdentityError, Keypair, PublicKey, Result, Signature};

/// Device identifier (unique per device)
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceId(String);

impl DeviceId {
    /// Creates a new random device ID
    pub fn generate() -> Self {
        Self(nanoid::nanoid!())
    }

    /// Creates a device ID from a string
    pub fn from_string(id: String) -> Self {
        Self(id)
    }

    /// Returns the device ID as a string
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Device information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// Unique device identifier
    pub device_id: DeviceId,

    /// User-friendly device name
    pub name: String,

    /// Device-specific public key
    pub public_key: PublicKey,

    /// Signature from user's master key (proves ownership)
    pub parent_signature: Signature,

    /// When this device was registered
    pub created_at: DateTime<Utc>,

    /// Last time this device was used
    pub last_seen: DateTime<Utc>,

    /// Whether this device has been revoked
    pub revoked: bool,

    /// When this device was revoked (if applicable)
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Device {
    /// Creates a new device registration
    ///
    /// # Arguments
    ///
    /// * `name` - User-friendly device name (e.g., "MacBook Pro")
    /// * `device_keypair` - The keypair for this device
    /// * `master_keypair` - The user's master keypair (to sign the device)
    pub fn new(name: String, device_keypair: &Keypair, master_keypair: &Keypair) -> Result<Self> {
        let device_id = DeviceId::generate();
        let public_key = device_keypair.public_key().clone();

        // Sign the device public key with master key (proves ownership)
        let message = Self::signing_message(&device_id, &public_key);
        let parent_signature = master_keypair.sign(&message);

        let now = Utc::now();

        Ok(Self {
            device_id,
            name,
            public_key,
            parent_signature,
            created_at: now,
            last_seen: now,
            revoked: false,
            revoked_at: None,
        })
    }

    /// Verifies that this device was signed by the given master public key
    pub fn verify(&self, master_public_key: &PublicKey) -> Result<()> {
        let message = Self::signing_message(&self.device_id, &self.public_key);
        master_public_key.verify(&message, &self.parent_signature)?;
        Ok(())
    }

    /// Revokes this device
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.revoked_at = Some(Utc::now());
    }

    /// Updates last seen timestamp
    pub fn touch(&mut self) {
        self.last_seen = Utc::now();
    }

    /// Checks if device is active (not revoked)
    pub fn is_active(&self) -> bool {
        !self.revoked
    }

    /// Creates the message that gets signed
    fn signing_message(device_id: &DeviceId, public_key: &PublicKey) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(b"DEVICE:");
        message.extend_from_slice(device_id.as_str().as_bytes());
        message.extend_from_slice(b":");
        message.extend_from_slice(public_key.as_bytes());
        message
    }
}

/// Device manager for handling multiple devices
#[derive(Debug, Clone, Default)]
pub struct DeviceManager {
    devices: Vec<Device>,
}

impl DeviceManager {
    /// Creates a new empty device manager
    pub fn new() -> Self {
        Self { devices: Vec::new() }
    }

    /// Registers a new device
    pub fn register(&mut self, device: Device) -> Result<()> {
        // Check if device already exists
        if self.devices.iter().any(|d| d.device_id == device.device_id) {
            return Err(IdentityError::DeviceAlreadyRegistered(device.device_id.to_string()));
        }

        self.devices.push(device);
        Ok(())
    }

    /// Gets a device by ID
    pub fn get(&self, device_id: &DeviceId) -> Option<&Device> {
        self.devices.iter().find(|d| d.device_id == *device_id)
    }

    /// Gets a mutable reference to a device
    pub fn get_mut(&mut self, device_id: &DeviceId) -> Option<&mut Device> {
        self.devices.iter_mut().find(|d| d.device_id == *device_id)
    }

    /// Lists all devices
    pub fn list(&self) -> &[Device] {
        &self.devices
    }

    /// Lists only active (non-revoked) devices
    pub fn list_active(&self) -> Vec<&Device> {
        self.devices.iter().filter(|d| d.is_active()).collect()
    }

    /// Revokes a device
    pub fn revoke(&mut self, device_id: &DeviceId) -> Result<()> {
        let device = self
            .get_mut(device_id)
            .ok_or_else(|| IdentityError::DeviceNotFound(device_id.to_string()))?;

        device.revoke();
        Ok(())
    }

    /// Removes a device completely
    pub fn remove(&mut self, device_id: &DeviceId) -> Result<Device> {
        let index = self
            .devices
            .iter()
            .position(|d| d.device_id == *device_id)
            .ok_or_else(|| IdentityError::DeviceNotFound(device_id.to_string()))?;

        Ok(self.devices.remove(index))
    }

    /// Count of total devices
    pub fn count(&self) -> usize {
        self.devices.len()
    }

    /// Count of active devices
    pub fn count_active(&self) -> usize {
        self.devices.iter().filter(|d| d.is_active()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_id_generate() {
        let id1 = DeviceId::generate();
        let id2 = DeviceId::generate();

        assert_ne!(id1, id2);
    }

    #[test]
    fn test_create_device() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();

        let device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        assert_eq!(device.name, "Test Device");
        assert!(!device.revoked);

        // Verify signature
        device.verify(master_keypair.public_key()).unwrap();
    }

    #[test]
    fn test_device_verification_with_wrong_key_fails() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();
        let wrong_keypair = Keypair::generate().unwrap();

        let device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        let result = device.verify(wrong_keypair.public_key());
        assert!(result.is_err());
    }

    #[test]
    fn test_device_revocation() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();

        let mut device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        assert!(device.is_active());

        device.revoke();

        assert!(!device.is_active());
        assert!(device.revoked_at.is_some());
    }

    #[test]
    fn test_device_manager_register() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();

        let device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        let mut manager = DeviceManager::new();
        manager.register(device.clone()).unwrap();

        assert_eq!(manager.count(), 1);
        assert!(manager.get(&device.device_id).is_some());
    }

    #[test]
    fn test_device_manager_duplicate_fails() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();

        let device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        let mut manager = DeviceManager::new();
        manager.register(device.clone()).unwrap();

        let result = manager.register(device);
        assert!(result.is_err());
    }

    #[test]
    fn test_device_manager_list_active() {
        let master_keypair = Keypair::generate().unwrap();

        let mut manager = DeviceManager::new();

        // Add 3 devices
        for i in 0..3 {
            let device_keypair = Keypair::generate().unwrap();
            let device = Device::new(format!("Device {}", i), &device_keypair, &master_keypair).unwrap();
            manager.register(device).unwrap();
        }

        assert_eq!(manager.count(), 3);
        assert_eq!(manager.count_active(), 3);

        // Revoke one device
        let device_id = manager.list()[0].device_id.clone();
        manager.revoke(&device_id).unwrap();

        assert_eq!(manager.count(), 3);
        assert_eq!(manager.count_active(), 2);
    }

    #[test]
    fn test_device_touch_updates_last_seen() {
        let master_keypair = Keypair::generate().unwrap();
        let device_keypair = Keypair::generate().unwrap();

        let mut device = Device::new("Test Device".to_string(), &device_keypair, &master_keypair).unwrap();

        let original_last_seen = device.last_seen;

        // Wait a bit and touch
        std::thread::sleep(std::time::Duration::from_millis(10));
        device.touch();

        assert!(device.last_seen > original_last_seen);
    }
}
