use crate::error::*;

#[derive(Debug, Clone)]
pub enum DiscoveryMethod {
    LocalNetwork,
    CloudRelay,
    QRCode,
    Bluetooth,
}

pub struct DeviceDiscovery;

impl DeviceDiscovery {
    pub async fn start(&self) -> SyncResult<()> {
        // Start device discovery
        Ok(())
    }

    pub async fn stop(&self) -> SyncResult<()> {
        // Stop device discovery
        Ok(())
    }
}
