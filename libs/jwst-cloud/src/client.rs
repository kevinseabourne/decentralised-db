use crate::{
    config::CloudConfig,
    error::CloudResult,
};
use tracing::warn;

/// Legacy DataStax client - replaced by astra::AstraClient
#[deprecated(note = "Use astra::AstraClient instead")]
#[derive(Clone)]
pub struct DataStaxClient {
    pub config: CloudConfig,
}

#[allow(deprecated)]
impl DataStaxClient {
    pub async fn new(config: CloudConfig) -> CloudResult<Self> {
        warn!("Legacy DataStaxClient is deprecated. Use astra::AstraClient instead.");
        Ok(Self {
            config,
        })
    }

    pub async fn ensure_schema(&self) -> CloudResult<()> {
        warn!("Legacy ensure_schema called. Use astra::AstraClient::create_tables instead.");
        Ok(())
    }

    pub async fn delete_all_user_data(&self, user_id: &str) -> CloudResult<()> {
        warn!("Legacy delete_all_user_data called for user: {}. Use astra::AstraClient instead.", user_id);
        Ok(())
    }
}
