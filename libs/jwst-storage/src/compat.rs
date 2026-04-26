/// Compatibility module for removed types
use serde::{Deserialize, Serialize};

/// MixedBucketDBParam was removed but some code still references it
/// This is a stub for backward compatibility
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MixedBucketDBParam {
    pub bucket_name: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl MixedBucketDBParam {
    pub fn new_from_env() -> Result<Self, String> {
        Ok(Self {
            bucket_name: std::env::var("S3_BUCKET_NAME").unwrap_or_else(|_| "default-bucket".to_string()),
            region: std::env::var("S3_REGION").unwrap_or_else(|_| "us-east-1".to_string()),
            access_key_id: std::env::var("S3_ACCESS_KEY_ID").unwrap_or_else(|_| String::new()),
            secret_access_key: std::env::var("S3_SECRET_ACCESS_KEY").unwrap_or_else(|_| String::new()),
        })
    }
}
