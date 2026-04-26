//! Rate Limiting and Brute Force Protection
//!
//! Prevents authentication attacks with configurable rate limits

use crate::error::{AuthError, Result};
use crate::types::IdentityId;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use tracing::{info, warn};

/// Login attempt record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginAttempt {
    pub timestamp: DateTime<Utc>,
    pub success: bool,
    pub identity_id: Option<IdentityId>,
    pub ip_address: Option<IpAddr>,
}

/// Account lockout status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountLockout {
    pub locked_until: DateTime<Utc>,
    pub failed_attempts: u32,
    pub reason: String,
}

/// Rate limiter configuration
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Max failed attempts before lockout
    pub max_failed_attempts: u32,
    /// Lockout duration in minutes
    pub lockout_duration_minutes: i64,
    /// Time window for counting attempts (minutes)
    pub attempt_window_minutes: i64,
    /// Max attempts per IP per hour
    pub max_attempts_per_ip: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            lockout_duration_minutes: 30,
            attempt_window_minutes: 15,
            max_attempts_per_ip: 20,
        }
    }
}

/// Rate limiter for authentication
pub struct RateLimiter {
    config: RateLimitConfig,
    attempts: Arc<RwLock<HashMap<String, Vec<LoginAttempt>>>>,
    lockouts: Arc<RwLock<HashMap<IdentityId, AccountLockout>>>,
    ip_attempts: Arc<RwLock<HashMap<IpAddr, Vec<DateTime<Utc>>>>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            attempts: Arc::new(RwLock::new(HashMap::new())),
            lockouts: Arc::new(RwLock::new(HashMap::new())),
            ip_attempts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(RateLimitConfig::default())
    }

    /// Check if an identity is locked out
    pub fn is_locked_out(&self, identity_id: &IdentityId) -> Result<bool> {
        let lockouts = self.lockouts.read().unwrap();

        if let Some(lockout) = lockouts.get(identity_id) {
            if lockout.locked_until > Utc::now() {
                warn!("Account locked out until {}", lockout.locked_until);
                return Err(AuthError::ValidationFailed(format!(
                    "Account locked until {}",
                    lockout.locked_until
                )));
            }
        }

        Ok(false)
    }

    /// Check rate limit for IP address
    pub fn check_ip_rate_limit(&self, ip: &IpAddr) -> Result<()> {
        let mut ip_attempts = self.ip_attempts.write().unwrap();
        let now = Utc::now();
        let hour_ago = now - Duration::hours(1);

        // Get or create attempt list for this IP
        let attempts = ip_attempts.entry(*ip).or_default();

        // Remove old attempts
        attempts.retain(|t| *t > hour_ago);

        // Check rate limit
        if attempts.len() >= self.config.max_attempts_per_ip as usize {
            warn!("IP rate limit exceeded");
            return Err(AuthError::ValidationFailed(
                "Too many attempts from this IP. Please try again later.".to_string(),
            ));
        }

        // Record this attempt
        attempts.push(now);

        Ok(())
    }

    /// Record a login attempt
    pub fn record_attempt(
        &self,
        identity: &str,
        success: bool,
        identity_id: Option<IdentityId>,
        ip: Option<IpAddr>,
    ) -> Result<()> {
        let now = Utc::now();

        let attempt = LoginAttempt {
            timestamp: now,
            success,
            identity_id: identity_id.clone(),
            ip_address: ip,
        };

        // Record attempt
        {
            let mut attempts = self.attempts.write().unwrap();
            attempts.entry(identity.to_string()).or_default().push(attempt);
        }

        // If failed, check for lockout
        if !success {
            self.check_and_apply_lockout(identity, identity_id)?;
        } else {
            // Clear failed attempts on success
            self.clear_failed_attempts(identity, identity_id);
        }

        Ok(())
    }

    /// Check and apply account lockout if needed
    fn check_and_apply_lockout(&self, identity: &str, identity_id: Option<IdentityId>) -> Result<()> {
        let mut attempts = self.attempts.write().unwrap();
        let now = Utc::now();
        let window_start = now - Duration::minutes(self.config.attempt_window_minutes);

        // Get recent attempts
        let user_attempts = attempts.get_mut(identity);

        if let Some(user_attempts) = user_attempts {
            // Count recent failed attempts
            let recent_failures = user_attempts
                .iter()
                .filter(|a| a.timestamp > window_start && !a.success)
                .count() as u32;

            // Apply lockout if threshold exceeded
            if recent_failures >= self.config.max_failed_attempts {
                if let Some(id) = identity_id {
                    let lockout = AccountLockout {
                        locked_until: now + Duration::minutes(self.config.lockout_duration_minutes),
                        failed_attempts: recent_failures,
                        reason: format!("{} failed login attempts", recent_failures),
                    };

                    let mut lockouts = self.lockouts.write().unwrap();
                    lockouts.insert(id, lockout.clone());

                    warn!(
                        "Account locked: {} for {} minutes due to {} failed attempts",
                        identity, self.config.lockout_duration_minutes, recent_failures
                    );
                }
            }

            // Clean up old attempts
            user_attempts.retain(|a| a.timestamp > window_start);
        }

        Ok(())
    }

    /// Clear failed attempts after successful login
    fn clear_failed_attempts(&self, identity: &str, identity_id: Option<IdentityId>) {
        {
            let mut attempts = self.attempts.write().unwrap();
            attempts.remove(identity);
        }

        if let Some(id) = identity_id {
            let mut lockouts = self.lockouts.write().unwrap();
            lockouts.remove(&id);
        }

        info!("Cleared failed attempts");
    }

    /// Clean up old records
    pub async fn cleanup(&self) {
        let now = Utc::now();

        // Clean up old attempts
        {
            let mut attempts = self.attempts.write().unwrap();
            let window = now - Duration::hours(24);

            attempts.retain(|_, user_attempts| {
                user_attempts.retain(|a| a.timestamp > window);
                !user_attempts.is_empty()
            });
        }

        // Clean up expired lockouts
        {
            let mut lockouts = self.lockouts.write().unwrap();
            lockouts.retain(|_, lockout| lockout.locked_until > now);
        }

        // Clean up IP attempts
        {
            let mut ip_attempts = self.ip_attempts.write().unwrap();
            let hour_ago = now - Duration::hours(1);

            ip_attempts.retain(|_, attempts| {
                attempts.retain(|t| *t > hour_ago);
                !attempts.is_empty()
            });
        }
    }

    /// Get lockout status for an identity
    pub fn get_lockout_status(&self, identity_id: &IdentityId) -> Option<AccountLockout> {
        let lockouts = self.lockouts.read().unwrap();
        lockouts.get(identity_id).cloned()
    }

    /// Manually unlock an account (admin function)
    pub fn unlock_account(&self, identity_id: &IdentityId) -> Result<()> {
        let mut lockouts = self.lockouts.write().unwrap();

        if lockouts.remove(identity_id).is_some() {
            info!("Account manually unlocked");
            Ok(())
        } else {
            Err(AuthError::ValidationFailed("Account not locked".to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_rate_limit_lockout() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_failed_attempts: 3,
            lockout_duration_minutes: 10,
            attempt_window_minutes: 15,
            max_attempts_per_ip: 10,
        });

        let identity = "test_user";
        let identity_id = IdentityId::new();

        // Record failed attempts
        for _ in 0..3 {
            limiter
                .record_attempt(identity, false, Some(identity_id.clone()), None)
                .unwrap();
        }

        // Should be locked out
        assert!(limiter.is_locked_out(&identity_id).is_err());
    }

    #[test]
    fn test_ip_rate_limit() {
        let limiter = RateLimiter::new(RateLimitConfig {
            max_failed_attempts: 5,
            lockout_duration_minutes: 30,
            attempt_window_minutes: 15,
            max_attempts_per_ip: 3,
        });

        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

        // First 3 attempts should succeed
        for _ in 0..3 {
            assert!(limiter.check_ip_rate_limit(&ip).is_ok());
        }

        // 4th attempt should fail
        assert!(limiter.check_ip_rate_limit(&ip).is_err());
    }

    #[test]
    fn test_successful_login_clears_attempts() {
        let limiter = RateLimiter::with_defaults();
        let identity = "test_user";
        let identity_id = IdentityId::new();

        // Record some failed attempts
        limiter
            .record_attempt(identity, false, Some(identity_id.clone()), None)
            .unwrap();
        limiter
            .record_attempt(identity, false, Some(identity_id.clone()), None)
            .unwrap();

        // Successful login
        limiter
            .record_attempt(identity, true, Some(identity_id.clone()), None)
            .unwrap();

        // Should not be locked out
        assert!(limiter.is_locked_out(&identity_id).is_ok());
    }
}
