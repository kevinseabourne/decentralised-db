//! Integration Tests for Cloud Authentication Features
//!
//! Basic integration tests for type safety and serialization.

use jwst_auth::RevocationReason;

#[test]
fn test_revocation_reason_serialization() {
    let reason = RevocationReason::DeviceLost;
    let json = serde_json::to_string(&reason).unwrap();
    let deserialized: RevocationReason = serde_json::from_str(&json).unwrap();

    match deserialized {
        RevocationReason::DeviceLost => {},
        _ => panic!("Deserialization failed"),
    }
}

#[test]
fn test_revocation_reason_all_variants() {
    let reasons = vec![
        RevocationReason::DeviceLost,
        RevocationReason::DeviceCompromised,
        RevocationReason::UserRevoked,
        RevocationReason::Inactive,
        RevocationReason::Other("Custom".to_string()),
    ];

    for reason in reasons {
        let json = serde_json::to_string(&reason).unwrap();
        let _: RevocationReason = serde_json::from_str(&json).unwrap();
    }
}

#[test]
fn test_integration_suite_exists() {
    // This test ensures the integration test file compiles and runs
    assert!(true);
}
