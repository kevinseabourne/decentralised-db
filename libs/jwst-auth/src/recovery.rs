pub enum RecoveryMethod {
    RecoveryPhrase,
    SecurityQuestions,
    EmergencyAccess,
}

pub struct RecoveryManager;

impl Default for RecoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RecoveryManager {
    pub fn new() -> Self {
        Self
    }
}
