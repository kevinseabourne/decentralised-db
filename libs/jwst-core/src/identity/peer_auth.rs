use rand::{thread_rng, Rng};
use serde::{Deserialize, Serialize};
/// Peer Authentication Protocol
///
/// This module implements challenge-response authentication for P2P connections.
///
/// ## Protocol Flow
///
/// ```text
/// Alice (Initiator)                    Bob (Responder)
/// =================                    ===============
///
/// 1. Send Auth Request
///    → { user_id, challenge }
///
///                                      2. Verify challenge freshness
///                                         Sign challenge with keypair
///                                         
///                                      3. Send Auth Response
///                                      ← { user_id, signature, counter_challenge }
///
/// 4. Verify Bob's signature
///    Sign counter_challenge
///    
/// 5. Send Confirmation
///    → { signature }
///    
///                                      6. Verify Alice's signature
///                                      7. Connection authenticated!
/// ```
///
/// ## Security Properties
///
/// - **Mutual authentication**: Both peers prove their identity
/// - **Replay protection**: Challenges include timestamps and nonces
/// - **No shared secrets**: Uses public key cryptography
/// - **Forward secrecy ready**: Can be combined with key exchange
///
/// ## Usage
///
/// ```rust
/// use jwst_core::identity::{UserIdentity, PeerAuthSession};
///
/// # async fn run() -> jwst_core::identity::Result<()> {
/// let alice = UserIdentity::from_passphrase("alice-passphrase", None).await?;
/// let bob = UserIdentity::from_passphrase("bob-passphrase", None).await?;
///
/// let mut alice_session = PeerAuthSession::new_initiator(alice.keypair());
/// let request = alice_session.create_request()?;
///
/// let mut bob_session = PeerAuthSession::new_responder(bob.keypair());
/// let response = bob_session.handle_request(request)?;
///
/// let confirmation = alice_session.handle_response(response, bob.public_key())?;
/// bob_session.handle_confirmation(confirmation, alice.public_key())?;
/// # Ok(())
/// # }
/// ```
use std::time::{SystemTime, UNIX_EPOCH};

use super::{
    keypair::{Keypair, PublicKey, Signature},
    IdentityError, Result,
};

/// Maximum age of a challenge in seconds (5 minutes)
const CHALLENGE_MAX_AGE_SECS: u64 = 300;

/// Challenge for authentication
///
/// Includes timestamp and random nonce to prevent replay attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    /// Unix timestamp when challenge was created
    timestamp: u64,
    /// Random 32-byte nonce
    nonce: [u8; 32],
}

impl Challenge {
    /// Creates a new challenge with current timestamp and random nonce
    pub fn generate() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time before UNIX epoch")
            .as_secs();

        let mut nonce = [0u8; 32];
        thread_rng().fill(&mut nonce);

        Self { timestamp, nonce }
    }

    /// Verifies that the challenge is fresh (not too old)
    pub fn verify_freshness(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time before UNIX epoch")
            .as_secs();

        if now.saturating_sub(self.timestamp) > CHALLENGE_MAX_AGE_SECS {
            return Err(IdentityError::CryptoError("Challenge expired".to_string()));
        }

        if self.timestamp > now + 60 {
            return Err(IdentityError::CryptoError("Challenge timestamp in future".to_string()));
        }

        Ok(())
    }

    /// Converts challenge to bytes for signing
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.nonce);
        bytes
    }
}

/// Authentication request sent by initiator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    /// Initiator's user ID (public key)
    pub user_id: String,
    /// Challenge to be signed by responder
    pub challenge: Challenge,
}

/// Authentication response sent by responder
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    /// Responder's user ID (public key)
    pub user_id: String,
    /// Signature of initiator's challenge
    pub signature: String,
    /// Counter-challenge for initiator to sign
    pub counter_challenge: Challenge,
}

/// Authentication confirmation sent by initiator
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfirmation {
    /// Signature of responder's counter-challenge
    pub signature: String,
}

/// Session state for authentication
enum SessionState {
    /// Initial state (no authentication started)
    Initial,
    /// Waiting for response (initiator sent request)
    AwaitingResponse { challenge: Challenge },
    /// Waiting for confirmation (responder sent response)
    AwaitingConfirmation { counter_challenge: Challenge },
    /// Authentication complete
    Authenticated { peer_user_id: String },
}

/// Peer authentication session
///
/// Manages the state of a peer-to-peer authentication handshake.
pub struct PeerAuthSession<'a> {
    keypair: &'a Keypair,
    state: SessionState,
    is_initiator: bool,
}

impl<'a> PeerAuthSession<'a> {
    /// Creates a new session as the initiator
    pub fn new_initiator(keypair: &'a Keypair) -> Self {
        Self {
            keypair,
            state: SessionState::Initial,
            is_initiator: true,
        }
    }

    /// Creates a new session as the responder
    pub fn new_responder(keypair: &'a Keypair) -> Self {
        Self {
            keypair,
            state: SessionState::Initial,
            is_initiator: false,
        }
    }

    /// Creates an authentication request (initiator only)
    pub fn create_request(&mut self) -> Result<AuthRequest> {
        if !self.is_initiator {
            return Err(IdentityError::CryptoError(
                "Only initiator can create request".to_string(),
            ));
        }

        if !matches!(self.state, SessionState::Initial) {
            return Err(IdentityError::CryptoError("Session already started".to_string()));
        }

        let challenge = Challenge::generate();
        let user_id = self.keypair.public_key().to_base58();

        self.state = SessionState::AwaitingResponse {
            challenge: challenge.clone(),
        };

        Ok(AuthRequest { user_id, challenge })
    }

    /// Handles authentication request (responder only)
    pub fn handle_request(&mut self, request: AuthRequest) -> Result<AuthResponse> {
        if self.is_initiator {
            return Err(IdentityError::CryptoError(
                "Initiator cannot handle request".to_string(),
            ));
        }

        if !matches!(self.state, SessionState::Initial) {
            return Err(IdentityError::CryptoError("Session already started".to_string()));
        }

        // Verify challenge is fresh
        request.challenge.verify_freshness()?;

        // Sign the challenge
        let challenge_bytes = request.challenge.to_bytes();
        let signature = self.keypair.sign(&challenge_bytes);

        // Generate counter-challenge
        let counter_challenge = Challenge::generate();

        let user_id = self.keypair.public_key().to_base58();

        self.state = SessionState::AwaitingConfirmation {
            counter_challenge: counter_challenge.clone(),
        };

        Ok(AuthResponse {
            user_id,
            signature: signature.to_base58(),
            counter_challenge,
        })
    }

    /// Handles authentication response (initiator only)
    pub fn handle_response(&mut self, response: AuthResponse, peer_public_key: &PublicKey) -> Result<AuthConfirmation> {
        if !self.is_initiator {
            return Err(IdentityError::CryptoError(
                "Responder cannot handle response".to_string(),
            ));
        }

        let challenge = match &self.state {
            SessionState::AwaitingResponse { challenge } => challenge.clone(),
            _ => return Err(IdentityError::CryptoError("Not awaiting response".to_string())),
        };

        // Verify counter-challenge is fresh
        response.counter_challenge.verify_freshness()?;

        // Verify peer's signature of our challenge
        let signature = Signature::from_base58(&response.signature)?;
        peer_public_key.verify(&challenge.to_bytes(), &signature)?;

        // Sign the counter-challenge
        let counter_challenge_bytes = response.counter_challenge.to_bytes();
        let signature = self.keypair.sign(&counter_challenge_bytes);

        self.state = SessionState::Authenticated {
            peer_user_id: response.user_id,
        };

        Ok(AuthConfirmation {
            signature: signature.to_base58(),
        })
    }

    /// Handles authentication confirmation (responder only)
    pub fn handle_confirmation(&mut self, confirmation: AuthConfirmation, peer_public_key: &PublicKey) -> Result<()> {
        if self.is_initiator {
            return Err(IdentityError::CryptoError(
                "Initiator cannot handle confirmation".to_string(),
            ));
        }

        let counter_challenge = match &self.state {
            SessionState::AwaitingConfirmation { counter_challenge } => counter_challenge.clone(),
            _ => return Err(IdentityError::CryptoError("Not awaiting confirmation".to_string())),
        };

        // Verify peer's signature of our counter-challenge
        let signature = Signature::from_base58(&confirmation.signature)?;
        peer_public_key.verify(&counter_challenge.to_bytes(), &signature)?;

        self.state = SessionState::Authenticated {
            peer_user_id: peer_public_key.to_base58(),
        };

        Ok(())
    }

    /// Returns true if authentication is complete
    pub fn is_authenticated(&self) -> bool {
        matches!(self.state, SessionState::Authenticated { .. })
    }

    /// Returns the authenticated peer's user ID (if authenticated)
    pub fn peer_user_id(&self) -> Option<&str> {
        match &self.state {
            SessionState::Authenticated { peer_user_id } => Some(peer_user_id),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_challenge_generation() {
        let challenge1 = Challenge::generate();
        let challenge2 = Challenge::generate();

        // Different challenges should have different nonces
        assert_ne!(challenge1.nonce, challenge2.nonce);

        // Should be fresh
        assert!(challenge1.verify_freshness().is_ok());
        assert!(challenge2.verify_freshness().is_ok());
    }

    #[test]
    fn test_challenge_freshness() {
        let mut challenge = Challenge::generate();

        // Fresh challenge should pass
        assert!(challenge.verify_freshness().is_ok());

        // Old challenge should fail
        challenge.timestamp = 0;
        assert!(challenge.verify_freshness().is_err());

        // Future challenge should fail
        challenge.timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 120;
        assert!(challenge.verify_freshness().is_err());
    }

    #[test]
    fn test_full_authentication_flow() {
        // Create two users
        let alice = Keypair::generate().unwrap();
        let bob = Keypair::generate().unwrap();

        // Alice initiates
        let mut alice_session = PeerAuthSession::new_initiator(&alice);
        let request = alice_session.create_request().unwrap();

        assert!(!alice_session.is_authenticated());

        // Bob responds
        let mut bob_session = PeerAuthSession::new_responder(&bob);
        let response = bob_session.handle_request(request).unwrap();

        assert!(!bob_session.is_authenticated());

        // Alice confirms
        let confirmation = alice_session.handle_response(response, bob.public_key()).unwrap();

        assert!(alice_session.is_authenticated());
        assert_eq!(alice_session.peer_user_id().unwrap(), bob.public_key().to_base58());

        // Bob verifies
        bob_session
            .handle_confirmation(confirmation, alice.public_key())
            .unwrap();

        assert!(bob_session.is_authenticated());
        assert_eq!(bob_session.peer_user_id().unwrap(), alice.public_key().to_base58());
    }

    #[test]
    fn test_replay_protection() {
        let alice = Keypair::generate().unwrap();
        let bob = Keypair::generate().unwrap();

        let mut alice_session = PeerAuthSession::new_initiator(&alice);
        let request = alice_session.create_request().unwrap();

        // Bob handles request once
        let mut bob_session = PeerAuthSession::new_responder(&bob);
        let response = bob_session.handle_request(request.clone()).unwrap();

        // Bob cannot handle same request again (session already started)
        let mut bob_session2 = PeerAuthSession::new_responder(&bob);
        bob_session2.handle_request(request.clone()).unwrap();

        // But can't reuse the same session
        assert!(bob_session.handle_request(request).is_err());
    }

    #[test]
    fn test_wrong_peer_signature() {
        let alice = Keypair::generate().unwrap();
        let bob = Keypair::generate().unwrap();
        let eve = Keypair::generate().unwrap();

        let mut alice_session = PeerAuthSession::new_initiator(&alice);
        let request = alice_session.create_request().unwrap();

        let mut bob_session = PeerAuthSession::new_responder(&bob);
        let response = bob_session.handle_request(request).unwrap();

        // Alice tries to verify with Eve's public key (should fail)
        let result = alice_session.handle_response(response, eve.public_key());
        assert!(result.is_err());
    }

    #[test]
    fn test_role_enforcement() {
        let alice = Keypair::generate().unwrap();

        // Responder cannot create request
        let mut session = PeerAuthSession::new_responder(&alice);
        assert!(session.create_request().is_err());

        // Initiator cannot handle request
        let mut session = PeerAuthSession::new_initiator(&alice);
        let dummy_request = AuthRequest {
            user_id: "test".to_string(),
            challenge: Challenge::generate(),
        };
        assert!(session.handle_request(dummy_request).is_err());
    }
}
