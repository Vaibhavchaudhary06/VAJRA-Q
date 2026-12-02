//! Project VAJRA-Q — Layer 1: `vajra-core` Post-Quantum Zero-Trust Cryptography.
//!
//! Provides NIST Level-5 lattice-based post-quantum signatures (ML-DSA / Dilithium5)
//! over domain-separated SHA3-512 digests to issue and verify unforgeable,
//! hardware-bound, time-bounded [`QuantumCapabilityToken`]s.

use std::fmt;

use pqcrypto_dilithium::dilithium5;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use thiserror::Error;
use zeroize::Zeroize;

/// Domain separation tag prepended before hashing [`CapabilityPayload`] with SHA3-512.
const CAPABILITY_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q::ML-DSA-87::CAPABILITY-TOKEN::V1";

/// Discrete authorization scopes enforced across VAJRA-Q layers.
///
/// Exact matching is enforced; possessing a higher or different scope never
/// implicitly grants another scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecurityScope {
    /// Read-only access to sanitized system telemetry and audit streams.
    ReadTelemetry,
    /// Authorization for sovereign banking core settlement transactions.
    AuthorizeBankSettlement,
    /// Actuation commands for defense or critical infrastructure controllers.
    CriticalInfraActuate,
}

/// Hardware-bound, time-bounded authorization claims protected by a Dilithium5 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityPayload {
    /// Cryptographic digest of the Layer 2 hardware attestation quote (e.g. TPM 2.0 PCR quote).
    pub hardware_attestation_hash: [u8; 32],
    /// Exact capability scope authorized by this token.
    pub allowed_scope: SecurityScope,
    /// Unix timestamp (seconds) at which this capability becomes valid.
    pub issued_at_unix: u64,
    /// Exclusive Unix timestamp (seconds) at which this capability expires.
    pub expires_at_unix: u64,
}

/// Post-quantum signed capability token binding a [`CapabilityPayload`] to a
/// Dilithium5 detached signature over its SHA3-512 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuantumCapabilityToken {
    /// Verified authorization claims.
    pub payload: CapabilityPayload,
    /// Raw Dilithium5 detached signature bytes over the domain-separated SHA3-512 payload digest.
    pub signature: Vec<u8>,
}

/// Errors returned during identity key handling, capability issuance, or verification.
#[derive(Debug, Error)]
pub enum VajraCoreError {
    /// Failed to deterministically encode or decode a capability payload.
    #[error("capability payload serialization failed: {0}")]
    Serialization(#[from] bincode::Error),

    /// Provided Dilithium5 public key bytes failed length or structural validation.
    #[error("invalid Dilithium5 public key bytes")]
    InvalidPublicKey,

    /// Stored Dilithium5 secret key bytes failed length or structural validation.
    #[error("invalid Dilithium5 secret key bytes")]
    InvalidSecretKey,

    /// Provided Dilithium5 detached signature bytes failed length or structural validation.
    #[error("invalid Dilithium5 detached signature format")]
    InvalidSignatureFormat,

    /// Dilithium5 signature verification failed against the payload digest and authority public key.
    #[error("Dilithium5 signature verification failed")]
    SignatureVerificationFailed,

    /// The capability payload contains an inverted or empty validity window.
    #[error("invalid token validity window: issued_at ({issued_at}) >= expires_at ({expires_at})")]
    InvalidValidityWindow {
        /// Token issuance timestamp.
        issued_at: u64,
        /// Token expiration timestamp.
        expires_at: u64,
    },

    /// Current time precedes the token's issuance timestamp.
    #[error("capability token is not yet valid: current ({current_time}) < issued_at ({issued_at})")]
    TokenNotYetValid {
        /// Evaluated current Unix timestamp.
        current_time: u64,
        /// Token issuance timestamp.
        issued_at: u64,
    },

    /// Token has reached or passed its expiration timestamp.
    #[error("capability token expired: current ({current_time}) >= expires_at ({expires_at})")]
    TokenExpired {
        /// Evaluated current Unix timestamp.
        current_time: u64,
        /// Token expiration timestamp.
        expires_at: u64,
    },

    /// Token scope does not exactly match the requested operation scope.
    #[error("scope escalation denied: required {required:?}, token grants {granted:?}")]
    ScopeMismatch {
        /// Scope demanded by the guarded operation.
        required: SecurityScope,
        /// Scope encoded inside the capability token.
        granted: SecurityScope,
    },

    /// Token's bound hardware attestation hash does not match the verifier's expected hardware hash.
    #[error("hardware attestation mismatch: token is not bound to this silicon identity")]
    HardwareAttestationMismatch,
}

/// Sovereign post-quantum signing identity backed by Dilithium5 (NIST Level-5 ML-DSA).
///
/// Private key material is explicitly scrubbed from RAM via [`Zeroize::zeroize`]
/// immediately when the identity is dropped.
pub struct SovereignIdentity {
    public_key_bytes: Vec<u8>,
    secret_key_bytes: Vec<u8>,
}

impl SovereignIdentity {
    /// Generates a fresh NIST Level-5 Dilithium5 keypair.
    #[must_use]
    pub fn generate() -> Self {
        let (public_key, mut secret_key) = dilithium5::keypair();
        let public_key_bytes = public_key.as_bytes().to_vec();
        let secret_key_bytes = secret_key.as_bytes().to_vec();
        // Best-effort zeroization of the temporary FFI secret key buffer if mutable bytes are exposed;
        // note `pqcrypto_dilithium` stores bytes internally, so we overwrite our owned copy on Drop.
        let _ = &mut secret_key;
        Self {
            public_key_bytes,
            secret_key_bytes,
        }
    }

    /// Returns the raw Dilithium5 public key bytes for distribution to verifiers.
    #[must_use]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    /// Issues a signed [`QuantumCapabilityToken`] for the supplied [`CapabilityPayload`].
    ///
    /// Computes a domain-separated SHA3-512 digest of the deterministically serialized
    /// payload and signs the digest using Dilithium5 `detached_sign()`.
    pub fn issue_capability(
        &self,
        payload: CapabilityPayload,
    ) -> Result<QuantumCapabilityToken, VajraCoreError> {
        let digest = compute_payload_digest(&payload)?;
        let secret_key = dilithium5::SecretKey::from_bytes(&self.secret_key_bytes)
            .map_err(|_| VajraCoreError::InvalidSecretKey)?;
        let signature = dilithium5::detached_sign(&digest, &secret_key);
        Ok(QuantumCapabilityToken {
            payload,
            signature: signature.as_bytes().to_vec(),
        })
    }
}

impl Drop for SovereignIdentity {
    fn drop(&mut self) {
        self.secret_key_bytes.zeroize();
    }
}

impl fmt::Debug for SovereignIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SovereignIdentity")
            .field("public_key_len", &self.public_key_bytes.len())
            .field("secret_key_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Computes the domain-separated SHA3-512 digest of a [`CapabilityPayload`].
fn compute_payload_digest(payload: &CapabilityPayload) -> Result<[u8; 64], VajraCoreError> {
    let encoded_payload = bincode::serialize(payload)?;
    let mut hasher = Sha3_512::new();
    hasher.update(CAPABILITY_DOMAIN_SEPARATOR);
    hasher.update((encoded_payload.len() as u64).to_le_bytes());
    hasher.update(&encoded_payload);
    let digest: [u8; 64] = hasher.finalize().into();
    Ok(digest)
}

/// Constant-time 32-byte slice comparison to avoid timing side-channels on hardware hashes.
#[inline]
fn constant_time_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut idx = 0;
    while idx < 32 {
        diff |= lhs[idx] ^ rhs[idx];
        idx += 1;
    }
    diff == 0
}

/// Enforces time-window validity, exact scope equality, and hardware attestation binding.
///
/// Isolated as a pure, allocation-free Rust function so both runtime callers and Kani
/// formal verification harnesses inspect the exact same authorization gate.
pub fn verify_policy_constraints(
    payload: &CapabilityPayload,
    required_scope: SecurityScope,
    expected_hardware_hash: &[u8; 32],
    current_unix_time: u64,
) -> Result<(), VajraCoreError> {
    if payload.issued_at_unix >= payload.expires_at_unix {
        return Err(VajraCoreError::InvalidValidityWindow {
            issued_at: payload.issued_at_unix,
            expires_at: payload.expires_at_unix,
        });
    }

    if current_unix_time < payload.issued_at_unix {
        return Err(VajraCoreError::TokenNotYetValid {
            current_time: current_unix_time,
            issued_at: payload.issued_at_unix,
        });
    }

    if current_unix_time >= payload.expires_at_unix {
        return Err(VajraCoreError::TokenExpired {
            current_time: current_unix_time,
            expires_at: payload.expires_at_unix,
        });
    }

    if payload.allowed_scope != required_scope {
        return Err(VajraCoreError::ScopeMismatch {
            required: required_scope,
            granted: payload.allowed_scope,
        });
    }

    if !constant_time_eq_32(&payload.hardware_attestation_hash, expected_hardware_hash) {
        return Err(VajraCoreError::HardwareAttestationMismatch);
    }

    Ok(())
}

/// Verifies a [`QuantumCapabilityToken`] and authorizes execution for `required_scope`.
///
/// Enforces:
/// 1. Validity window and expiration bounds (`issued_at_unix <= current_unix_time < expires_at_unix`).
/// 2. Exact [`SecurityScope`] equality (zero implicit privilege escalation).
/// 3. Exact 32-byte hardware attestation hash match.
/// 4. Post-quantum Dilithium5 signature verification over the payload's SHA3-512 digest.
pub fn verify_and_authorize(
    token: &QuantumCapabilityToken,
    authority_public_key: &[u8],
    required_scope: SecurityScope,
    expected_hardware_hash: &[u8; 32],
    current_unix_time: u64,
) -> Result<(), VajraCoreError> {
    verify_policy_constraints(
        &token.payload,
        required_scope,
        expected_hardware_hash,
        current_unix_time,
    )?;

    verify_token_signature(token, authority_public_key)
}

#[cfg(not(kani))]
fn verify_token_signature(
    token: &QuantumCapabilityToken,
    authority_public_key: &[u8],
) -> Result<(), VajraCoreError> {
    let public_key = dilithium5::PublicKey::from_bytes(authority_public_key)
        .map_err(|_| VajraCoreError::InvalidPublicKey)?;
    let signature = dilithium5::DetachedSignature::from_bytes(&token.signature)
        .map_err(|_| VajraCoreError::InvalidSignatureFormat)?;
    let digest = compute_payload_digest(&token.payload)?;

    dilithium5::verify_detached_signature(&signature, &digest, &public_key)
        .map_err(|_| VajraCoreError::SignatureVerificationFailed)
}

#[cfg(kani)]
fn verify_token_signature(
    _token: &QuantumCapabilityToken,
    _authority_public_key: &[u8],
) -> Result<(), VajraCoreError> {
    // Under Kani symbolic model checking, model the C FFI signature check as a
    // worst-case nondeterministic oracle so we prove policy invariants hold even
    // if an adversary somehow possessed a passing signature check.
    if kani::any() {
        Ok(())
    } else {
        Err(VajraCoreError::SignatureVerificationFailed)
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    fn any_security_scope() -> SecurityScope {
        let variant: u8 = kani::any();
        kani::assume(variant < 3);
        match variant {
            0 => SecurityScope::ReadTelemetry,
            1 => SecurityScope::AuthorizeBankSettlement,
            _ => SecurityScope::CriticalInfraActuate,
        }
    }

    /// Formal Kani proof guaranteeing that `verify_and_authorize` can NEVER
    /// succeed if:
    /// - the token's scope differs from `required_scope` (no scope escalation),
    /// - the token's hardware attestation hash differs from `expected_hardware_hash`, or
    /// - the token is expired, not yet valid, or has an invalid validity window.
    #[kani::proof]
    fn prove_no_scope_escalation_or_expiry_bypass() {
        let payload = CapabilityPayload {
            hardware_attestation_hash: kani::any(),
            allowed_scope: any_security_scope(),
            issued_at_unix: kani::any(),
            expires_at_unix: kani::any(),
        };
        let token = QuantumCapabilityToken {
            payload: payload.clone(),
            signature: Vec::new(),
        };

        let required_scope = any_security_scope();
        let expected_hardware_hash: [u8; 32] = kani::any();
        let current_unix_time: u64 = kani::any();

        let verdict = verify_and_authorize(
            &token,
            &[],
            required_scope,
            &expected_hardware_hash,
            current_unix_time,
        );

        // Whenever authorization is granted, every single security invariant MUST hold.
        if verdict.is_ok() {
            assert_eq!(payload.allowed_scope, required_scope);
            assert_eq!(payload.hardware_attestation_hash, expected_hardware_hash);
            assert!(payload.issued_at_unix < payload.expires_at_unix);
            assert!(current_unix_time >= payload.issued_at_unix);
            assert!(current_unix_time < payload.expires_at_unix);
        }

        // Explicitly prove rejection under every violation class.
        if payload.allowed_scope != required_scope {
            assert!(verdict.is_err());
        }
        if payload.hardware_attestation_hash != expected_hardware_hash {
            assert!(verdict.is_err());
        }
        if current_unix_time >= payload.expires_at_unix
            || current_unix_time < payload.issued_at_unix
            || payload.issued_at_unix >= payload.expires_at_unix
        {
            assert!(verdict.is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hardware_hash() -> [u8; 32] {
        [0xA5; 32]
    }

    fn issue_valid_token(
        identity: &SovereignIdentity,
        scope: SecurityScope,
        hardware_hash: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> QuantumCapabilityToken {
        identity
            .issue_capability(CapabilityPayload {
                hardware_attestation_hash: hardware_hash,
                allowed_scope: scope,
                issued_at_unix,
                expires_at_unix,
            })
            .expect("Dilithium5 capability issuance must succeed")
    }

    #[test]
    fn valid_authorization_succeeds() {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let token = issue_valid_token(
            &identity,
            SecurityScope::AuthorizeBankSettlement,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );

        let result = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            1_700_000_120,
        );
        assert!(result.is_ok(), "expected valid token to authorize: {result:?}");
    }

    #[test]
    fn expired_token_is_rejected() {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let token = issue_valid_token(
            &identity,
            SecurityScope::ReadTelemetry,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );

        // Boundary timestamp (current == expires_at_unix) must be rejected.
        let at_expiry = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::ReadTelemetry,
            &hw_hash,
            1_700_000_300,
        );
        assert!(matches!(at_expiry, Err(VajraCoreError::TokenExpired { .. })));

        // Timestamp strictly after expiry must be rejected.
        let after_expiry = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::ReadTelemetry,
            &hw_hash,
            1_700_000_999,
        );
        assert!(matches!(
            after_expiry,
            Err(VajraCoreError::TokenExpired { .. })
        ));
    }

    #[test]
    fn scope_escalation_is_rejected() {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let token = issue_valid_token(
            &identity,
            SecurityScope::ReadTelemetry,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );

        let result = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::CriticalInfraActuate,
            &hw_hash,
            1_700_000_100,
        );
        assert!(matches!(
            result,
            Err(VajraCoreError::ScopeMismatch {
                required: SecurityScope::CriticalInfraActuate,
                granted: SecurityScope::ReadTelemetry,
            })
        ));
    }

    #[test]
    fn hardware_mismatch_is_rejected() {
        let identity = SovereignIdentity::generate();
        let issued_hw_hash = sample_hardware_hash();
        let rogue_hw_hash = [0x5A; 32];
        let token = issue_valid_token(
            &identity,
            SecurityScope::CriticalInfraActuate,
            issued_hw_hash,
            1_700_000_000,
            1_700_000_300,
        );

        let result = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::CriticalInfraActuate,
            &rogue_hw_hash,
            1_700_000_100,
        );
        assert!(matches!(
            result,
            Err(VajraCoreError::HardwareAttestationMismatch)
        ));
    }

    #[test]
    fn tampered_signature_and_payload_are_rejected() {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let mut token = issue_valid_token(
            &identity,
            SecurityScope::AuthorizeBankSettlement,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );

        // Flip a byte in the Dilithium5 signature.
        token.signature[0] ^= 0xFF;
        let tampered_sig_result = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            1_700_000_100,
        );
        assert!(matches!(
            tampered_sig_result,
            Err(VajraCoreError::SignatureVerificationFailed)
        ));

        // Restore valid signature, then tamper with payload expiry timestamp.
        let mut payload_tampered = issue_valid_token(
            &identity,
            SecurityScope::AuthorizeBankSettlement,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );
        payload_tampered.payload.expires_at_unix = 1_900_000_000;
        let tampered_payload_result = verify_and_authorize(
            &payload_tampered,
            identity.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            1_700_000_100,
        );
        assert!(matches!(
            tampered_payload_result,
            Err(VajraCoreError::SignatureVerificationFailed)
        ));

        // Verification with a different sovereign identity's public key must also fail.
        let other_identity = SovereignIdentity::generate();
        let valid_token = issue_valid_token(
            &identity,
            SecurityScope::AuthorizeBankSettlement,
            hw_hash,
            1_700_000_000,
            1_700_000_300,
        );
        let wrong_key_result = verify_and_authorize(
            &valid_token,
            other_identity.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            1_700_000_100,
        );
        assert!(matches!(
            wrong_key_result,
            Err(VajraCoreError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn not_yet_valid_and_inverted_window_are_rejected() {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let token = issue_valid_token(
            &identity,
            SecurityScope::ReadTelemetry,
            hw_hash,
            1_700_000_100,
            1_700_000_300,
        );

        let before_issue = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::ReadTelemetry,
            &hw_hash,
            1_700_000_050,
        );
        assert!(matches!(
            before_issue,
            Err(VajraCoreError::TokenNotYetValid { .. })
        ));

        let inverted_token = issue_valid_token(
            &identity,
            SecurityScope::ReadTelemetry,
            hw_hash,
            1_700_000_300,
            1_700_000_100,
        );
        let inverted_result = verify_and_authorize(
            &inverted_token,
            identity.public_key_bytes(),
            SecurityScope::ReadTelemetry,
            &hw_hash,
            1_700_000_200,
        );
        assert!(matches!(
            inverted_result,
            Err(VajraCoreError::InvalidValidityWindow { .. })
        ));
    }
}
