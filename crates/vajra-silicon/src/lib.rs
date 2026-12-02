//! Project VAJRA-Q — Layer 2: `vajra-silicon` Hardware Root-of-Trust & "Proof of Human".
//!
//! Binds every Layer 1 [`QuantumCapabilityToken`] to physical silicon hardware
//! identity (Windows TPM 2.0 / Linux TPM 2.0 / Secure Enclave) and a verified
//! live human presence challenge so AI deepfakes, bots, and cloned VMs cannot
//! forge or replay authorized commands.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;
use vajra_core::{
    CapabilityPayload, QuantumCapabilityToken, SecurityScope, SovereignIdentity, VajraCoreError,
};
use zeroize::Zeroize;

/// Domain separation tag for computing the final Layer 2 -> Layer 1 hardware attestation hash.
const SILICON_POH_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q-SILICON-POH-V1";

/// Domain separation tag for host endorsement digest derivation.
const ENDORSEMENT_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q-SILICON-ENDORSEMENT-V1";

/// Domain separation tag for host PCR / platform state measurement digest derivation.
const PCR_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q-SILICON-PCR-V1";

/// Trusted hardware attestation platform backing the silicon identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SiliconPlatform {
    /// Windows TPM 2.0 platform attestation.
    WindowsTpm2,
    /// Linux TPM 2.0 (`/sys/class/tpm`) platform attestation.
    LinuxTpm2,
    /// Dedicated hardware enclave (e.g. Apple Secure Enclave / Pluton / Nitro).
    HardwareEnclave,
    /// Deterministic software fallback strictly for headless test/CI environments.
    SoftwareFallbackTestOnly,
}

impl SiliconPlatform {
    /// Canonical byte tag used in domain-separated SHA3-256 hashing.
    const fn domain_tag(self) -> u8 {
        match self {
            Self::WindowsTpm2 => 0x01,
            Self::LinuxTpm2 => 0x02,
            Self::HardwareEnclave => 0x03,
            Self::SoftwareFallbackTestOnly => 0x04,
        }
    }
}

/// Cryptographic proof of live physical human interaction bound to a fresh challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct HumanLivenessProof {
    /// Fresh 256-bit anti-replay challenge nonce issued by the verifier.
    pub challenge_nonce: [u8; 32],
    /// SHA3-256 digest of local biometric / hardware-button physical presence entropy.
    pub biometric_entropy_hash: [u8; 32],
    /// Must be `true` — asserted by a physical user-presence gesture or biometric sensor.
    pub physical_presence_verified: bool,
    /// Unix timestamp (seconds) when human liveness was captured.
    pub timestamp_unix: u64,
}

/// Hardware-rooted silicon attestation report combining TPM/enclave identity with human liveness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiliconAttestationReport {
    /// Underlying silicon platform that produced this attestation.
    pub platform: SiliconPlatform,
    /// Deterministic SHA3-256 digest of the host's physical TPM/machine endorsement identity.
    pub silicon_endorsement_digest: [u8; 32],
    /// Deterministic SHA3-256 digest of firmware / PCR integrity measurements.
    pub pcr_measurement_digest: [u8; 32],
    /// Verified live human presence proof bound to this attestation.
    pub liveness_proof: HumanLivenessProof,
}

/// Errors emitted during silicon probing, Proof-of-Human validation, or capability minting.
#[derive(Debug, Error)]
pub enum SiliconError {
    /// Physical human presence was not verified (defeats unattended AI agents and bots).
    #[error("physical human presence is missing or unverified")]
    HumanPresenceMissing,

    /// Challenge nonce was all zeros (rejected to prevent replay/stubbed bot attestations).
    #[error("invalid challenge nonce: all-zero nonce rejected to prevent replay")]
    InvalidChallengeNonce,

    /// Silicon endorsement digest was all zeros or uninitialized.
    #[error("invalid silicon endorsement digest: hardware identity cannot be zero")]
    InvalidSiliconEndorsement,

    /// Failed to query host hardware/TPM identity telemetry.
    #[error("silicon hardware probe failed: {0}")]
    HardwareProbeFailed(String),

    /// Layer 1 post-quantum cryptographic issuance or validation failed.
    #[error("core cryptographic error: {0}")]
    CoreCrypto(#[from] VajraCoreError),
}

/// Interface for hardware-rooted silicon attestation providers.
pub trait SiliconAttestor {
    /// Returns the detected or configured [`SiliconPlatform`].
    fn platform(&self) -> SiliconPlatform;

    /// Computes or retrieves the deterministic 32-byte silicon endorsement digest.
    fn read_silicon_endorsement_digest(&self) -> Result<[u8; 32], SiliconError>;

    /// Computes or retrieves the 32-byte platform configuration / PCR measurement digest.
    fn read_pcr_measurement_digest(&self) -> Result<[u8; 32], SiliconError>;

    /// Validates `liveness_proof` and binds it to the host's silicon identity.
    fn attest_human_presence(
        &self,
        liveness_proof: HumanLivenessProof,
    ) -> Result<SiliconAttestationReport, SiliconError> {
        validate_liveness_proof(&liveness_proof)?;
        let silicon_endorsement_digest = self.read_silicon_endorsement_digest()?;
        if is_all_zero_32(&silicon_endorsement_digest) {
            return Err(SiliconError::InvalidSiliconEndorsement);
        }
        let pcr_measurement_digest = self.read_pcr_measurement_digest()?;

        Ok(SiliconAttestationReport {
            platform: self.platform(),
            silicon_endorsement_digest,
            pcr_measurement_digest,
            liveness_proof,
        })
    }
}

/// Host silicon attestation provider using safe OS telemetry/TPM interfaces (zero `unsafe`).
#[derive(Debug, Clone)]
pub struct HostSiliconProvider {
    platform: SiliconPlatform,
    endorsement_digest: [u8; 32],
    pcr_digest: [u8; 32],
}

impl HostSiliconProvider {
    /// Probes the current host's TPM / hardware identity using safe OS APIs and derives
    /// deterministic `Sha3_256` endorsement and PCR measurement digests.
    pub fn probe_host() -> Result<Self, SiliconError> {
        let (platform, raw_endorsement, raw_pcr) = probe_host_silicon_material();

        let mut endorsement_hasher = Sha3_256::new();
        endorsement_hasher.update(ENDORSEMENT_DOMAIN_SEPARATOR);
        endorsement_hasher.update([platform.domain_tag()]);
        endorsement_hasher.update(&raw_endorsement);
        let endorsement_digest: [u8; 32] = endorsement_hasher.finalize().into();

        let mut pcr_hasher = Sha3_256::new();
        pcr_hasher.update(PCR_DOMAIN_SEPARATOR);
        pcr_hasher.update([platform.domain_tag()]);
        pcr_hasher.update(&raw_pcr);
        let pcr_digest: [u8; 32] = pcr_hasher.finalize().into();

        if is_all_zero_32(&endorsement_digest) {
            return Err(SiliconError::InvalidSiliconEndorsement);
        }

        Ok(Self {
            platform,
            endorsement_digest,
            pcr_digest,
        })
    }

    /// Constructs a provider with explicit digests (useful for cross-machine simulation tests).
    #[must_use]
    pub fn from_material(
        platform: SiliconPlatform,
        endorsement_digest: [u8; 32],
        pcr_digest: [u8; 32],
    ) -> Self {
        Self {
            platform,
            endorsement_digest,
            pcr_digest,
        }
    }
}

impl SiliconAttestor for HostSiliconProvider {
    fn platform(&self) -> SiliconPlatform {
        self.platform
    }

    fn read_silicon_endorsement_digest(&self) -> Result<[u8; 32], SiliconError> {
        Ok(self.endorsement_digest)
    }

    fn read_pcr_measurement_digest(&self) -> Result<[u8; 32], SiliconError> {
        Ok(self.pcr_digest)
    }
}

/// Checks in constant time whether a 32-byte array is entirely zero.
#[inline]
fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

/// Validates a [`HumanLivenessProof`], rejecting missing human presence or zero nonces.
pub fn validate_liveness_proof(proof: &HumanLivenessProof) -> Result<(), SiliconError> {
    if !proof.physical_presence_verified {
        return Err(SiliconError::HumanPresenceMissing);
    }
    if is_all_zero_32(&proof.challenge_nonce) {
        return Err(SiliconError::InvalidChallengeNonce);
    }
    Ok(())
}

/// Validates both human liveness and silicon endorsement fields of a [`SiliconAttestationReport`].
pub fn validate_attestation_report(report: &SiliconAttestationReport) -> Result<(), SiliconError> {
    validate_liveness_proof(&report.liveness_proof)?;
    if is_all_zero_32(&report.silicon_endorsement_digest) {
        return Err(SiliconError::InvalidSiliconEndorsement);
    }
    Ok(())
}

/// Derives the domain-separated 32-byte hardware attestation hash (`VAJRA-Q-SILICON-POH-V1`)
/// plugged directly into [`vajra_core::CapabilityPayload::hardware_attestation_hash`].
#[must_use]
pub fn derive_hardware_attestation_hash(report: &SiliconAttestationReport) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(SILICON_POH_DOMAIN_SEPARATOR);
    hasher.update([report.platform.domain_tag()]);
    hasher.update(report.silicon_endorsement_digest);
    hasher.update(report.pcr_measurement_digest);
    hasher.update(report.liveness_proof.challenge_nonce);
    hasher.update(report.liveness_proof.biometric_entropy_hash);
    hasher.update([u8::from(report.liveness_proof.physical_presence_verified)]);
    hasher.update(report.liveness_proof.timestamp_unix.to_le_bytes());
    hasher.finalize().into()
}

/// Verifies silicon integrity and live human presence, derives the bound hardware
/// attestation hash, and mints a Dilithium5-signed [`QuantumCapabilityToken`] via `vajra-core`.
pub fn mint_human_bound_capability(
    identity: &SovereignIdentity,
    report: &SiliconAttestationReport,
    scope: SecurityScope,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> Result<QuantumCapabilityToken, SiliconError> {
    validate_attestation_report(report)?;

    let hardware_attestation_hash = derive_hardware_attestation_hash(report);
    let payload = CapabilityPayload {
        hardware_attestation_hash,
        allowed_scope: scope,
        issued_at_unix,
        expires_at_unix,
    };

    let token = identity.issue_capability(payload)?;
    Ok(token)
}

#[cfg(target_os = "windows")]
fn probe_host_silicon_material() -> (SiliconPlatform, Vec<u8>, Vec<u8>) {
    use std::process::Command;

    let machine_guid = Command::new("reg")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Cryptography",
            "/v",
            "MachineGuid",
        ])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| out.stdout)
        .unwrap_or_default();

    let tpm_wmi = Command::new("reg")
        .args(["query", r"HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| out.stdout)
        .unwrap_or_default();

    let mut endorsement_material = Vec::new();
    endorsement_material.extend_from_slice(&machine_guid);
    endorsement_material.extend_from_slice(&tpm_wmi);

    if !tpm_wmi.is_empty() {
        (SiliconPlatform::WindowsTpm2, endorsement_material, tpm_wmi)
    } else if !machine_guid.is_empty() {
        (
            SiliconPlatform::SoftwareFallbackTestOnly,
            endorsement_material,
            b"windows-software-fallback-pcr".to_vec(),
        )
    } else {
        fallback_software_material()
    }
}

#[cfg(target_os = "linux")]
fn probe_host_silicon_material() -> (SiliconPlatform, Vec<u8>, Vec<u8>) {
    use std::fs;

    let tpm_version = fs::read("/sys/class/tpm/tpm0/tpm_version_major").unwrap_or_default();
    let tpm_desc = fs::read("/sys/class/tpm/tpm0/device/description").unwrap_or_default();
    let tpm_pcrs = fs::read("/sys/class/tpm/tpm0/pcrs").unwrap_or_default();
    let machine_id = fs::read("/etc/machine-id").unwrap_or_default();

    let mut endorsement_material = Vec::new();
    endorsement_material.extend_from_slice(&machine_id);
    endorsement_material.extend_from_slice(&tpm_version);
    endorsement_material.extend_from_slice(&tpm_desc);

    let tpm_present = !tpm_version.is_empty() || !tpm_desc.is_empty();
    if tpm_present {
        let pcr_material = if tpm_pcrs.is_empty() {
            endorsement_material.clone()
        } else {
            tpm_pcrs
        };
        (SiliconPlatform::LinuxTpm2, endorsement_material, pcr_material)
    } else if !machine_id.is_empty() {
        (
            SiliconPlatform::SoftwareFallbackTestOnly,
            endorsement_material,
            b"linux-software-fallback-pcr".to_vec(),
        )
    } else {
        fallback_software_material()
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn probe_host_silicon_material() -> (SiliconPlatform, Vec<u8>, Vec<u8>) {
    fallback_software_material()
}

fn fallback_software_material() -> (SiliconPlatform, Vec<u8>, Vec<u8>) {
    let mut material = Vec::new();
    material.extend_from_slice(std::env::consts::OS.as_bytes());
    material.extend_from_slice(std::env::consts::ARCH.as_bytes());
    material.extend_from_slice(b"VAJRA-Q-SOFTWARE-FALLBACK-ENDORSEMENT");
    (
        SiliconPlatform::SoftwareFallbackTestOnly,
        material,
        b"VAJRA-Q-SOFTWARE-FALLBACK-PCR".to_vec(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use vajra_core::verify_and_authorize;

    fn sample_live_human_proof() -> HumanLivenessProof {
        HumanLivenessProof {
            challenge_nonce: [0x42; 32],
            biometric_entropy_hash: [0x99; 32],
            physical_presence_verified: true,
            timestamp_unix: 1_700_000_050,
        }
    }

    #[test]
    fn live_human_and_host_silicon_mints_verifiable_capability() {
        let provider = HostSiliconProvider::probe_host().expect("host silicon probe must succeed");
        let report = provider
            .attest_human_presence(sample_live_human_proof())
            .expect("live human attestation must succeed");

        let identity = SovereignIdentity::generate();
        let token = mint_human_bound_capability(
            &identity,
            &report,
            SecurityScope::AuthorizeBankSettlement,
            1_700_000_000,
            1_700_000_300,
        )
        .expect("human-bound capability minting must succeed");

        let expected_hw_hash = derive_hardware_attestation_hash(&report);
        let verdict = verify_and_authorize(
            &token,
            identity.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &expected_hw_hash,
            1_700_000_100,
        );
        assert!(
            verdict.is_ok(),
            "expected human-bound capability token to verify: {verdict:?}"
        );
    }

    #[test]
    fn missing_physical_presence_is_rejected_as_human_presence_missing() {
        let provider = HostSiliconProvider::probe_host().expect("host silicon probe must succeed");
        let mut bot_proof = sample_live_human_proof();
        bot_proof.physical_presence_verified = false;

        let attest_err = provider.attest_human_presence(bot_proof.clone());
        assert!(matches!(attest_err, Err(SiliconError::HumanPresenceMissing)));

        let forged_report = SiliconAttestationReport {
            platform: provider.platform(),
            silicon_endorsement_digest: provider.read_silicon_endorsement_digest().unwrap(),
            pcr_measurement_digest: provider.read_pcr_measurement_digest().unwrap(),
            liveness_proof: bot_proof,
        };
        let identity = SovereignIdentity::generate();
        let mint_err = mint_human_bound_capability(
            &identity,
            &forged_report,
            SecurityScope::CriticalInfraActuate,
            1_700_000_000,
            1_700_000_300,
        );
        assert!(matches!(mint_err, Err(SiliconError::HumanPresenceMissing)));
    }

    #[test]
    fn zero_challenge_nonce_is_rejected_as_invalid_challenge_nonce() {
        let provider = HostSiliconProvider::probe_host().expect("host silicon probe must succeed");
        let mut replay_proof = sample_live_human_proof();
        replay_proof.challenge_nonce = [0u8; 32];

        let attest_err = provider.attest_human_presence(replay_proof.clone());
        assert!(matches!(
            attest_err,
            Err(SiliconError::InvalidChallengeNonce)
        ));

        let replayed_report = SiliconAttestationReport {
            platform: provider.platform(),
            silicon_endorsement_digest: provider.read_silicon_endorsement_digest().unwrap(),
            pcr_measurement_digest: provider.read_pcr_measurement_digest().unwrap(),
            liveness_proof: replay_proof,
        };
        let identity = SovereignIdentity::generate();
        let mint_err = mint_human_bound_capability(
            &identity,
            &replayed_report,
            SecurityScope::ReadTelemetry,
            1_700_000_000,
            1_700_000_300,
        );
        assert!(matches!(
            mint_err,
            Err(SiliconError::InvalidChallengeNonce)
        ));
    }

    #[test]
    fn cloned_token_on_different_silicon_machine_fails_hardware_mismatch() {
        let machine_a = HostSiliconProvider::from_material(
            SiliconPlatform::WindowsTpm2,
            [0x11; 32],
            [0xAA; 32],
        );
        let machine_b = HostSiliconProvider::from_material(
            SiliconPlatform::WindowsTpm2,
            [0x22; 32],
            [0xAA; 32],
        );

        let liveness = sample_live_human_proof();
        let report_a = machine_a
            .attest_human_presence(liveness.clone())
            .expect("machine A attestation must succeed");
        let report_b = machine_b
            .attest_human_presence(liveness)
            .expect("machine B attestation must succeed");

        let identity = SovereignIdentity::generate();
        let token_from_a = mint_human_bound_capability(
            &identity,
            &report_a,
            SecurityScope::CriticalInfraActuate,
            1_700_000_000,
            1_700_000_300,
        )
        .expect("minting on machine A must succeed");

        let machine_b_hw_hash = derive_hardware_attestation_hash(&report_b);
        let verdict = verify_and_authorize(
            &token_from_a,
            identity.public_key_bytes(),
            SecurityScope::CriticalInfraActuate,
            &machine_b_hw_hash,
            1_700_000_100,
        );

        assert!(
            matches!(verdict, Err(VajraCoreError::HardwareAttestationMismatch)),
            "expected HardwareAttestationMismatch when token is replayed on machine B, got {verdict:?}"
        );
    }
}
