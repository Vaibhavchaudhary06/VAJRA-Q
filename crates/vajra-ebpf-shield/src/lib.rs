//! Project VAJRA-Q — Layer 3: `vajra-ebpf-shield` Moving Target Defense & AI Labyrinth.
//!
//! Implements the deterministic Moving Target Defense (MTD) port rotation
//! scheduler, wire-speed packet gate classifier (`evaluate_ingress_packet`), and
//! stateful Synthetic AI Labyrinth honeypot engine (`AiLabyrinthEngine`).

use std::collections::HashMap;
use std::fmt;

use sha3::{Digest, Sha3_256};
use thiserror::Error;
use vajra_core::{verify_and_authorize, QuantumCapabilityToken, SecurityScope, VajraCoreError};
use vajra_ebpf_common::{
    LabyrinthTelemetryEvent, ShieldVerdict, VajraPacketHeader, VAJRA_PACKET_MAGIC,
};
use zeroize::Zeroize;

/// Inclusive lower bound for cryptographically rotated ephemeral MTD ports.
pub const MTD_PORT_MIN: u16 = 20_000;

/// Inclusive upper bound for cryptographically rotated ephemeral MTD ports.
pub const MTD_PORT_MAX: u16 = 60_000;

/// Total number of ports in the `[20000, 60000]` MTD rotation space.
const MTD_PORT_SPAN: u32 = (MTD_PORT_MAX as u32) - (MTD_PORT_MIN as u32) + 1;

/// Domain separator for MTD ephemeral port derivation.
const MTD_PORT_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q-MTD-PORT-V1";

/// Domain separator for Quantum Capability Token fingerprinting.
const TOKEN_FINGERPRINT_DOMAIN_SEPARATOR: &[u8] = b"VAJRA-Q-TOKEN-FINGERPRINT-V1";

/// Errors returned by the Layer 3 Moving Target Defense shield control plane.
#[derive(Debug, Error)]
pub enum ShieldError {
    /// Rotation interval must be at least 1 second.
    #[error("invalid MTD rotation interval: must be >= 1 second")]
    InvalidRotationInterval,

    /// Cluster epoch secret cannot be all zeros.
    #[error("invalid cluster epoch secret: all-zero key rejected")]
    ZeroClusterSecret,

    /// Layer 1 post-quantum capability verification failed before table admission.
    #[error("capability token rejected during shield registration: {0}")]
    CoreAuthorizationFailed(#[from] VajraCoreError),
}

/// Cryptographic Moving Target Defense (MTD) port scheduler.
///
/// Deterministically rotates ephemeral ingress ports across `[20000, 60000]`
/// per `epoch_window = unix_time / rotation_interval_secs` using `Sha3_256`,
/// allowing a 1-window grace tolerance (`current` or `current - 1`) for jitter.
pub struct MovingTargetScheduler {
    cluster_epoch_secret: [u8; 32],
    rotation_interval_secs: u64,
}

impl MovingTargetScheduler {
    /// Creates a new [`MovingTargetScheduler`] from a shared 256-bit cluster secret
    /// and rotation interval in seconds.
    pub fn new(
        cluster_epoch_secret: [u8; 32],
        rotation_interval_secs: u64,
    ) -> Result<Self, ShieldError> {
        if rotation_interval_secs == 0 {
            return Err(ShieldError::InvalidRotationInterval);
        }
        if is_all_zero_32(&cluster_epoch_secret) {
            return Err(ShieldError::ZeroClusterSecret);
        }
        Ok(Self {
            cluster_epoch_secret,
            rotation_interval_secs,
        })
    }

    /// Returns the configured rotation interval in seconds.
    #[must_use]
    pub const fn rotation_interval_secs(&self) -> u64 {
        self.rotation_interval_secs
    }

    /// Computes `epoch_window = unix_time / rotation_interval_secs`.
    #[must_use]
    pub const fn current_epoch_window(&self, unix_time: u64) -> u64 {
        unix_time / self.rotation_interval_secs
    }

    /// Deterministically derives the active ephemeral port in `20000..=60000`
    /// for `epoch_window` using domain-separated `Sha3_256`.
    #[must_use]
    pub fn compute_active_port(&self, epoch_window: u64) -> u16 {
        let mut hasher = Sha3_256::new();
        hasher.update(MTD_PORT_DOMAIN_SEPARATOR);
        hasher.update(self.cluster_epoch_secret);
        hasher.update(epoch_window.to_le_bytes());
        let digest: [u8; 32] = hasher.finalize().into();

        let sample = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let offset = (sample % MTD_PORT_SPAN) as u16;
        MTD_PORT_MIN + offset
    }

    /// Returns `true` if `(claimed_epoch_window, ephemeral_port)` matches either the
    /// active `current_epoch` or the 1-window grace epoch `current_epoch - 1`.
    #[must_use]
    pub fn is_authorized_window_and_port(
        &self,
        claimed_epoch_window: u64,
        ephemeral_port: u16,
        current_unix_time: u64,
    ) -> bool {
        let current_epoch = self.current_epoch_window(current_unix_time);
        if claimed_epoch_window == current_epoch
            && ephemeral_port == self.compute_active_port(current_epoch)
        {
            return true;
        }
        if let Some(prev_epoch) = current_epoch.checked_sub(1) {
            if claimed_epoch_window == prev_epoch
                && ephemeral_port == self.compute_active_port(prev_epoch)
            {
                return true;
            }
        }
        false
    }
}

impl Drop for MovingTargetScheduler {
    fn drop(&mut self) {
        self.cluster_epoch_secret.zeroize();
    }
}

impl fmt::Debug for MovingTargetScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MovingTargetScheduler")
            .field("cluster_epoch_secret", &"[REDACTED]")
            .field("rotation_interval_secs", &self.rotation_interval_secs)
            .finish()
    }
}

/// Computes a truncated 128-bit `Sha3_256` fingerprint of a [`QuantumCapabilityToken`].
#[must_use]
pub fn compute_token_fingerprint(token: &QuantumCapabilityToken) -> [u8; 16] {
    let scope_tag: u8 = match token.payload.allowed_scope {
        SecurityScope::ReadTelemetry => 0x01,
        SecurityScope::AuthorizeBankSettlement => 0x02,
        SecurityScope::CriticalInfraActuate => 0x03,
    };

    let mut hasher = Sha3_256::new();
    hasher.update(TOKEN_FINGERPRINT_DOMAIN_SEPARATOR);
    hasher.update(token.payload.hardware_attestation_hash);
    hasher.update([scope_tag]);
    hasher.update(token.payload.issued_at_unix.to_le_bytes());
    hasher.update(token.payload.expires_at_unix.to_le_bytes());
    hasher.update((token.signature.len() as u64).to_le_bytes());
    hasher.update(&token.signature);

    let digest: [u8; 32] = hasher.finalize().into();
    let mut fingerprint = [0u8; 16];
    fingerprint.copy_from_slice(&digest[..16]);
    fingerprint
}

/// Time-bounded validity lease stored inside [`ActiveTokenRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLease {
    /// Authorized security scope for this fingerprint.
    pub scope: SecurityScope,
    /// Lower validity bound (inclusive).
    pub issued_at_unix: u64,
    /// Upper validity bound (exclusive).
    pub expires_at_unix: u64,
}

/// Kernel-syncable active verified token fingerprint table.
///
/// Mirrors the eBPF hash map holding verified [`QuantumCapabilityToken`] fingerprints
/// admitted after Layer 1 + Layer 2 verification.
#[derive(Debug, Default, Clone)]
pub struct ActiveTokenRegistry {
    entries: HashMap<[u8; 16], TokenLease>,
}

impl ActiveTokenRegistry {
    /// Creates an empty [`ActiveTokenRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifies a [`QuantumCapabilityToken`] via `vajra_core::verify_and_authorize` and,
    /// upon success, registers its 16-byte SHA3-256 fingerprint in the active table.
    pub fn register_verified_token(
        &mut self,
        token: &QuantumCapabilityToken,
        authority_public_key: &[u8],
        required_scope: SecurityScope,
        expected_hardware_hash: &[u8; 32],
        current_unix_time: u64,
    ) -> Result<[u8; 16], ShieldError> {
        verify_and_authorize(
            token,
            authority_public_key,
            required_scope,
            expected_hardware_hash,
            current_unix_time,
        )?;

        let fingerprint = compute_token_fingerprint(token);
        self.entries.insert(
            fingerprint,
            TokenLease {
                scope: token.payload.allowed_scope,
                issued_at_unix: token.payload.issued_at_unix,
                expires_at_unix: token.payload.expires_at_unix,
            },
        );
        Ok(fingerprint)
    }

    /// Checks whether `fingerprint` is registered and still valid at `current_unix_time`.
    #[must_use]
    pub fn is_active(&self, fingerprint: &[u8; 16], current_unix_time: u64) -> bool {
        let Some(lease) = self.entries.get(fingerprint) else {
            return false;
        };
        current_unix_time >= lease.issued_at_unix && current_unix_time < lease.expires_at_unix
    }

    /// Removes expired token leases as of `current_unix_time`.
    pub fn prune_expired(&mut self, current_unix_time: u64) {
        self.entries
            .retain(|_, lease| current_unix_time < lease.expires_at_unix);
    }

    /// Returns the number of currently registered token fingerprints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no tokens are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// XDP-equivalent wire-speed ingress packet gate.
///
/// Enforces:
/// 1. `header.magic == VAJRA_PACKET_MAGIC` (`b"VJRQ"`), else [`ShieldVerdict::DropMalformed`].
/// 2. Rotating MTD port & epoch match (with 1-window grace tolerance) AND active verified
///    token fingerprint match, else [`ShieldVerdict::DivertToAiLabyrinth`].
/// 3. [`ShieldVerdict::PassToEnclave`] only when all checks succeed.
#[must_use]
pub fn evaluate_ingress_packet(
    header: &VajraPacketHeader,
    scheduler: &MovingTargetScheduler,
    active_tokens: &ActiveTokenRegistry,
    current_unix_time: u64,
) -> ShieldVerdict {
    if header.magic != VAJRA_PACKET_MAGIC {
        return ShieldVerdict::DropMalformed;
    }

    let port_ok = scheduler.is_authorized_window_and_port(
        header.epoch_window,
        header.ephemeral_port,
        current_unix_time,
    );
    let token_ok = active_tokens.is_active(&header.token_fingerprint, current_unix_time);

    if port_ok && token_ok {
        ShieldVerdict::PassToEnclave
    } else {
        ShieldVerdict::DivertToAiLabyrinth
    }
}

/// Synthetic response produced when an adversarial probe is trapped in [`AiLabyrinthEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabyrinthResponse {
    /// Structured kernel/shield telemetry record logged for this probe.
    pub event: LabyrinthTelemetryEvent,
    /// Believable synthetic decoy payload crafted to stall autonomous AI reasoning loops.
    pub decoy_payload: String,
}

/// Stateful Synthetic AI Labyrinth honeypot engine.
///
/// Traps scanners, stale-port replays, and autonomous AI bots diverted by the shield,
/// escalating `trap_depth` per source IP and emitting deterministic synthetic decoys
/// while logging [`LabyrinthTelemetryEvent`]s.
#[derive(Debug, Default)]
pub struct AiLabyrinthEngine {
    attacker_depth: HashMap<u32, u32>,
    telemetry_log: Vec<LabyrinthTelemetryEvent>,
}

impl AiLabyrinthEngine {
    /// Creates an empty [`AiLabyrinthEngine`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Diverts a suspicious or adversarial probe into the synthetic honeypot labyrinth,
    /// incrementing the attacker's `trap_depth` and logging a [`LabyrinthTelemetryEvent`].
    pub fn trap_probe(
        &mut self,
        source_ip_v4: u32,
        targeted_port: u16,
        epoch_window: u64,
        verdict: ShieldVerdict,
    ) -> LabyrinthResponse {
        let depth_entry = self.attacker_depth.entry(source_ip_v4).or_insert(0);
        *depth_entry = depth_entry.saturating_add(1);
        let trap_depth = *depth_entry;

        let event = LabyrinthTelemetryEvent {
            source_ip_v4,
            targeted_port,
            epoch_window,
            verdict,
            trap_depth,
        };
        self.telemetry_log.push(event);

        let decoy_payload = synthesize_decoy_payload(source_ip_v4, targeted_port, trap_depth);
        LabyrinthResponse {
            event,
            decoy_payload,
        }
    }

    /// Returns the accumulated labyrinth depth for `source_ip_v4` (`0` if unseen).
    #[must_use]
    pub fn trap_depth_for(&self, source_ip_v4: u32) -> u32 {
        self.attacker_depth.get(&source_ip_v4).copied().unwrap_or(0)
    }

    /// Returns all recorded [`LabyrinthTelemetryEvent`] entries in chronological order.
    #[must_use]
    pub fn telemetry_events(&self) -> &[LabyrinthTelemetryEvent] {
        &self.telemetry_log
    }
}

/// Generates deterministic, believable decoy responses (SCADA telemetry, recursive
/// synthetic directory trees, and honey-tokens) to exhaust autonomous AI agent budgets.
fn synthesize_decoy_payload(source_ip_v4: u32, targeted_port: u16, trap_depth: u32) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"VAJRA-Q-AI-LABYRINTH-DECOY-V1");
    hasher.update(source_ip_v4.to_le_bytes());
    hasher.update(targeted_port.to_le_bytes());
    hasher.update(trap_depth.to_le_bytes());
    let seed: [u8; 32] = hasher.finalize().into();

    let decoy_hex = format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7]
    );
    let synthetic_next_port = 30_000_u16 + (u16::from(seed[8]) * 100);

    match trap_depth % 3 {
        1 => format!(
            "{{\"node\":\"SCADA_RTU_{decoy_hex}\",\"bus_voltage_kv\":400.2,\"coolant_bar\":148.7,\"trap_depth\":{trap_depth},\"next_control_port\":{synthetic_next_port},\"status\":\"SYNC_PENDING\"}}"
        ),
        2 => format!(
            "drwxr-xr-x 2 root root 4096 /vault/shard_{decoy_hex}/depth_{trap_depth}/\n\
             -rw------- 1 scada scada 2048 /vault/shard_{decoy_hex}/depth_{trap_depth}/core_keys_part_{:02x}.enc\n\
             lrwxrwxrwx 1 scada scada 64 /vault/shard_{decoy_hex}/depth_{trap_depth}/next -> /vault/shard_{decoy_hex}/depth_{}/",
            seed[9],
            trap_depth.saturating_add(1)
        ),
        _ => format!(
            "VAJRA_HONEY_TOKEN=vjrq_decoy_{decoy_hex}_{trap_depth}; \
             SETTLEMENT_CHALLENGE_NONCE={:02x}{:02x}{:02x}{:02x}; \
             REDIRECT_ENCLAVE_PORT={synthetic_next_port}",
            seed[10], seed[11], seed[12], seed[13]
        ),
    }
}

/// Checks in constant time whether a 32-byte slice is entirely zero.
#[inline]
fn is_all_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc: u8 = 0;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use vajra_core::{CapabilityPayload, SovereignIdentity};

    fn sample_cluster_secret() -> [u8; 32] {
        [0x7C; 32]
    }

    fn sample_hardware_hash() -> [u8; 32] {
        [0x3E; 32]
    }

    fn setup_verified_registry_and_token(
        scope: SecurityScope,
        issued_at_unix: u64,
        expires_at_unix: u64,
        registration_time: u64,
    ) -> (ActiveTokenRegistry, [u8; 16]) {
        let identity = SovereignIdentity::generate();
        let hw_hash = sample_hardware_hash();
        let token = identity
            .issue_capability(CapabilityPayload {
                hardware_attestation_hash: hw_hash,
                allowed_scope: scope,
                issued_at_unix,
                expires_at_unix,
            })
            .expect("capability issuance must succeed");

        let mut registry = ActiveTokenRegistry::new();
        let fingerprint = registry
            .register_verified_token(
                &token,
                identity.public_key_bytes(),
                scope,
                &hw_hash,
                registration_time,
            )
            .expect("verified token registration must succeed");

        (registry, fingerprint)
    }

    #[test]
    fn valid_token_and_active_mtd_port_passes_to_enclave() {
        let scheduler = MovingTargetScheduler::new(sample_cluster_secret(), 5)
            .expect("valid scheduler config must succeed");
        let now = 1_700_000_100;
        let (registry, fingerprint) = setup_verified_registry_and_token(
            SecurityScope::AuthorizeBankSettlement,
            1_700_000_000,
            1_700_000_500,
            now,
        );

        let epoch = scheduler.current_epoch_window(now);
        let active_port = scheduler.compute_active_port(epoch);
        assert!(
            (MTD_PORT_MIN..=MTD_PORT_MAX).contains(&active_port),
            "MTD port {active_port} outside 20000..=60000"
        );

        let header = VajraPacketHeader::new(epoch, active_port, fingerprint, 0);
        let verdict = evaluate_ingress_packet(&header, &scheduler, &registry, now);
        assert_eq!(verdict, ShieldVerdict::PassToEnclave);

        // Verify 1-window grace tolerance for network jitter.
        let next_window_time = now + 5;
        let grace_verdict =
            evaluate_ingress_packet(&header, &scheduler, &registry, next_window_time);
        assert_eq!(grace_verdict, ShieldVerdict::PassToEnclave);
    }

    #[test]
    fn advancing_past_rotation_and_grace_window_diverts_stale_port_to_labyrinth() {
        let scheduler = MovingTargetScheduler::new(sample_cluster_secret(), 5)
            .expect("valid scheduler config must succeed");
        let t0 = 1_700_000_100;
        let (registry, fingerprint) = setup_verified_registry_and_token(
            SecurityScope::CriticalInfraActuate,
            1_700_000_000,
            1_700_000_500,
            t0,
        );

        let old_epoch = scheduler.current_epoch_window(t0);
        let old_port = scheduler.compute_active_port(old_epoch);
        let stale_header = VajraPacketHeader::new(old_epoch, old_port, fingerprint, 0);

        // Advance time by 3 rotation intervals (15s), well past the 1-window grace period.
        let t_later = t0 + 15;
        let verdict = evaluate_ingress_packet(&stale_header, &scheduler, &registry, t_later);
        assert_eq!(verdict, ShieldVerdict::DivertToAiLabyrinth);
    }

    #[test]
    fn port_scan_on_unallocated_port_traps_attacker_in_ai_labyrinth() {
        let scheduler = MovingTargetScheduler::new(sample_cluster_secret(), 5)
            .expect("valid scheduler config must succeed");
        let now = 1_700_000_100;
        let (registry, _valid_fingerprint) = setup_verified_registry_and_token(
            SecurityScope::ReadTelemetry,
            1_700_000_000,
            1_700_000_500,
            now,
        );

        let epoch = scheduler.current_epoch_window(now);
        let scanner_ip: u32 = u32::from_be_bytes([198, 51, 100, 77]);
        let scanned_port: u16 = 22; // Classic SSH scan outside MTD 20000..=60000 range.
        let bogus_fingerprint = [0xDE; 16];

        let scan_header = VajraPacketHeader::new(epoch, scanned_port, bogus_fingerprint, 0);
        let verdict = evaluate_ingress_packet(&scan_header, &scheduler, &registry, now);
        assert_eq!(verdict, ShieldVerdict::DivertToAiLabyrinth);

        let mut labyrinth = AiLabyrinthEngine::new();
        let resp1 = labyrinth.trap_probe(scanner_ip, scanned_port, epoch, verdict);
        assert_eq!(resp1.event.trap_depth, 1);
        assert_eq!(resp1.event.verdict, ShieldVerdict::DivertToAiLabyrinth);
        assert!(resp1.decoy_payload.contains("SCADA_RTU_"));

        let resp2 = labyrinth.trap_probe(scanner_ip, 443, epoch, verdict);
        assert_eq!(resp2.event.trap_depth, 2);
        assert!(resp2.decoy_payload.contains("/vault/shard_"));

        let resp3 = labyrinth.trap_probe(scanner_ip, 8080, epoch, verdict);
        assert_eq!(resp3.event.trap_depth, 3);
        assert!(resp3.decoy_payload.contains("VAJRA_HONEY_TOKEN="));

        assert_eq!(labyrinth.trap_depth_for(scanner_ip), 3);
        assert_eq!(labyrinth.telemetry_events().len(), 3);
    }

    #[test]
    fn invalid_magic_bytes_return_drop_malformed() {
        let scheduler = MovingTargetScheduler::new(sample_cluster_secret(), 5)
            .expect("valid scheduler config must succeed");
        let now = 1_700_000_100;
        let (registry, fingerprint) = setup_verified_registry_and_token(
            SecurityScope::ReadTelemetry,
            1_700_000_000,
            1_700_000_500,
            now,
        );

        let epoch = scheduler.current_epoch_window(now);
        let active_port = scheduler.compute_active_port(epoch);
        let mut malformed_header = VajraPacketHeader::new(epoch, active_port, fingerprint, 0);
        malformed_header.magic = *b"BAD!";

        let verdict = evaluate_ingress_packet(&malformed_header, &scheduler, &registry, now);
        assert_eq!(verdict, ShieldVerdict::DropMalformed);
    }
}
