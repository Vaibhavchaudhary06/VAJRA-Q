#![no_std]
//! Project VAJRA-Q — Layer 3: `vajra-ebpf-common` Shared Kernel/Userspace ABI.
//!
//! Zero-allocation `#![no_std]` `#[repr(C)]` packet headers, verdicts, and
//! telemetry structures shared between Linux `aya` XDP/eBPF kernel programs
//! and the `vajra-ebpf-shield` userspace control plane.

/// Magic byte sequence identifying VAJRA-Q authenticated control-plane packets.
pub const VAJRA_PACKET_MAGIC: [u8; 4] = *b"VJRQ";

/// Packet header inspected at wire speed by the XDP/eBPF gate before enclave ingress.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VajraPacketHeader {
    /// Protocol magic; must equal [`VAJRA_PACKET_MAGIC`] (`b"VJRQ"`).
    pub magic: [u8; 4],
    /// Moving Target Defense epoch window index (`unix_time / rotation_interval_secs`).
    pub epoch_window: u64,
    /// Ephemeral destination port derived for `epoch_window`.
    pub ephemeral_port: u16,
    /// Truncated SHA3-256 fingerprint of the bound Layer 1 `QuantumCapabilityToken`.
    pub token_fingerprint: [u8; 16],
    /// Reserved protocol flags.
    pub flags: u8,
}

impl VajraPacketHeader {
    /// Constructs a new [`VajraPacketHeader`] with [`VAJRA_PACKET_MAGIC`].
    #[must_use]
    #[inline]
    pub const fn new(
        epoch_window: u64,
        ephemeral_port: u16,
        token_fingerprint: [u8; 16],
        flags: u8,
    ) -> Self {
        Self {
            magic: VAJRA_PACKET_MAGIC,
            epoch_window,
            ephemeral_port,
            token_fingerprint,
            flags,
        }
    }

    /// Returns `true` if `magic` matches [`VAJRA_PACKET_MAGIC`].
    #[must_use]
    #[inline]
    pub fn has_valid_magic(&self) -> bool {
        self.magic == VAJRA_PACKET_MAGIC
    }
}

/// Disposition verdict returned by the XDP/eBPF packet classifier.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShieldVerdict {
    /// Authenticated human + valid quantum token + valid rotating MTD port.
    PassToEnclave = 1,
    /// Unknown scanner, stale/wrong rotating port, replay attempt, or AI bot probe.
    DivertToAiLabyrinth = 2,
    /// Invalid magic bytes or structurally malformed header.
    DropMalformed = 3,
}

/// Telemetry record emitted when an adversarial or malformed probe hits the shield.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LabyrinthTelemetryEvent {
    /// Source IPv4 address in network/host `u32` representation.
    pub source_ip_v4: u32,
    /// Destination port targeted by the probe.
    pub targeted_port: u16,
    /// MTD epoch window active when the event was recorded.
    pub epoch_window: u64,
    /// Classifier verdict for the probe.
    pub verdict: ShieldVerdict,
    /// Cumulative labyrinth recursion depth assigned to this attacker IP.
    pub trap_depth: u32,
}
