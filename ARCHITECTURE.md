# Project VAJRA-Q :: Technical Architecture & Cryptographic Specification

## 1. Workspace Safety & Hardening Baseline

Every crate in the workspace inherits `[workspace.lints.rust]` from the root [`Cargo.toml`](Cargo.toml):
- `unsafe_code = "forbid"` — guarantees zero `unsafe` Rust blocks across all 6 crates (`vajra-core`, `vajra-silicon`, `vajra-ebpf-common`, `vajra-ebpf-shield`, `vajra-enclave`, and `vajra-gateway`).
- `unused_must_use = "deny"` — prevents silently discarding security verdicts, fuel budgets, or errors.
- `[profile.release]` uses `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, and `strip = true`.

---

## 2. Layer 1 — Post-Quantum Zero-Trust Cryptography (`vajra-core`)

### 2.1 Primitives & Digest Construction
- **Signature Scheme:** NIST Level-5 lattice-based ML-DSA / Dilithium5 (`pqcrypto-dilithium = "0.5"`).
- **Pre-Hash & Domain Separation:** Before signing or verifying, `CapabilityPayload` is deterministically serialized with `bincode` (1.3) and hashed with `Sha3_512` (`sha3 = "0.10"`) under an explicit domain separator:
  ```text
  SHA3-512("VAJRA-Q::ML-DSA-87::CAPABILITY-TOKEN::V1" || len_le64(payload) || bincode(payload))
  ```
- **Capability Structure (`CapabilityPayload`):**
  - `hardware_attestation_hash: [u8; 32]`
  - `allowed_scope: SecurityScope` (`ReadTelemetry`, `AuthorizeBankSettlement`, `CriticalInfraActuate`)
  - `issued_at_unix: u64`
  - `expires_at_unix: u64`

### 2.2 Memory Zeroization Guarantees
`SovereignIdentity` owns `secret_key_bytes: Vec<u8>` and implements:
- `Drop` calling `self.secret_key_bytes.zeroize()` (`zeroize = "1.8"`), scrubbing private key bytes from heap RAM immediately upon drop.
- A custom `fmt::Debug` implementation that redacts `secret_key_bytes` as `"[REDACTED]"`.

### 2.3 Authorization Gate (`verify_and_authorize`)
Authorization succeeds (`Ok(())`) **if and only if**:
1. Validity window is well-formed (`issued_at_unix < expires_at_unix`).
2. Evaluation time falls within `[issued_at_unix, expires_at_unix)`.
3. `payload.allowed_scope == required_scope` (exact equality; no implicit escalation).
4. `payload.hardware_attestation_hash` matches `expected_hardware_hash` via constant-time comparison (`constant_time_eq_32`).
5. Dilithium5 `verify_detached_signature` validates the signature over the domain-separated SHA3-512 digest against `authority_public_key`.

### 2.4 Kani Formal Verification (`#[cfg(kani)]`)
The pure-Rust policy gate `verify_policy_constraints` is verified by `verification::prove_no_scope_escalation_or_expiry_bypass` (`#[kani::proof]`). Under Kani symbolic model checking, the C FFI signature check is modeled as a worst-case nondeterministic oracle (`if kani::any() { Ok(()) } else { Err(...) }`), mathematically proving that **even if an adversary passed a signature check**, `verify_and_authorize` can never return `Ok(())` on scope mismatch, hardware hash mismatch, expired timestamp, not-yet-valid timestamp, or inverted validity window.

---

## 3. Layer 2 — Silicon "Proof of Human" (`vajra-silicon`)

`vajra-silicon` prevents AI deepfakes, headless bots, and VM image cloning from minting or replaying capability tokens:
- **Platform Discovery (`HostSiliconProvider`):**
  - **Windows (`WindowsTpm2`):** Queries `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` and `HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI` safely via `std::process::Command` (`reg query`) and hashes raw material with `Sha3_256` (`VAJRA-Q-SILICON-ENDORSEMENT-V1` / `VAJRA-Q-SILICON-PCR-V1`).
  - **Linux (`LinuxTpm2`):** Reads `/sys/class/tpm/tpm0/*` and `/etc/machine-id` via `std::fs::read`.
  - **Fallback (`SoftwareFallbackTestOnly`):** Used only when TPM hardware telemetry is unavailable.
- **Liveness Validation:** `validate_liveness_proof` rejects `physical_presence_verified == false` (`SiliconError::HumanPresenceMissing`) and all-zero `challenge_nonce` (`SiliconError::InvalidChallengeNonce`).
- **Silicon-Bound Digest (`derive_hardware_attestation_hash`):** Computes a 32-byte `Sha3_256` digest with domain separator `"VAJRA-Q-SILICON-POH-V1"` over `platform`, `silicon_endorsement_digest`, `pcr_measurement_digest`, `challenge_nonce`, `biometric_entropy_hash`, `physical_presence_verified`, and `timestamp_unix`.

---

## 4. Layer 3 — Kernel Moving Target Defense & AI Labyrinth (`vajra-ebpf-common` & `vajra-ebpf-shield`)

### 4.1 `#![no_std]` Kernel/Userspace ABI (`vajra-ebpf-common`)
- `VajraPacketHeader` (`#[repr(C)]`): `magic: [u8; 4]` (`b"VJRQ"`), `epoch_window: u64`, `ephemeral_port: u16`, `token_fingerprint: [u8; 16]`, `flags: u8`.
- `ShieldVerdict` (`#[repr(u8)]`): `PassToEnclave = 1`, `DivertToAiLabyrinth = 2`, `DropMalformed = 3`.
- `LabyrinthTelemetryEvent` (`#[repr(C)]`): `source_ip_v4: u32`, `targeted_port: u16`, `epoch_window: u64`, `verdict: ShieldVerdict`, `trap_depth: u32`.

### 4.2 Moving Target Defense Port Rotation (`MovingTargetScheduler`)
- Stores a 32-byte `cluster_epoch_secret` (zeroized on `Drop`).
- Computes `epoch_window = unix_time / rotation_interval_secs`.
- Derives the active ephemeral port in `20000..=60000`:
  ```text
  digest = SHA3-256("VAJRA-Q-MTD-PORT-V1" || cluster_epoch_secret || epoch_window.to_le_bytes())
  ephemeral_port = 20000 + (u32::from_le_bytes(digest[0..4]) % 40001)
  ```
- Accepts `current_epoch` and a 1-window grace epoch (`current_epoch - 1`) to absorb network jitter while rejecting stale replays past the grace window.

### 4.3 Synthetic AI Labyrinth (`AiLabyrinthEngine`)
Packets failing MTD port validation or `ActiveTokenRegistry` fingerprint checks return `ShieldVerdict::DivertToAiLabyrinth` and enter `AiLabyrinthEngine::trap_probe`. Each attacker `source_ip_v4` receives an incrementing `trap_depth` and deterministic `Sha3_256`-seeded decoys cycling across synthetic SCADA RTU JSON telemetry, recursive `/vault/shard_*` filesystem listings, and fake `VAJRA_HONEY_TOKEN` settlement prompts.

---

## 5. Layer 4 — Fuel-Metered Wasmtime Enclave (`vajra-enclave`)

`SovereignEnclaveRuntime` runs Wasmtime (`30.0.2`, Cranelift + WAT) with `consume_fuel(true)` and executes workloads inside `execute_guarded_workload` only after Layers 2, 1, and 3 all succeed:
- **Zero Ambient Permissions:** `Instance::new(&mut store, &module, &[])` supplies an empty import slice—no WASI filesystem, no network sockets, no clock, and no environment variables.
- **Resource & Compute Bounds:** `StoreLimitsBuilder` enforces `max_memory_bytes` (plus 1 instance, 1 table, 1 memory), while `store.set_fuel(policy.max_fuel_instructions)` deterministically traps infinite loops or runaway compute (`EnclaveError::FuelExhaustedOrTrap`).

---

## 6. Layer 5 — Sidecar API & Cyber SOC (`vajra-gateway`)

`vajra-gateway` binds `127.0.0.1:8080` purely in user space via Axum and Tokio:
- `GET /` — Embedded single-file Cyber SOC & Red-Team Playground UI (`dashboard.html`).
- `GET /api/telemetry` — Live MTD port, epoch countdown, active token count, settlement counter, and `AiLabyrinthEngine` trap logs.
- `POST /api/simulate/human-settlement` — End-to-end Layer 1–4 authorized WAT settlement execution.
- `POST /api/simulate/ai-attack` — Real-time red-team simulation for `deepfake_no_liveness`, `quantum_forged_sig`, `stale_port_replay`, and `wasm_infinite_loop`.
