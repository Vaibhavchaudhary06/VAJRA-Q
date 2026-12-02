# Security Policy — Project VAJRA-Q

## 1. Cryptographic & Systems Guarantees

Project VAJRA-Q enforces defense-in-depth across four independent security boundaries:

- **Post-Quantum Signatures (`vajra-core`):**
  - **ML-DSA / Dilithium5** (NIST Level-5 lattice-based signature scheme via `pqcrypto-dilithium = "0.5"`).
  - **SHA3-512** (`sha3 = "0.10"`) domain-separated pre-hashing (`VAJRA-Q::ML-DSA-87::CAPABILITY-TOKEN::V1`) over deterministic `bincode` payload serialization.
  - **Immediate RAM Scrubbing:** `SovereignIdentity` implements `Drop` using `zeroize::Zeroize::zeroize()` so private key bytes are wiped from heap memory on drop; `Debug` redacts key material.
- **Hardware Root-of-Trust & Proof of Human (`vajra-silicon`):**
  - Binds every `CapabilityPayload` to a domain-separated `Sha3_256` hardware attestation digest (`VAJRA-Q-SILICON-POH-V1`) incorporating Windows TPM 2.0 / Linux TPM 2.0 endorsement telemetry and a fresh non-zero `challenge_nonce` + verified physical human presence.
- **Moving Target Defense & AI Labyrinth (`vajra-ebpf-common` & `vajra-ebpf-shield`):**
  - Ephemeral port rotation across `20000..=60000` derived via domain-separated `Sha3_256` (`VAJRA-Q-MTD-PORT-V1`) with `Drop`-zeroized `cluster_epoch_secret` and a 1-window grace tolerance.
  - Unauthenticated probes, malformed packets, and stale-port replays are deflected into `AiLabyrinthEngine` rather than reaching the enclave.
- **Memory Safety & Formal Verification:**
  - Workspace-wide `unsafe_code = "forbid"` and `unused_must_use = "deny"` in `Cargo.toml`.
  - Release profile hardening: `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`.
  - **Kani Formal Verification (`#[cfg(kani)]`):** `verification::prove_no_scope_escalation_or_expiry_bypass` formally proves `verify_and_authorize` cannot permit scope escalation, hardware attestation mismatch, or expired/not-yet-valid capability tokens.
  - **Wasmtime Isolation (`vajra-enclave`):** Executes workloads with zero host imports (`&[]` — no filesystem, sockets, or env vars), bounded linear memory (`StoreLimitsBuilder`), and deterministic CPU fuel limits (`consume_fuel(true)`).

---

## 2. Responsible Disclosure Policy

If you discover a cryptographic weakness, authorization bypass, memory-safety issue, or sandbox escape in Project VAJRA-Q:

1. **Do not open a public GitHub issue** or publish exploit details prior to coordinated remediation.
2. Report vulnerabilities privately to the project maintainers (via GitHub Private Vulnerability Reporting / Security Advisories on the repository).
3. Include:
   - Affected crate(s) and file path(s).
   - Minimal reproduction test case or Kani counterexample.
   - Impact assessment across the 4 defense layers.
4. Maintainers will acknowledge receipt within **48 hours**, validate the report, and coordinate a patched release before public advisory disclosure.

---

## 3. Production Hardening Checklist (Banking, Government & Defense Sidecars)

- [ ] **Enforce Loopback / mTLS Isolation:** Keep `VAJRA_BIND_ADDR=127.0.0.1:8080` when deploying `vajra-gateway` as a local host sidecar; when exposing `0.0.0.0:8080` inside containers, terminate mutually authenticated TLS (mTLS) at an ingress proxy or service mesh.
- [ ] **Require Real Hardware TPM 2.0:** Reject `SiliconPlatform::SoftwareFallbackTestOnly` in production policy gates; verify PCR measurements match signed golden firmware digests.
- [ ] **Rotate Cluster Epoch Secrets:** Provision high-entropy 256-bit `cluster_epoch_secret` keys from an HSM/KMS and rotate on schedule.
- [ ] **Run Release Binaries Only:** Deploy binaries built with `--release --locked` so `lto = "fat"`, `panic = "abort"`, and `strip = true` are active.
- [ ] **Non-Root Least-Privilege Container:** Run containers using the unprivileged `vajra` user with read-only root filesystem (`--read-only`) and dropped Linux capabilities (`--cap-drop=ALL`).
- [ ] **Verify Formal & CI Gates:** Require both `RUSTFLAGS="-D warnings" cargo check --workspace`, `cargo test --workspace`, and `cargo kani -p vajra-core` to pass before promoting artifacts to production.
