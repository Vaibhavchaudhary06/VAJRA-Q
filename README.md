# Project VAJRA-Q

[![CI & Kani Verification](https://github.com/Vaibhavchaudhary06/VAJRA-Q/actions/workflows/ci.yml/badge.svg)](https://github.com/Vaibhavchaudhary06/VAJRA-Q/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![DOI](https://img.shields.io/badge/DOI-10.13140%2FRG.2.2.33874.80328-00f3ff.svg)](https://doi.org/10.13140/RG.2.2.33874.80328)

**Project VAJRA-Q** is a 4-layer sovereign zero-trust cybersecurity defense engine written in Rust (`unsafe_code = "forbid"`), engineered to protect banking cores, government systems, defense communications, and critical infrastructure against autonomous AI attacks and future quantum adversaries. See the published technical whitepaper ([WHITEPAPER.md](WHITEPAPER.md) / [WHITEPAPER.html](WHITEPAPER.html), Report ID: `QURA-TR-2026-VAJRA-Q-V0.1.0`, DOI: [`10.13140/RG.2.2.33874.80328`](https://doi.org/10.13140/RG.2.2.33874.80328)).

---

## 4-Layer Defense Architecture

```mermaid
flowchart LR
    OP["Physical Human Operator<br/>& TPM 2.0 / Enclave"] --> L2["Layer 2: vajra-silicon<br/>Proof-of-Human & Hardware Hash"]
    L2 --> L1["Layer 1: vajra-core<br/>ML-DSA (Dilithium5) + SHA3-512<br/>Capability Token"]
    L1 --> L3["Layer 3: vajra-ebpf-shield<br/>MTD Rotating Port (20000..=60000)<br/>& Token Fingerprint Gate"]
    L3 -->|PassToEnclave| L4["Layer 4: vajra-enclave<br/>Fuel-Metered, Zero-Import<br/>Wasmtime Isolation Cell"]
    L3 -->|DivertToAiLabyrinth| LAB["Synthetic AI Labyrinth<br/>SCADA Decoys, Recursive Vaults,<br/>Honey-Tokens"]
    L5["vajra-gateway (127.0.0.1:8080)<br/>Cyber SOC & Red-Team Playground"] -. orchestrates .-> L2
```

| Layer | Crate | Core Responsibility |
| :--- | :--- | :--- |
| **Layer 1** | [`crates/vajra-core`](crates/vajra-core/src/lib.rs) | NIST Level-5 post-quantum signatures (ML-DSA / Dilithium5) over domain-separated SHA3-512 digests, zeroized key storage, capability scoping, and Kani formal verification harnesses. |
| **Layer 2** | [`crates/vajra-silicon`](crates/vajra-silicon/src/lib.rs) | Hardware-rooted silicon attestation (Windows TPM 2.0 / Linux TPM 2.0) + live human liveness challenge (`HumanLivenessProof`), defeating deepfakes, bots, and cloned VM replay. |
| **Layer 3** | [`crates/vajra-ebpf-common`](crates/vajra-ebpf-common/src/lib.rs) & [`crates/vajra-ebpf-shield`](crates/vajra-ebpf-shield/src/lib.rs) | `#![no_std]` `#[repr(C)]` kernel/userspace ABI, SHA3-256 Moving Target Defense (MTD) port rotation (`20000..=60000`), and stateful `AiLabyrinthEngine` honeypot traps. |
| **Layer 4** | [`crates/vajra-enclave`](crates/vajra-enclave/src/lib.rs) | Zero-ambient-permission Wasmtime isolation cells with strict `StoreLimitsBuilder` memory caps and deterministic CPU fuel metering. |
| **Sidecar & SOC** | [`crates/vajra-gateway`](crates/vajra-gateway/src/main.rs) | Pure user-space Axum HTTP/JSON sidecar API and dark-mode Cyber SOC & Red-Team Playground (`127.0.0.1:8080`). |

---

## Quickstart

### 1. Build & Run the Full Workspace Test Suite

```bash
cargo check --workspace
cargo test --workspace
```

### 2. Run the 4-Layer CLI Demonstration

```bash
cargo run -p vajra-enclave --example full_shield_demo
```

### 3. Launch the Live Cyber SOC & Red-Team Playground

```bash
cargo run -p vajra-gateway
```

Then open **`http://127.0.0.1:8080`** in your browser to:
- Monitor live **MTD Ephemeral Port** rotations (`5s` epoch countdown), active Dilithium5 token counts, and enclave settlement counts (`GET /api/telemetry`).
- Trigger **Authorize & Execute Inside Wasmtime Enclave** (`POST /api/simulate/human-settlement`) to inspect real hardware attestation hashes, Dilithium5 signatures, and fuel consumption.
- Launch **Red-Team AI Attack Simulations** (`POST /api/simulate/ai-attack`) across 4 vectors (`deepfake_no_liveness`, `quantum_forged_sig`, `stale_port_replay`, `wasm_infinite_loop`) and watch the **AI Labyrinth** trap feed populate in real time.

---

## Enterprise Deployment Models

1. **Banking & Fintech Core APIs:**
   - Place `vajra-gateway` as a local loopback sidecar in front of core settlement ledgers.
   - Require `SecurityScope::AuthorizeBankSettlement` tokens bound to teller/approver TPM 2.0 silicon and live biometric/hardware-key liveness before deterministic settlement calculations execute inside `vajra-enclave`.
2. **Government & Defense Telemetry:**
   - Separate read-only audit streams (`SecurityScope::ReadTelemetry`) from physical actuation (`SecurityScope::CriticalInfraActuate`) using strict non-hierarchical scope equality verified by Kani proofs.
   - Rotate ingress ports every few seconds via `MovingTargetScheduler` across clustered nodes sharing a zeroized `cluster_epoch_secret`, diverting unauthorized reconnaissance into `AiLabyrinthEngine` SCADA decoys.
3. **Sovereign Cloud Infrastructure:**
   - Deploy `vajra-ebpf-common` `#[repr(C)]` packet headers and verdicts on Linux XDP/eBPF ingress hooks (`aya`), offloading unauthenticated traffic at wire speed before payloads ever touch userspace or `vajra-enclave` Wasmtime cells.

---

## Citation

If you use or reference **Project VAJRA-Q** in academic research, security audits, or sovereign architecture designs, please cite:

```bibtex
@techreport{chaudhary2026vajraq,
  author      = {Chaudhary, Vaibhav},
  title       = {Project VAJRA-Q: Architecting a Memory-Safe, Formally Verified 4-Layer Sovereign Defense Engine Against Post-Quantum and Autonomous AI Threats},
  institution = {Qura Technologies, India},
  year        = {2026},
  month       = {dec},
  number      = {QURA-TR-2026-VAJRA-Q-V0.1.0},
  doi         = {10.13140/RG.2.2.33874.80328},
  url         = {https://doi.org/10.13140/RG.2.2.33874.80328}
}
```
