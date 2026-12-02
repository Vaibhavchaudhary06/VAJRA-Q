//! Project VAJRA-Q — End-to-End 4-Layer Sovereign Defense Demonstration.
//!
//! Run with:
//! `cargo run -p vajra-enclave --example full_shield_demo`

use vajra_core::{SecurityScope, SovereignIdentity};
use vajra_ebpf_common::{ShieldVerdict, VajraPacketHeader};
use vajra_ebpf_shield::{
    evaluate_ingress_packet, ActiveTokenRegistry, AiLabyrinthEngine, MovingTargetScheduler,
};
use vajra_enclave::{EnclavePolicy, SovereignEnclaveRuntime};
use vajra_silicon::{
    derive_hardware_attestation_hash, mint_human_bound_capability, HostSiliconProvider,
    HumanLivenessProof, SiliconAttestor,
};

const SETTLEMENT_WASM_WAT: &[u8] = br#"
    (module
        (memory (export "mem") 1)
        (func (export "settle_tx") (param $gross i64) (param $fee_bps i64) (result i64)
            (local $fee i64)
            (local.set $fee
                (i64.div_s
                    (i64.mul (local.get $gross) (local.get $fee_bps))
                    (i64.const 10000)))
            (i64.sub (local.get $gross) (local.get $fee))
        )
    )
"#;

fn main() {
    let now: u64 = 1_764_690_000;
    let runtime = SovereignEnclaveRuntime::new().expect("enclave runtime must initialize");
    let scheduler =
        MovingTargetScheduler::new([0xA7; 32], 5).expect("MTD scheduler must initialize");
    let mut active_tokens = ActiveTokenRegistry::new();
    let mut labyrinth = AiLabyrinthEngine::new();

    println!("============================================================");
    println!("  PROJECT VAJRA-Q :: 4-LAYER SOVEREIGN DEFENSE ENGINE DEMO  ");
    println!("============================================================\n");

    // -------------------------------------------------------------------------
    // SCENARIO 1: Sovereign Human Operator Authorizing a Critical Transaction
    // -------------------------------------------------------------------------
    println!("[SCENARIO 1] Sovereign Human Operator -> Bank Core Settlement");

    // Layer 2: Silicon Proof-of-Human
    let silicon = HostSiliconProvider::probe_host().expect("host silicon probe failed");
    let human_liveness = HumanLivenessProof {
        challenge_nonce: [0x31; 32],
        biometric_entropy_hash: [0x7F; 32],
        physical_presence_verified: true,
        timestamp_unix: now - 2,
    };
    let report = silicon
        .attest_human_presence(human_liveness)
        .expect("human attestation failed");
    let hw_hash = derive_hardware_attestation_hash(&report);
    println!(
        "  [Layer 2: vajra-silicon] Platform={:?}, HardwareHash={:02x}{:02x}{:02x}{:02x}...",
        report.platform, hw_hash[0], hw_hash[1], hw_hash[2], hw_hash[3]
    );

    // Layer 1: Dilithium5 Post-Quantum Capability Token
    let authority = SovereignIdentity::generate();
    let token = mint_human_bound_capability(
        &authority,
        &report,
        SecurityScope::AuthorizeBankSettlement,
        now - 5,
        now + 120,
    )
    .expect("token minting failed");
    println!(
        "  [Layer 1: vajra-core]    Minted ML-DSA/Dilithium5 token (sig={} bytes)",
        token.signature.len()
    );

    // Layer 3: Moving Target Defense Port + Token Fingerprint Registration
    let fingerprint = active_tokens
        .register_verified_token(
            &token,
            authority.public_key_bytes(),
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            now,
        )
        .expect("shield registration failed");
    let epoch = scheduler.current_epoch_window(now);
    let active_port = scheduler.compute_active_port(epoch);
    let valid_header = VajraPacketHeader::new(epoch, active_port, fingerprint, 0);
    println!(
        "  [Layer 3: vajra-shield]  Epoch={}, Rotating MTD Port={}, Verdict={:?}",
        epoch,
        active_port,
        evaluate_ingress_packet(&valid_header, &scheduler, &active_tokens, now)
    );

    // Layer 4: Fuel-Metered Wasmtime Enclave Execution
    let policy = EnclavePolicy {
        max_fuel_instructions: 10_000,
        max_memory_bytes: 1024 * 1024,
        required_scope: SecurityScope::AuthorizeBankSettlement,
    };
    let (settled_amount, remaining_fuel) = runtime
        .execute_guarded_workload(
            &policy,
            &report,
            &token,
            authority.public_key_bytes(),
            &valid_header,
            &scheduler,
            &active_tokens,
            now,
            SETTLEMENT_WASM_WAT,
            "settle_tx",
            &[50_000_000, 15],
        )
        .expect("guarded settlement execution failed");

    println!(
        "  [Layer 4: vajra-enclave] Settled Net Amount={} (Fuel Used={}/{})\n",
        settled_amount,
        policy.max_fuel_instructions - remaining_fuel,
        policy.max_fuel_instructions
    );

    // -------------------------------------------------------------------------
    // SCENARIO 2: Autonomous AI Bot / Deepfake Attack Blocked & Trapped
    // -------------------------------------------------------------------------
    println!("[SCENARIO 2] Autonomous AI Bot / Deepfake Attack Simulation");

    // 2A. Layer 2 blocks bot lacking physical human presence
    let bot_liveness = HumanLivenessProof {
        challenge_nonce: [0x12; 32],
        biometric_entropy_hash: [0x00; 32],
        physical_presence_verified: false,
        timestamp_unix: now,
    };
    let bot_attest = silicon.attest_human_presence(bot_liveness);
    println!(
        "  [Layer 2: vajra-silicon] Unattended bot liveness rejected -> {:?}",
        bot_attest.unwrap_err()
    );

    // 2B. Layer 3 diverts bot port-scan / stolen-port replay into AI Labyrinth
    let attacker_ip = u32::from_be_bytes([203, 0, 113, 66]);
    let rogue_header = VajraPacketHeader::new(epoch, 22, [0xFA; 16], 0);
    let rogue_verdict = evaluate_ingress_packet(&rogue_header, &scheduler, &active_tokens, now);
    assert_eq!(rogue_verdict, ShieldVerdict::DivertToAiLabyrinth);

    for probe_port in [22_u16, 443, 8443] {
        let probe_header = VajraPacketHeader::new(epoch, probe_port, [0xFA; 16], 0);
        let verdict = evaluate_ingress_packet(&probe_header, &scheduler, &active_tokens, now);
        let trap = labyrinth.trap_probe(attacker_ip, probe_port, epoch, verdict);
        println!(
            "  [Layer 3: AI Labyrinth]  Port={} -> {:?}, trap_depth={}, decoy={}",
            probe_port, trap.event.verdict, trap.event.trap_depth, trap.decoy_payload
        );
    }

    // 2C. Layer 4 Enclave refuses execution on stale/diverted header before WASM init
    let stale_time = now + 30; // Past MTD rotation + grace window
    let enclave_err = runtime.execute_guarded_workload(
        &policy,
        &report,
        &token,
        authority.public_key_bytes(),
        &valid_header,
        &scheduler,
        &active_tokens,
        stale_time,
        SETTLEMENT_WASM_WAT,
        "settle_tx",
        &[50_000_000, 15],
    );
    println!(
        "  [Layer 4: vajra-enclave] Replay past MTD rotation halted -> {:?}",
        enclave_err.unwrap_err()
    );
    println!(
        "\nTotal Labyrinth Telemetry Events Logged: {}",
        labyrinth.telemetry_events().len()
    );
}
