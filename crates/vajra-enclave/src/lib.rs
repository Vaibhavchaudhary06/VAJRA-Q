//! Project VAJRA-Q — Layer 4: `vajra-enclave` Fuel-Metered Wasmtime Isolation Cell.
//!
//! Enforces full 4-layer zero-trust execution:
//! 1. Layer 2 (`vajra-silicon`): Validates physical silicon & live human attestation.
//! 2. Layer 1 (`vajra-core`): Verifies ML-DSA / Dilithium5 capability token & scope.
//! 3. Layer 3 (`vajra-ebpf-shield`): Verifies wire-speed rotating MTD port & token fingerprint.
//! 4. Layer 4 (`vajra-enclave`): Runs the payload inside a zero-ambient-permission,
//!    memory-capped, CPU-fuel-metered Wasmtime sandbox.

use thiserror::Error;
use vajra_core::{verify_and_authorize, QuantumCapabilityToken, SecurityScope, VajraCoreError};
use vajra_ebpf_common::{ShieldVerdict, VajraPacketHeader};
use vajra_ebpf_shield::{evaluate_ingress_packet, ActiveTokenRegistry, MovingTargetScheduler};
use vajra_silicon::{
    derive_hardware_attestation_hash, validate_attestation_report, SiliconAttestationReport,
    SiliconError,
};
use wasmtime::{Config, Engine, Instance, Module, Store, StoreLimits, StoreLimitsBuilder, Val};

/// Resource and authorization policy enforced for an isolated enclave workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnclavePolicy {
    /// Maximum Wasmtime fuel units (instructions) before deterministic termination.
    pub max_fuel_instructions: u64,
    /// Maximum linear memory bytes permitted inside the sandbox.
    pub max_memory_bytes: usize,
    /// Exact Layer 1 [`SecurityScope`] required to enter this enclave cell.
    pub required_scope: SecurityScope,
}

/// Errors emitted by the 4-layer enclave gate or Wasmtime isolation runtime.
#[derive(Debug, Error)]
pub enum EnclaveError {
    /// Layer 1 post-quantum capability verification failed.
    #[error("Layer 1 capability authorization failed: {0}")]
    CoreAuthFailed(#[from] VajraCoreError),

    /// Layer 2 physical silicon / Proof-of-Human verification failed.
    #[error("Layer 2 silicon Proof-of-Human failed: {0}")]
    SiliconCheckFailed(#[from] SiliconError),

    /// Layer 3 Moving Target Defense shield blocked or diverted the packet.
    #[error("Layer 3 shield blocked ingress with verdict {verdict:?}")]
    ShieldBlocked {
        /// Disposition verdict emitted by `evaluate_ingress_packet`.
        verdict: ShieldVerdict,
    },

    /// Wasmtime sandbox terminated execution due to fuel exhaustion, memory cap, or trap.
    #[error("Layer 4 enclave trap or fuel exhaustion: {0}")]
    FuelExhaustedOrTrap(String),

    /// WebAssembly / WAT module failed compilation or validation.
    #[error("WASM compilation failed: {0}")]
    WasmCompilationError(String),
}

/// Zero-ambient-permission, fuel-metered Wasmtime runtime for Project VAJRA-Q.
pub struct SovereignEnclaveRuntime {
    engine: Engine,
}

impl SovereignEnclaveRuntime {
    /// Initializes a new [`SovereignEnclaveRuntime`] with deterministic fuel metering enabled.
    pub fn new() -> Result<Self, EnclaveError> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine =
            Engine::new(&config).map_err(|e| EnclaveError::WasmCompilationError(e.to_string()))?;
        Ok(Self { engine })
    }

    /// Executes a WebAssembly (`.wasm` or `.wat`) workload ONLY after all 4 defense
    /// layers verify successfully, returning `(result_value, remaining_fuel)`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_guarded_workload(
        &self,
        policy: &EnclavePolicy,
        attestation_report: &SiliconAttestationReport,
        token: &QuantumCapabilityToken,
        authority_public_key: &[u8],
        packet_header: &VajraPacketHeader,
        scheduler: &MovingTargetScheduler,
        active_tokens: &ActiveTokenRegistry,
        current_unix_time: u64,
        wasm_or_wat: &[u8],
        entry_export: &str,
        args: &[i64],
    ) -> Result<(i64, u64), EnclaveError> {
        // Layer 2: Verify physical silicon identity and live human liveness proof.
        validate_attestation_report(attestation_report)?;
        let expected_hardware_hash = derive_hardware_attestation_hash(attestation_report);

        // Layer 1: Verify ML-DSA / Dilithium5 signature, exact scope, expiry, and silicon binding.
        verify_and_authorize(
            token,
            authority_public_key,
            policy.required_scope,
            &expected_hardware_hash,
            current_unix_time,
        )?;

        // Layer 3: Verify wire-speed rotating MTD port and active token fingerprint.
        let verdict =
            evaluate_ingress_packet(packet_header, scheduler, active_tokens, current_unix_time);
        if verdict != ShieldVerdict::PassToEnclave {
            return Err(EnclaveError::ShieldBlocked { verdict });
        }

        // Layer 4: Compile and execute inside a fresh zero-host-permission Wasmtime cell.
        let module = Module::new(&self.engine, wasm_or_wat)
            .map_err(|e| EnclaveError::WasmCompilationError(e.to_string()))?;

        let limits: StoreLimits = StoreLimitsBuilder::new()
            .memory_size(policy.max_memory_bytes)
            .instances(1)
            .tables(1)
            .memories(1)
            .build();

        let mut store = Store::new(&self.engine, limits);
        store.limiter(|state| state);
        store
            .set_fuel(policy.max_fuel_instructions)
            .map_err(|e| EnclaveError::FuelExhaustedOrTrap(e.to_string()))?;

        // Zero host imports (&[]): no WASI filesystem, no sockets, no clock, no env vars.
        let instance = Instance::new(&mut store, &module, &[])
            .map_err(|e| EnclaveError::FuelExhaustedOrTrap(e.to_string()))?;

        let func = instance
            .get_func(&mut store, entry_export)
            .ok_or_else(|| {
                EnclaveError::FuelExhaustedOrTrap(format!(
                    "exported function '{entry_export}' not found"
                ))
            })?;

        let wasm_args: Vec<Val> = args.iter().copied().map(Val::I64).collect();
        let mut results = [Val::I64(0)];
        func.call(&mut store, &wasm_args, &mut results)
            .map_err(|e| EnclaveError::FuelExhaustedOrTrap(e.to_string()))?;

        let result_value = results[0].i64().ok_or_else(|| {
            EnclaveError::FuelExhaustedOrTrap("expected i64 return value from enclave".into())
        })?;
        let remaining_fuel = store
            .get_fuel()
            .map_err(|e| EnclaveError::FuelExhaustedOrTrap(e.to_string()))?;

        Ok((result_value, remaining_fuel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vajra_core::SovereignIdentity;
    use vajra_silicon::{
        mint_human_bound_capability, HostSiliconProvider, HumanLivenessProof, SiliconAttestor,
    };

    const SETTLEMENT_WAT: &[u8] = br#"
        (module
            (memory (export "mem") 1)
            (func (export "settle_tx") (param $amount i64) (param $fee_bps i64) (result i64)
                (local $fee i64)
                (local.set $fee
                    (i64.div_s
                        (i64.mul (local.get $amount) (local.get $fee_bps))
                        (i64.const 10000)))
                (i64.sub (local.get $amount) (local.get $fee))
            )
        )
    "#;

    const INFINITE_LOOP_WAT: &[u8] = br#"
        (module
            (func (export "exhaust_cpu") (result i64)
                (loop $forever
                    (br $forever)
                )
                (i64.const 0)
            )
        )
    "#;

    struct TestContext {
        identity: SovereignIdentity,
        report: SiliconAttestationReport,
        token: QuantumCapabilityToken,
        scheduler: MovingTargetScheduler,
        registry: ActiveTokenRegistry,
        header: VajraPacketHeader,
        now: u64,
    }

    fn build_authenticated_context(scope: SecurityScope) -> TestContext {
        let now = 1_700_000_100;
        let provider = HostSiliconProvider::probe_host().expect("host probe must succeed");
        let report = provider
            .attest_human_presence(HumanLivenessProof {
                challenge_nonce: [0x55; 32],
                biometric_entropy_hash: [0x88; 32],
                physical_presence_verified: true,
                timestamp_unix: now - 5,
            })
            .expect("live human attestation must succeed");

        let identity = SovereignIdentity::generate();
        let token = mint_human_bound_capability(
            &identity,
            &report,
            scope,
            now - 10,
            now + 300,
        )
        .expect("token minting must succeed");

        let expected_hw_hash = derive_hardware_attestation_hash(&report);
        let scheduler =
            MovingTargetScheduler::new([0x9D; 32], 5).expect("scheduler must initialize");
        let mut registry = ActiveTokenRegistry::new();
        let fingerprint = registry
            .register_verified_token(&token, identity.public_key_bytes(), scope, &expected_hw_hash, now)
            .expect("verified token must register in shield");

        let epoch = scheduler.current_epoch_window(now);
        let port = scheduler.compute_active_port(epoch);
        let header = VajraPacketHeader::new(epoch, port, fingerprint, 0);

        TestContext {
            identity,
            report,
            token,
            scheduler,
            registry,
            header,
            now,
        }
    }

    #[test]
    fn full_four_layer_execution_succeeds() {
        let ctx = build_authenticated_context(SecurityScope::AuthorizeBankSettlement);
        let runtime = SovereignEnclaveRuntime::new().expect("enclave runtime must initialize");
        let policy = EnclavePolicy {
            max_fuel_instructions: 10_000,
            max_memory_bytes: 1024 * 1024,
            required_scope: SecurityScope::AuthorizeBankSettlement,
        };

        let (net_settlement, remaining_fuel) = runtime
            .execute_guarded_workload(
                &policy,
                &ctx.report,
                &ctx.token,
                ctx.identity.public_key_bytes(),
                &ctx.header,
                &ctx.scheduler,
                &ctx.registry,
                ctx.now,
                SETTLEMENT_WAT,
                "settle_tx",
                &[1_000_000, 25], // 1,000,000 minus 25 bps (2,500) = 997,500
            )
            .expect("valid 4-layer execution must succeed");

        assert_eq!(net_settlement, 997_500);
        assert!(remaining_fuel < policy.max_fuel_instructions);
        assert!(remaining_fuel > 0);
    }

    #[test]
    fn layer3_stale_mtd_port_blocks_execution_before_wasm() {
        let ctx = build_authenticated_context(SecurityScope::AuthorizeBankSettlement);
        let runtime = SovereignEnclaveRuntime::new().expect("enclave runtime must initialize");
        let policy = EnclavePolicy {
            max_fuel_instructions: 10_000,
            max_memory_bytes: 1024 * 1024,
            required_scope: SecurityScope::AuthorizeBankSettlement,
        };

        // Advance past the 5s MTD rotation + 5s grace window so the old port is stale.
        let later = ctx.now + 20;
        let err = runtime.execute_guarded_workload(
            &policy,
            &ctx.report,
            &ctx.token,
            ctx.identity.public_key_bytes(),
            &ctx.header,
            &ctx.scheduler,
            &ctx.registry,
            later,
            b"not even compiled because layer 3 blocks first",
            "settle_tx",
            &[100, 10],
        );

        assert!(
            matches!(
                err,
                Err(EnclaveError::ShieldBlocked {
                    verdict: ShieldVerdict::DivertToAiLabyrinth
                })
            ),
            "expected ShieldBlocked(DivertToAiLabyrinth), got {err:?}"
        );
    }

    #[test]
    fn layer4_infinite_loop_traps_on_fuel_exhaustion() {
        let ctx = build_authenticated_context(SecurityScope::CriticalInfraActuate);
        let runtime = SovereignEnclaveRuntime::new().expect("enclave runtime must initialize");
        let policy = EnclavePolicy {
            max_fuel_instructions: 500,
            max_memory_bytes: 1024 * 1024,
            required_scope: SecurityScope::CriticalInfraActuate,
        };

        let err = runtime.execute_guarded_workload(
            &policy,
            &ctx.report,
            &ctx.token,
            ctx.identity.public_key_bytes(),
            &ctx.header,
            &ctx.scheduler,
            &ctx.registry,
            ctx.now,
            INFINITE_LOOP_WAT,
            "exhaust_cpu",
            &[],
        );

        assert!(
            matches!(err, Err(EnclaveError::FuelExhaustedOrTrap(_))),
            "expected FuelExhaustedOrTrap on infinite loop, got {err:?}"
        );
    }
}
