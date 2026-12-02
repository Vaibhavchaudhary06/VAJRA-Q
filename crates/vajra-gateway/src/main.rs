//! Project VAJRA-Q — Layer 5 / Control Plane: `vajra-gateway`.
//!
//! Zero-privilege, pure-user-space Axum HTTP/JSON sidecar gateway and interactive
//! Cyber SOC & Red-Team Playground demonstrating all 4 VAJRA-Q defense layers.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;
use vajra_core::{verify_and_authorize, SecurityScope, SovereignIdentity};
use vajra_ebpf_common::{LabyrinthTelemetryEvent, ShieldVerdict, VajraPacketHeader};
use vajra_ebpf_shield::{
    evaluate_ingress_packet, ActiveTokenRegistry, AiLabyrinthEngine, MovingTargetScheduler,
};
use vajra_enclave::{EnclaveError, EnclavePolicy, SovereignEnclaveRuntime};
use vajra_silicon::{
    derive_hardware_attestation_hash, mint_human_bound_capability, HostSiliconProvider,
    HumanLivenessProof, SiliconAttestor,
};

/// Embedded single-file Cyber SOC & Red-Team Playground HTML UI.
const SOC_DASHBOARD_HTML: &str = include_str!("dashboard.html");

/// Default Moving Target Defense port rotation interval in seconds.
const DEFAULT_ROTATION_INTERVAL_SECS: u64 = 5;

/// Default Wasmtime fuel budget for normal settlement workloads.
const DEFAULT_SETTLEMENT_FUEL_LIMIT: u64 = 10_000;

/// Default Wasmtime linear memory cap (1 MiB).
const DEFAULT_ENCLAVE_MEMORY_BYTES: usize = 1024 * 1024;

/// Isolated WAT settlement program executed inside Layer 4 (`vajra-enclave`).
const SETTLEMENT_WAT: &[u8] = br#"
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

/// Malicious WAT payload simulating an autonomous AI compute-exhaustion attack.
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

/// Errors raised during gateway initialization or request validation.
#[derive(Debug, Error)]
enum GatewayError {
    #[error("invalid JSON payload: {0}")]
    InvalidJson(String),

    #[error("unsupported attack simulation mode '{0}'")]
    UnknownAttackMode(String),

    #[error("settlement fee_bps ({0}) must be within 0..=10000")]
    InvalidFeeBps(i64),

    #[error("internal security subsystem failure: {0}")]
    Subsystem(String),
}

impl IntoResponse for GatewayError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::InvalidJson(_) | Self::UnknownAttackMode(_) | Self::InvalidFeeBps(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::Subsystem(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = serde_json::json!({
            "error": self.to_string(),
        });
        (status, Json(body)).into_response()
    }
}

/// Enriched telemetry log record pairing kernel-shield metadata with its decoy preview.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LabyrinthLogEntry {
    source_ip_v4: u32,
    source_ip_str: String,
    targeted_port: u16,
    epoch_window: u64,
    verdict: String,
    trap_depth: u32,
    decoy_payload_preview: String,
}

/// Thread-safe shared state across all 4 Project VAJRA-Q layers.
struct GatewayState {
    identity: SovereignIdentity,
    silicon: HostSiliconProvider,
    scheduler: MovingTargetScheduler,
    active_tokens: ActiveTokenRegistry,
    labyrinth: AiLabyrinthEngine,
    runtime: SovereignEnclaveRuntime,
    settlements_executed: u64,
    nonce_counter: u64,
    labyrinth_logs: Vec<LabyrinthLogEntry>,
}

type SharedGatewayState = Arc<Mutex<GatewayState>>;

impl GatewayState {
    fn initialize() -> Result<Self, String> {
        let identity = SovereignIdentity::generate();
        let silicon = HostSiliconProvider::probe_host().map_err(|e| e.to_string())?;
        let scheduler = MovingTargetScheduler::new([0x5A; 32], DEFAULT_ROTATION_INTERVAL_SECS)
            .map_err(|e| e.to_string())?;
        let active_tokens = ActiveTokenRegistry::new();
        let labyrinth = AiLabyrinthEngine::new();
        let runtime = SovereignEnclaveRuntime::new().map_err(|e| e.to_string())?;

        Ok(Self {
            identity,
            silicon,
            scheduler,
            active_tokens,
            labyrinth,
            runtime,
            settlements_executed: 0,
            nonce_counter: 1,
            labyrinth_logs: Vec::new(),
        })
    }

    fn next_challenge_nonce(&mut self, now_unix: u64) -> [u8; 32] {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let mut hasher = Sha3_256::new();
        hasher.update(b"VAJRA-Q-GATEWAY-NONCE-V1");
        hasher.update(now_unix.to_le_bytes());
        hasher.update(self.nonce_counter.to_le_bytes());
        hasher.finalize().into()
    }

    fn record_labyrinth_trap(
        &mut self,
        source_ip_v4: u32,
        targeted_port: u16,
        epoch_window: u64,
        verdict: ShieldVerdict,
    ) -> (LabyrinthTelemetryEvent, String) {
        let resp = self
            .labyrinth
            .trap_probe(source_ip_v4, targeted_port, epoch_window, verdict);
        let entry = LabyrinthLogEntry {
            source_ip_v4: resp.event.source_ip_v4,
            source_ip_str: Ipv4Addr::from(resp.event.source_ip_v4).to_string(),
            targeted_port: resp.event.targeted_port,
            epoch_window: resp.event.epoch_window,
            verdict: format!("{:?}", resp.event.verdict),
            trap_depth: resp.event.trap_depth,
            decoy_payload_preview: resp.decoy_payload.clone(),
        };
        self.labyrinth_logs.push(entry);
        (resp.event, resp.decoy_payload)
    }
}

/// JSON payload returned by `GET /api/telemetry`.
#[derive(Debug, Serialize, Deserialize)]
struct TelemetryResponse {
    epoch_window: u64,
    ephemeral_port: u16,
    seconds_until_next_mutation: u64,
    rotation_interval_secs: u64,
    active_verified_tokens: usize,
    total_enclave_settlements: u64,
    labyrinth_trap_count: usize,
    labyrinth_logs: Vec<LabyrinthLogEntry>,
    silicon_platform: String,
    authority_public_key_bytes: usize,
}

/// Optional JSON request body for `POST /api/simulate/human-settlement`.
#[derive(Debug, Deserialize)]
struct HumanSettlementRequest {
    #[serde(default = "default_gross_amount")]
    gross_amount: i64,
    #[serde(default = "default_fee_bps")]
    fee_bps: i64,
}

impl Default for HumanSettlementRequest {
    fn default() -> Self {
        Self {
            gross_amount: default_gross_amount(),
            fee_bps: default_fee_bps(),
        }
    }
}

const fn default_gross_amount() -> i64 {
    10_000_000
}

const fn default_fee_bps() -> i64 {
    15
}

/// Cryptographic & execution receipt returned by `POST /api/simulate/human-settlement`.
#[derive(Debug, Serialize, Deserialize)]
struct HumanSettlementResponse {
    status: String,
    gross_amount: i64,
    fee_bps: i64,
    net_settlement: i64,
    fuel_limit: u64,
    remaining_fuel: u64,
    fuel_consumed: u64,
    receipt: SettlementReceipt,
}

#[derive(Debug, Serialize, Deserialize)]
struct SettlementReceipt {
    silicon_platform: String,
    hardware_attestation_hash: String,
    token_fingerprint: String,
    dilithium5_signature_bytes: usize,
    epoch_window: u64,
    ephemeral_port: u16,
    shield_verdict: String,
}

/// Request body for `POST /api/simulate/ai-attack`.
#[derive(Debug, Deserialize)]
struct AiAttackRequest {
    mode: String,
    #[serde(default)]
    source_ip: Option<String>,
}

/// Response returned by `POST /api/simulate/ai-attack`.
#[derive(Debug, Serialize, Deserialize)]
struct AiAttackResponse {
    blocked: bool,
    attack_mode: String,
    blocked_at_layer: String,
    error_detail: String,
    shield_verdict: String,
    trap_depth: u32,
    decoy_payload: String,
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_ipv4_or_default(ip: Option<&str>) -> u32 {
    ip.and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(u32::from)
        .unwrap_or_else(|| u32::from(Ipv4Addr::new(198, 51, 100, 42)))
}

async fn serve_dashboard() -> Html<&'static str> {
    Html(SOC_DASHBOARD_HTML)
}

async fn get_telemetry(
    State(state): State<SharedGatewayState>,
) -> Result<Json<TelemetryResponse>, GatewayError> {
    let now = current_unix_timestamp();
    let mut guard = state
        .lock()
        .map_err(|_| GatewayError::Subsystem("gateway state mutex poisoned".into()))?;

    guard.active_tokens.prune_expired(now);
    let interval = guard.scheduler.rotation_interval_secs();
    let epoch_window = guard.scheduler.current_epoch_window(now);
    let ephemeral_port = guard.scheduler.compute_active_port(epoch_window);
    let seconds_until_next_mutation = interval - (now % interval);

    Ok(Json(TelemetryResponse {
        epoch_window,
        ephemeral_port,
        seconds_until_next_mutation,
        rotation_interval_secs: interval,
        active_verified_tokens: guard.active_tokens.len(),
        total_enclave_settlements: guard.settlements_executed,
        labyrinth_trap_count: guard.labyrinth.telemetry_events().len(),
        labyrinth_logs: guard.labyrinth_logs.clone(),
        silicon_platform: format!("{:?}", guard.silicon.platform()),
        authority_public_key_bytes: guard.identity.public_key_bytes().len(),
    }))
}

async fn simulate_human_settlement(
    State(state): State<SharedGatewayState>,
    body: Bytes,
) -> Result<Json<HumanSettlementResponse>, GatewayError> {
    let req: HumanSettlementRequest = if body.is_empty() {
        HumanSettlementRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| GatewayError::InvalidJson(e.to_string()))?
    };

    if !(0..=10_000).contains(&req.fee_bps) {
        return Err(GatewayError::InvalidFeeBps(req.fee_bps));
    }

    let now = current_unix_timestamp();
    let mut guard = state
        .lock()
        .map_err(|_| GatewayError::Subsystem("gateway state mutex poisoned".into()))?;

    let challenge_nonce = guard.next_challenge_nonce(now);
    let liveness = HumanLivenessProof {
        challenge_nonce,
        biometric_entropy_hash: [0x7A; 32],
        physical_presence_verified: true,
        timestamp_unix: now.saturating_sub(1),
    };

    let report = guard
        .silicon
        .attest_human_presence(liveness)
        .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
    let hw_hash = derive_hardware_attestation_hash(&report);

    let token = mint_human_bound_capability(
        &guard.identity,
        &report,
        SecurityScope::AuthorizeBankSettlement,
        now.saturating_sub(5),
        now + 300,
    )
    .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

    let public_key = guard.identity.public_key_bytes().to_vec();
    let fingerprint = guard
        .active_tokens
        .register_verified_token(
            &token,
            &public_key,
            SecurityScope::AuthorizeBankSettlement,
            &hw_hash,
            now,
        )
        .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

    let epoch_window = guard.scheduler.current_epoch_window(now);
    let ephemeral_port = guard.scheduler.compute_active_port(epoch_window);
    let header = VajraPacketHeader::new(epoch_window, ephemeral_port, fingerprint, 0);

    let policy = EnclavePolicy {
        max_fuel_instructions: DEFAULT_SETTLEMENT_FUEL_LIMIT,
        max_memory_bytes: DEFAULT_ENCLAVE_MEMORY_BYTES,
        required_scope: SecurityScope::AuthorizeBankSettlement,
    };

    let (net_settlement, remaining_fuel) = guard
        .runtime
        .execute_guarded_workload(
            &policy,
            &report,
            &token,
            &public_key,
            &header,
            &guard.scheduler,
            &guard.active_tokens,
            now,
            SETTLEMENT_WAT,
            "settle_tx",
            &[req.gross_amount, req.fee_bps],
        )
        .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

    guard.settlements_executed = guard.settlements_executed.saturating_add(1);

    Ok(Json(HumanSettlementResponse {
        status: "AUTHORIZED_AND_EXECUTED".to_string(),
        gross_amount: req.gross_amount,
        fee_bps: req.fee_bps,
        net_settlement,
        fuel_limit: policy.max_fuel_instructions,
        remaining_fuel,
        fuel_consumed: policy.max_fuel_instructions.saturating_sub(remaining_fuel),
        receipt: SettlementReceipt {
            silicon_platform: format!("{:?}", report.platform),
            hardware_attestation_hash: hex_encode(&hw_hash),
            token_fingerprint: hex_encode(&fingerprint),
            dilithium5_signature_bytes: token.signature.len(),
            epoch_window,
            ephemeral_port,
            shield_verdict: format!("{:?}", ShieldVerdict::PassToEnclave),
        },
    }))
}

async fn simulate_ai_attack(
    State(state): State<SharedGatewayState>,
    Json(req): Json<AiAttackRequest>,
) -> Result<Json<AiAttackResponse>, GatewayError> {
    let now = current_unix_timestamp();
    let source_ip_v4 = parse_ipv4_or_default(req.source_ip.as_deref());

    let mut guard = state
        .lock()
        .map_err(|_| GatewayError::Subsystem("gateway state mutex poisoned".into()))?;

    let epoch_window = guard.scheduler.current_epoch_window(now);
    let active_port = guard.scheduler.compute_active_port(epoch_window);

    match req.mode.as_str() {
        "deepfake_no_liveness" => {
            let nonce = guard.next_challenge_nonce(now);
            let bot_proof = HumanLivenessProof {
                challenge_nonce: nonce,
                biometric_entropy_hash: [0x00; 32],
                physical_presence_verified: false,
                timestamp_unix: now,
            };
            let err = guard
                .silicon
                .attest_human_presence(bot_proof)
                .expect_err("bot liveness without human presence must fail");

            let (event, decoy_payload) = guard.record_labyrinth_trap(
                source_ip_v4,
                active_port,
                epoch_window,
                ShieldVerdict::DivertToAiLabyrinth,
            );

            Ok(Json(AiAttackResponse {
                blocked: true,
                attack_mode: req.mode,
                blocked_at_layer: "Layer 2 (vajra-silicon)".to_string(),
                error_detail: err.to_string(),
                shield_verdict: format!("{:?}", event.verdict),
                trap_depth: event.trap_depth,
                decoy_payload,
            }))
        }
        "quantum_forged_sig" => {
            let nonce = guard.next_challenge_nonce(now);
            let report = guard
                .silicon
                .attest_human_presence(HumanLivenessProof {
                    challenge_nonce: nonce,
                    biometric_entropy_hash: [0x99; 32],
                    physical_presence_verified: true,
                    timestamp_unix: now.saturating_sub(1),
                })
                .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
            let hw_hash = derive_hardware_attestation_hash(&report);
            let mut token = mint_human_bound_capability(
                &guard.identity,
                &report,
                SecurityScope::AuthorizeBankSettlement,
                now.saturating_sub(5),
                now + 300,
            )
            .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

            // Corrupt Dilithium5 signature bytes to simulate quantum/adversarial forgery.
            token.signature[0] ^= 0xFF;
            let err = verify_and_authorize(
                &token,
                guard.identity.public_key_bytes(),
                SecurityScope::AuthorizeBankSettlement,
                &hw_hash,
                now,
            )
            .expect_err("forged Dilithium5 signature must be rejected");

            let (event, decoy_payload) = guard.record_labyrinth_trap(
                source_ip_v4,
                active_port,
                epoch_window,
                ShieldVerdict::DivertToAiLabyrinth,
            );

            Ok(Json(AiAttackResponse {
                blocked: true,
                attack_mode: req.mode,
                blocked_at_layer: "Layer 1 (vajra-core)".to_string(),
                error_detail: err.to_string(),
                shield_verdict: format!("{:?}", event.verdict),
                trap_depth: event.trap_depth,
                decoy_payload,
            }))
        }
        "stale_port_replay" => {
            let nonce = guard.next_challenge_nonce(now);
            let report = guard
                .silicon
                .attest_human_presence(HumanLivenessProof {
                    challenge_nonce: nonce,
                    biometric_entropy_hash: [0x55; 32],
                    physical_presence_verified: true,
                    timestamp_unix: now.saturating_sub(1),
                })
                .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
            let hw_hash = derive_hardware_attestation_hash(&report);
            let token = mint_human_bound_capability(
                &guard.identity,
                &report,
                SecurityScope::AuthorizeBankSettlement,
                now.saturating_sub(5),
                now + 300,
            )
            .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
            let public_key = guard.identity.public_key_bytes().to_vec();
            let fingerprint = guard
                .active_tokens
                .register_verified_token(
                    &token,
                    &public_key,
                    SecurityScope::AuthorizeBankSettlement,
                    &hw_hash,
                    now,
                )
                .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

            // Replay packet targeting an expired MTD epoch & stale port.
            let stale_epoch = epoch_window.saturating_sub(5);
            let stale_port = guard.scheduler.compute_active_port(stale_epoch);
            let stale_header = VajraPacketHeader::new(stale_epoch, stale_port, fingerprint, 0);
            let verdict = evaluate_ingress_packet(
                &stale_header,
                &guard.scheduler,
                &guard.active_tokens,
                now,
            );
            let policy = EnclavePolicy {
                max_fuel_instructions: DEFAULT_SETTLEMENT_FUEL_LIMIT,
                max_memory_bytes: DEFAULT_ENCLAVE_MEMORY_BYTES,
                required_scope: SecurityScope::AuthorizeBankSettlement,
            };
            let enclave_err = guard
                .runtime
                .execute_guarded_workload(
                    &policy,
                    &report,
                    &token,
                    &public_key,
                    &stale_header,
                    &guard.scheduler,
                    &guard.active_tokens,
                    now,
                    SETTLEMENT_WAT,
                    "settle_tx",
                    &[1_000, 10],
                )
                .expect_err("stale MTD port must be blocked by Layer 3");

            let (event, decoy_payload) =
                guard.record_labyrinth_trap(source_ip_v4, stale_port, epoch_window, verdict);

            Ok(Json(AiAttackResponse {
                blocked: true,
                attack_mode: req.mode,
                blocked_at_layer: "Layer 3 (vajra-ebpf-shield)".to_string(),
                error_detail: enclave_err.to_string(),
                shield_verdict: format!("{:?}", verdict),
                trap_depth: event.trap_depth,
                decoy_payload,
            }))
        }
        "wasm_infinite_loop" => {
            let nonce = guard.next_challenge_nonce(now);
            let report = guard
                .silicon
                .attest_human_presence(HumanLivenessProof {
                    challenge_nonce: nonce,
                    biometric_entropy_hash: [0x66; 32],
                    physical_presence_verified: true,
                    timestamp_unix: now.saturating_sub(1),
                })
                .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
            let hw_hash = derive_hardware_attestation_hash(&report);
            let token = mint_human_bound_capability(
                &guard.identity,
                &report,
                SecurityScope::CriticalInfraActuate,
                now.saturating_sub(5),
                now + 300,
            )
            .map_err(|e| GatewayError::Subsystem(e.to_string()))?;
            let public_key = guard.identity.public_key_bytes().to_vec();
            let fingerprint = guard
                .active_tokens
                .register_verified_token(
                    &token,
                    &public_key,
                    SecurityScope::CriticalInfraActuate,
                    &hw_hash,
                    now,
                )
                .map_err(|e| GatewayError::Subsystem(e.to_string()))?;

            let header = VajraPacketHeader::new(epoch_window, active_port, fingerprint, 0);
            let policy = EnclavePolicy {
                max_fuel_instructions: 500,
                max_memory_bytes: DEFAULT_ENCLAVE_MEMORY_BYTES,
                required_scope: SecurityScope::CriticalInfraActuate,
            };
            let err = guard
                .runtime
                .execute_guarded_workload(
                    &policy,
                    &report,
                    &token,
                    &public_key,
                    &header,
                    &guard.scheduler,
                    &guard.active_tokens,
                    now,
                    INFINITE_LOOP_WAT,
                    "exhaust_cpu",
                    &[],
                )
                .expect_err("infinite loop WASM workload must trap on fuel exhaustion");

            let detail = match err {
                EnclaveError::FuelExhaustedOrTrap(msg) => msg,
                other => other.to_string(),
            };

            let (event, decoy_payload) = guard.record_labyrinth_trap(
                source_ip_v4,
                active_port,
                epoch_window,
                ShieldVerdict::DivertToAiLabyrinth,
            );

            Ok(Json(AiAttackResponse {
                blocked: true,
                attack_mode: req.mode,
                blocked_at_layer: "Layer 4 (vajra-enclave)".to_string(),
                error_detail: detail,
                shield_verdict: format!("{:?}", event.verdict),
                trap_depth: event.trap_depth,
                decoy_payload,
            }))
        }
        other => Err(GatewayError::UnknownAttackMode(other.to_string())),
    }
}

/// Builds the Axum router wired to [`SharedGatewayState`].
fn build_router(state: SharedGatewayState) -> Router {
    Router::new()
        .route("/", get(serve_dashboard))
        .route("/api/telemetry", get(get_telemetry))
        .route(
            "/api/simulate/human-settlement",
            post(simulate_human_settlement),
        )
        .route("/api/simulate/ai-attack", post(simulate_ai_attack))
        .with_state(state)
}

/// Resolves the gateway listen address from optional `VAJRA_BIND_ADDR` and `PORT` values.
///
/// - Defaults to `127.0.0.1:8080` when neither variable is set (safe local dev).
/// - Uses `VAJRA_BIND_ADDR` when provided (e.g., `0.0.0.0:8080` in containers).
/// - Uses `0.0.0.0:<PORT>` (preserving any host IP from `VAJRA_BIND_ADDR`) when `PORT` is set.
fn resolve_bind_addr(
    vajra_bind_addr: Option<&str>,
    port: Option<&str>,
) -> Result<SocketAddr, String> {
    let parsed_bind = vajra_bind_addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|e| format!("invalid VAJRA_BIND_ADDR '{s}': {e}"))
        })
        .transpose()?;

    if let Some(port_raw) = port.map(str::trim).filter(|s| !s.is_empty()) {
        let port_num: u16 = port_raw
            .parse()
            .map_err(|e| format!("invalid PORT '{port_raw}': {e}"))?;
        let host_ip = parsed_bind
            .map(|addr| addr.ip())
            .unwrap_or_else(|| std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        return Ok(SocketAddr::new(host_ip, port_num));
    }

    Ok(parsed_bind.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8080))))
}

#[tokio::main]
async fn main() {
    let state = Arc::new(Mutex::new(
        GatewayState::initialize().expect("VAJRA-Q gateway initialization failed"),
    ));
    let app = build_router(state);

    let env_bind_addr = std::env::var("VAJRA_BIND_ADDR").ok();
    let env_port = std::env::var("PORT").ok();
    let bind_addr = resolve_bind_addr(env_bind_addr.as_deref(), env_port.as_deref())
        .expect("failed to resolve gateway bind address");

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {bind_addr}: {e}"));

    println!("Project VAJRA-Q Cyber SOC Gateway listening on http://{bind_addr}");
    axum::serve(listener, app)
        .await
        .expect("axum server terminated unexpectedly");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn send_http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("test client must connect to local gateway");
        let payload = body.unwrap_or("");
        let request = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            )
        };

        stream
            .write_all(request.as_bytes())
            .await
            .expect("must write HTTP request");

        let mut response_bytes = Vec::new();
        stream
            .read_to_end(&mut response_bytes)
            .await
            .expect("must read HTTP response");
        let response_text =
            String::from_utf8(response_bytes).expect("HTTP response must be valid UTF-8");

        let (head, body_part) = response_text
            .split_once("\r\n\r\n")
            .expect("HTTP response must contain header/body separator");
        let status_line = head.lines().next().expect("missing HTTP status line");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("missing HTTP status code")
            .parse()
            .expect("status code must be numeric");

        (status_code, body_part.to_string())
    }

    #[tokio::test]
    async fn gateway_human_settlement_and_ai_attack_endpoints_work_end_to_end() {
        let state = Arc::new(Mutex::new(
            GatewayState::initialize().expect("gateway state must initialize"),
        ));
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("must bind ephemeral loopback port");
        let addr = listener.local_addr().expect("must read local addr");

        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Verify SOC dashboard HTML renders at GET /
        let (dash_status, dash_html) = send_http_request(addr, "GET", "/", None).await;
        assert_eq!(dash_status, 200);
        assert!(dash_html.contains("Project VAJRA-Q"));

        // 2. Verify POST /api/simulate/human-settlement returns 200 OK + enclave output
        let (settle_status, settle_body) = send_http_request(
            addr,
            "POST",
            "/api/simulate/human-settlement",
            Some(r#"{"gross_amount":2000000,"fee_bps":25}"#),
        )
        .await;
        assert_eq!(settle_status, 200, "unexpected body: {settle_body}");
        let settle_json: HumanSettlementResponse =
            serde_json::from_str(&settle_body).expect("must decode settlement response");
        assert_eq!(settle_json.status, "AUTHORIZED_AND_EXECUTED");
        assert_eq!(settle_json.net_settlement, 1_995_000);
        assert!(settle_json.fuel_consumed > 0);
        assert_eq!(settle_json.receipt.shield_verdict, "PassToEnclave");

        // 3. Verify POST /api/simulate/ai-attack blocks all 4 vectors & logs into AI Labyrinth
        for (mode, expected_layer) in [
            ("deepfake_no_liveness", "Layer 2 (vajra-silicon)"),
            ("quantum_forged_sig", "Layer 1 (vajra-core)"),
            ("stale_port_replay", "Layer 3 (vajra-ebpf-shield)"),
            ("wasm_infinite_loop", "Layer 4 (vajra-enclave)"),
        ] {
            let payload = format!(r#"{{"mode":"{mode}"}}"#);
            let (atk_status, atk_body) =
                send_http_request(addr, "POST", "/api/simulate/ai-attack", Some(&payload)).await;
            assert_eq!(atk_status, 200, "unexpected body for {mode}: {atk_body}");
            let atk_json: AiAttackResponse =
                serde_json::from_str(&atk_body).expect("must decode attack response");
            assert!(atk_json.blocked);
            assert_eq!(atk_json.blocked_at_layer, expected_layer);
            assert!(!atk_json.decoy_payload.is_empty());
        }

        // 4. Verify GET /api/telemetry reflects the settlement and all 4 AI Labyrinth traps
        let (tel_status, tel_body) = send_http_request(addr, "GET", "/api/telemetry", None).await;
        assert_eq!(tel_status, 200);
        let tel_json: TelemetryResponse =
            serde_json::from_str(&tel_body).expect("must decode telemetry response");
        assert_eq!(tel_json.total_enclave_settlements, 1);
        assert_eq!(tel_json.labyrinth_trap_count, 4);
        assert_eq!(tel_json.labyrinth_logs.len(), 4);
        assert!(tel_json.active_verified_tokens >= 1);

        server_handle.abort();
    }

    #[test]
    fn bind_addr_resolution_supports_local_default_and_cloud_env() {
        assert_eq!(
            resolve_bind_addr(None, None).unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_bind_addr(Some("0.0.0.0:8080"), None).unwrap(),
            "0.0.0.0:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_bind_addr(None, Some("9090")).unwrap(),
            "0.0.0.0:9090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            resolve_bind_addr(Some("0.0.0.0:8080"), Some("3000")).unwrap(),
            "0.0.0.0:3000".parse::<SocketAddr>().unwrap()
        );
    }
}
