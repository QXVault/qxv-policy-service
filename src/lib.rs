//! QXV policy service library.
//!
//! Endpoints:
//! - GET  /health  — service status
//! - POST /verify  — verify policy quorum signatures (Ed25519)
//!
//! Message signed by policy services: `sha3_256("policy_ok")`.
//! Response: `policy_ok = valid_count >= min_threshold`.
//!
//! Deduplication: each service public key can contribute at most ONE valid signature.
//! This prevents quorum threshold bypass by reusing a single valid signature multiple times.

use axum::{
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::HashSet;

/// Build the Axum router.
pub fn app() -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/verify", post(verify))
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Deserialize)]
struct ServiceInfo {
    #[allow(dead_code)]
    service_id: String,
    pubkey: String,
}

#[derive(Deserialize)]
struct VerifyRequest {
    #[allow(dead_code)]
    policy_hash: String,
    #[allow(dead_code)]
    tx_payload_hash: String,
    min_threshold: u8,
    quorum_signatures: Vec<String>,
    policy_registry: Vec<ServiceInfo>,
}

#[derive(Serialize)]
struct VerifyResponse {
    policy_ok: bool,
    valid_count: usize,
    required: u8,
    reason: Option<String>,
}

async fn verify(Json(req): Json<VerifyRequest>) -> Json<VerifyResponse> {
    // Message to verify: sha3_256("policy_ok")
    let mut hasher = Sha3_256::new();
    hasher.update(b"policy_ok");
    let msg_hash = hasher.finalize();

    // Parse service pubkeys (Ed25519: 32 bytes)
    let mut keys: Vec<(usize, VerifyingKey)> = Vec::new();
    for (idx, svc) in req.policy_registry.iter().enumerate() {
        let hex_str = svc.pubkey.trim_start_matches("0x");
        if let Ok(bytes) = hex::decode(hex_str) {
            if bytes.len() == 32 {
                let arr: [u8; 32] = bytes.try_into().unwrap();
                if let Ok(key) = VerifyingKey::from_bytes(&arr) {
                    keys.push((idx, key));
                }
            }
        }
    }

    // Count valid signatures. Each service public key contributes at most ONCE.
    // This prevents threshold bypass via duplicate signatures.
    let mut valid_count = 0usize;
    let mut used_keys: HashSet<usize> = HashSet::new();

    for sig_hex in &req.quorum_signatures {
        let hex_str = sig_hex.trim_start_matches("0x");
        let sig_bytes = match hex::decode(hex_str) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if sig_bytes.len() != 64 {
            continue;
        }
        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
        let sig = Signature::from_bytes(&sig_arr);

        for (key_idx, key) in &keys {
            if used_keys.contains(key_idx) {
                continue;
            }
            if key.verify(&msg_hash, &sig).is_ok() {
                used_keys.insert(*key_idx);
                valid_count += 1;
                break;
            }
        }
    }

    let policy_ok = valid_count >= req.min_threshold as usize;
    let reason = if policy_ok {
        None
    } else {
        Some("insufficient_valid_signatures".to_string())
    };

    Json(VerifyResponse {
        policy_ok,
        valid_count,
        required: req.min_threshold,
        reason,
    })
}
