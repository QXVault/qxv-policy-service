//! API tests for QXV policy service.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use qxv_policy_service::app;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use tower::ServiceExt;

fn sign_policy_ok(sk: &SigningKey) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(b"policy_ok");
    let msg_hash = hasher.finalize();
    let sig = sk.sign(&msg_hash);
    format!("0x{}", hex::encode(sig.to_bytes()))
}

fn pubkey_hex(sk: &SigningKey) -> String {
    format!("0x{}", hex::encode(sk.verifying_key().to_bytes()))
}

fn hex32(prefix: &str) -> String {
    format!("0x{}", prefix.repeat(32))
}

async fn post_verify(payload: Value) -> (StatusCode, Value) {
    let response = app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

#[tokio::test]
async fn health_returns_ok() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["version"], "0.1.0");
}

#[tokio::test]
async fn verify_3_of_5_valid_succeeds() {
    let sks: Vec<SigningKey> = (1..=5u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let registry: Vec<Value> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| json!({"service_id": format!("svc-{}", i), "pubkey": pubkey_hex(sk)}))
        .collect();
    let sigs: Vec<String> = sks.iter().take(3).map(sign_policy_ok).collect();

    let (status, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 3,
        "quorum_signatures": sigs,
        "policy_registry": registry,
    }))
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["policy_ok"], true);
    assert_eq!(json["valid_count"], 3);
    assert_eq!(json["required"], 3);
    assert!(json["reason"].is_null());
}

#[tokio::test]
async fn verify_2_of_5_insufficient() {
    let sks: Vec<SigningKey> = (1..=5u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let registry: Vec<Value> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| json!({"service_id": format!("svc-{}", i), "pubkey": pubkey_hex(sk)}))
        .collect();
    let sigs: Vec<String> = sks.iter().take(2).map(sign_policy_ok).collect();

    let (_, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 3,
        "quorum_signatures": sigs,
        "policy_registry": registry,
    }))
    .await;

    assert_eq!(json["policy_ok"], false);
    assert_eq!(json["valid_count"], 2);
    assert_eq!(json["reason"], "insufficient_valid_signatures");
}

#[tokio::test]
async fn verify_wrong_message_signatures_rejected() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let mut hasher = Sha3_256::new();
    hasher.update(b"NOT_policy_ok");
    let wrong_hash = hasher.finalize();
    let sig = sk.sign(&wrong_hash);
    let sig_hex = format!("0x{}", hex::encode(sig.to_bytes()));

    let (_, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 1,
        "quorum_signatures": [sig_hex],
        "policy_registry": [{"service_id": "svc-0", "pubkey": pubkey_hex(&sk)}],
    }))
    .await;

    assert_eq!(json["policy_ok"], false);
    assert_eq!(json["valid_count"], 0);
}

#[tokio::test]
async fn verify_invalid_hex_sig_skipped() {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let (_, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 1,
        "quorum_signatures": ["0xzzzz", "0xshort"],
        "policy_registry": [{"service_id": "svc-0", "pubkey": pubkey_hex(&sk)}],
    }))
    .await;

    assert_eq!(json["policy_ok"], false);
    assert_eq!(json["valid_count"], 0);
}

#[tokio::test]
async fn verify_empty_signatures_rejected() {
    let sk = SigningKey::from_bytes(&[10u8; 32]);
    let (_, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 1,
        "quorum_signatures": [],
        "policy_registry": [{"service_id": "svc-0", "pubkey": pubkey_hex(&sk)}],
    }))
    .await;

    assert_eq!(json["policy_ok"], false);
    assert_eq!(json["valid_count"], 0);
}

#[tokio::test]
async fn verify_duplicate_sigs_not_double_counted() {
    // SECURITY: each service pubkey contributes at most ONE valid signature.
    // Reusing a single valid signature 3 times must NOT reach threshold 3.
    let sks: Vec<SigningKey> = (1..=5u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let registry: Vec<Value> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| json!({"service_id": format!("svc-{}", i), "pubkey": pubkey_hex(sk)}))
        .collect();
    let one_sig = sign_policy_ok(&sks[0]);
    let sigs = vec![one_sig.clone(), one_sig.clone(), one_sig];

    let (_, json) = post_verify(json!({
        "policy_hash": hex32("aa"),
        "tx_payload_hash": hex32("bb"),
        "min_threshold": 3,
        "quorum_signatures": sigs,
        "policy_registry": registry,
    }))
    .await;

    assert_eq!(json["valid_count"], 1);
    assert_eq!(json["policy_ok"], false);
    assert_eq!(json["reason"], "insufficient_valid_signatures");
}
