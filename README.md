# qxv-policy-service

Off-chain policy verification service for **QXV — Quantum X Vault** (pillar III: quantum autonomy).

> Verifies Ed25519 quorum signatures (3 of 5) over `sha3_256("policy_ok")`. Each service pubkey contributes at most ONE valid signature — dedup prevents threshold bypass.

## Status

🟡 **Stage 4 (Autonomy).** `/verify` works with Ed25519 quorum (MVP 3/5). Stage 4+ adds: PostgreSQL persistence, `/rotate`, on-chain registration sync, Postgres-backed registry, HSM for service keys.

## Endpoints

| Method | Path | Purpose | Status |
|--------|------|---------|--------|
| GET | `/health` | Service health | ✅ |
| POST | `/verify` | Verify policy quorum signatures | ✅ |
| POST | `/rotate` | Rotate policy services | 🔴 Planned |

## Verify request / response

**Request:**

~~~json
{
  "policy_hash": "0xaaaa...32",
  "tx_payload_hash": "0xbbbb...32",
  "min_threshold": 3,
  "quorum_signatures": ["0x...sig1", "0x...sig2", "0x...sig3"],
  "policy_registry": [
    {"service_id": "svc-0", "pubkey": "0x...pk0"},
    {"service_id": "svc-1", "pubkey": "0x...pk1"},
    {"service_id": "svc-2", "pubkey": "0x...pk2"},
    {"service_id": "svc-3", "pubkey": "0x...pk3"},
    {"service_id": "svc-4", "pubkey": "0x...pk4"}
  ]
}
~~~

**Response:**

~~~json
{
  "policy_ok": true,
  "valid_count": 3,
  "required": 3,
  "reason": null
}
~~~

## What is signed

Each policy service signs `sha3_256("policy_ok")` with its Ed25519 key. The service:

1. Parses `policy_registry` pubkeys (32-byte Ed25519).
2. Verifies each signature against `sha3_256("policy_ok")`.
3. Deduplicates by pubkey — **one key = at most one signature counted**.
4. Returns `policy_ok = valid_count >= min_threshold`.

**Security:** dedup prevents an attacker from reusing one valid signature to reach threshold 3/5. Without dedup, a single signed `policy_ok` would be enough to fake a quorum.

## Quick start

~~~bash
# Build
cargo build

# Run
BIND_ADDR=0.0.0.0:8080 cargo run

# Test (7 tests)
cargo test
~~~

## Tests

**7 tests passed:**

- `health_returns_ok` — `/health` returns `{status: "ok", version: "0.1.0"}`
- `verify_3_of_5_valid_succeeds` — 3 valid sigs of 5 services -> policy_ok=true
- `verify_2_of_5_insufficient` — 2 valid sigs -> policy_ok=false, reason=insufficient_valid_signatures
- `verify_wrong_message_signatures_rejected` — signatures over wrong message are rejected
- `verify_invalid_hex_sig_skipped` — malformed hex signatures are skipped, not counted
- `verify_empty_signatures_rejected` — empty signature list -> policy_ok=false
- `verify_duplicate_sigs_not_double_counted` — same signature 3x -> valid_count=1, policy_ok=false (**dedup security fix**)

## Architecture

See [qxv-docs/docs/04-pillars.md](https://github.com/QXVault/qxv-docs/blob/main/docs/04-pillars.md) — Pillar III (quantum autonomy):

- **On-chain:** `policy_hash = H(policy)` + minimal invariants.
- **Off-chain (this service):** full policy in JSON/YAML -> verify -> `policy_ok` + quorum signature.
- **STARK:** `H(policy) == policy_hash` + quorum signature + limits (verified inside zk-STARK).

**Quorum:** MVP 3 of 5 (3 QXV + 2 partners). Mainnet: independent operators, rotation every 6 months.

## Related contracts

- [`qxv-contracts/PolicyRegistry.sol`](https://github.com/QXVault/qxv-contracts/blob/main/src/PolicyRegistry.sol) — on-chain policy hash + threshold + services

## Invariant

**I4** (policy necessity): `tx_agent valid -> policy_ok AND Merkle_path valid`. Proven with Z3 (`unsat`) in [qxv-formal](https://github.com/QXVault/qxv-formal). This service is the operational layer for I4.

## Dependencies

- `axum` 0.8 — HTTP
- `tokio` — async runtime
- `ed25519-dalek` — Ed25519 signatures
- `sha3` — `sha3_256("policy_ok")`
- `serde` / `serde_json` — JSON
- `hex` — hex encode/decode

## Docs

- Master document: [qxv-docs](https://github.com/QXVault/qxv-docs)
- Formal verification: [qxv-formal](https://github.com/QXVault/qxv-formal)
- Contracts: [qxv-contracts](https://github.com/QXVault/qxv-contracts)

## License

MIT (to be added at testnet stage).
