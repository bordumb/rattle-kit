//! Signed capability-attenuated authorization envelopes (`approval-envelope/v1`),
//! policy state JSON (`PolicyStateJson`), and Ed25519 delegation-chain verification.

use crate::ed25519;
use crate::json::{parse_json, JsonValue};
use crate::sha256::{hex_decode, hex_encode, Sha256Digest};
use crate::wire::{Op, PolicyRequestFrame, PolicyState};
use crate::MAX_DELEGATION_HOPS;
use std::collections::BTreeMap;
use std::fmt;

pub const ENVELOPE_SCHEMA_VERSION: &str = "approval-envelope/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeError(pub String);

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationHop {
    pub mask: u64,
    pub delegate_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalEnvelope {
    pub schema_version: String,
    pub op: Op,
    pub root_cap_mask: u64,
    pub hops: Vec<DelegationHop>,
    pub req_cap_mask: u64,
    pub req_seq: u64,
    pub req_action_id: u64,
    pub now_epoch: u64,
    pub expiry_epoch: u64,
    pub action_signature: [u8; 64],
}

/// Validated, cryptographically verified approval envelope (Parse, Don't Validate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnvelope {
    pub envelope: ApprovalEnvelope,
    pub envelope_sha256: Sha256Digest,
    pub root_pubkey_sha256: Sha256Digest,
    pub signatures_verified: usize,
}

/// Parses a 32-byte Ed25519 public key file (64 hex chars; ignores `#` comments and whitespace).
pub fn parse_pubkey_text(input: &str) -> Result<[u8; 32], EnvelopeError> {
    let hex_line = input
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or_else(|| EnvelopeError("empty public key file".to_owned()))?;
    let bytes = hex_decode(hex_line)
        .map_err(|e| EnvelopeError(format!("invalid public key hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(EnvelopeError(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parses `state-in` JSON (`next_seq`, `revoked`, `last_action_id`).
pub fn parse_state_json(input: &str) -> Result<PolicyState, EnvelopeError> {
    let v = parse_json(input).map_err(|e| EnvelopeError(format!("invalid state JSON: {e}")))?;
    let next_seq = get_u64(&v, "next_seq")?;
    let revoked = v
        .get("revoked")
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| EnvelopeError("state.revoked must be boolean".to_owned()))?;
    let last_action_id = get_u64(&v, "last_action_id")?;
    Ok(PolicyState {
        next_seq,
        revoked,
        last_action_id,
    })
}

pub fn state_to_json_string(state: &PolicyState) -> String {
    let mut m = BTreeMap::new();
    m.insert("last_action_id".to_owned(), u64_to_json(state.last_action_id));
    m.insert("next_seq".to_owned(), u64_to_json(state.next_seq));
    m.insert("revoked".to_owned(), JsonValue::Bool(state.revoked));
    JsonValue::Object(m).to_pretty_string()
}

impl ApprovalEnvelope {
    pub fn from_json_str(input: &str) -> Result<Self, EnvelopeError> {
        let v =
            parse_json(input).map_err(|e| EnvelopeError(format!("invalid envelope JSON: {e}")))?;
        let schema_version = get_str(&v, "schema_version")?.to_owned();
        if schema_version != ENVELOPE_SCHEMA_VERSION {
            return Err(EnvelopeError(format!(
                "unsupported envelope schema_version {schema_version:?}; expected {ENVELOPE_SCHEMA_VERSION:?}"
            )));
        }
        let op = Op::parse_str(get_str(&v, "op")?).map_err(EnvelopeError)?;
        let root_cap_mask = get_u64(&v, "root_cap_mask")?;
        let hops_val = v
            .get("hops")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| EnvelopeError("envelope.hops must be an array".to_owned()))?;
        if hops_val.len() > MAX_DELEGATION_HOPS {
            return Err(EnvelopeError(format!(
                "envelope.hops length {} exceeds maximum {MAX_DELEGATION_HOPS}",
                hops_val.len()
            )));
        }
        let mut hops = Vec::with_capacity(hops_val.len());
        for (idx, hv) in hops_val.iter().enumerate() {
            let mask = get_u64(hv, "mask")
                .map_err(|e| EnvelopeError(format!("hops[{idx}]: {e}")))?;
            let pk_hex = get_str(hv, "delegate_pubkey_hex")
                .map_err(|e| EnvelopeError(format!("hops[{idx}]: {e}")))?;
            let sig_hex = get_str(hv, "signature_hex")
                .map_err(|e| EnvelopeError(format!("hops[{idx}]: {e}")))?;
            hops.push(DelegationHop {
                mask,
                delegate_pubkey: decode_fixed::<32>(pk_hex, "delegate_pubkey_hex")?,
                signature: decode_fixed::<64>(sig_hex, "signature_hex")?,
            });
        }

        let req_cap_mask = get_u64(&v, "req_cap_mask")?;
        let req_seq = get_u64(&v, "req_seq")?;
        let req_action_id = get_u64(&v, "req_action_id")?;
        let now_epoch = get_u64(&v, "now_epoch")?;
        let expiry_epoch = get_u64(&v, "expiry_epoch")?;
        let action_sig_hex = get_str(&v, "action_signature_hex")?;
        let action_signature = decode_fixed::<64>(action_sig_hex, "action_signature_hex")?;

        Ok(Self {
            schema_version,
            op,
            root_cap_mask,
            hops,
            req_cap_mask,
            req_seq,
            req_action_id,
            now_epoch,
            expiry_epoch,
            action_signature,
        })
    }

    pub fn to_json_string(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert(
            "schema_version".to_owned(),
            JsonValue::String(self.schema_version.clone()),
        );
        m.insert("op".to_owned(), JsonValue::String(self.op.as_str().to_owned()));
        m.insert(
            "root_cap_mask".to_owned(),
            JsonValue::String(format!("0x{:016x}", self.root_cap_mask)),
        );
        let hops = self
            .hops
            .iter()
            .map(|h| {
                let mut hm = BTreeMap::new();
                hm.insert("mask".to_owned(), JsonValue::String(format!("0x{:016x}", h.mask)));
                hm.insert(
                    "delegate_pubkey_hex".to_owned(),
                    JsonValue::String(hex_encode(&h.delegate_pubkey)),
                );
                hm.insert(
                    "signature_hex".to_owned(),
                    JsonValue::String(hex_encode(&h.signature)),
                );
                JsonValue::Object(hm)
            })
            .collect();
        m.insert("hops".to_owned(), JsonValue::Array(hops));
        m.insert(
            "req_cap_mask".to_owned(),
            JsonValue::String(format!("0x{:016x}", self.req_cap_mask)),
        );
        m.insert("req_seq".to_owned(), u64_to_json(self.req_seq));
        m.insert("req_action_id".to_owned(), u64_to_json(self.req_action_id));
        m.insert("now_epoch".to_owned(), u64_to_json(self.now_epoch));
        m.insert("expiry_epoch".to_owned(), u64_to_json(self.expiry_epoch));
        m.insert(
            "action_signature_hex".to_owned(),
            JsonValue::String(hex_encode(&self.action_signature)),
        );
        JsonValue::Object(m).to_pretty_string()
    }

    /// Parses raw envelope bytes and cryptographically verifies the complete Ed25519
    /// delegation chain rooted at `root_pubkey`.
    pub fn parse_and_verify(
        raw_bytes: &[u8],
        root_pubkey: &[u8; 32],
    ) -> Result<VerifiedEnvelope, EnvelopeError> {
        let text = std::str::from_utf8(raw_bytes)
            .map_err(|_| EnvelopeError("envelope is not valid UTF-8".to_owned()))?;
        let env = Self::from_json_str(text)?;
        let envelope_sha256 = Sha256Digest::of(raw_bytes);
        let root_pubkey_sha256 = Sha256Digest::of(root_pubkey);

        let mut active_pubkey = *root_pubkey;
        let mut prev_sig: Option<[u8; 64]> = None;
        let mut sigs_verified = 0usize;

        for (idx, hop) in env.hops.iter().enumerate() {
            let msg = hop_signing_bytes(
                idx as u8,
                env.root_cap_mask,
                prev_sig.as_ref(),
                hop.mask,
                &hop.delegate_pubkey,
            );
            if !ed25519::verify(&active_pubkey, &msg, &hop.signature) {
                return Err(EnvelopeError(format!(
                    "Ed25519 delegation signature verification failed at hop {idx}"
                )));
            }
            active_pubkey = hop.delegate_pubkey;
            prev_sig = Some(hop.signature);
            sigs_verified += 1;
        }

        let action_msg = env.action_signing_bytes();
        if !ed25519::verify(&active_pubkey, &action_msg, &env.action_signature) {
            return Err(EnvelopeError(
                "Ed25519 action signature verification failed".to_owned(),
            ));
        }
        sigs_verified += 1;

        Ok(VerifiedEnvelope {
            envelope: env,
            envelope_sha256,
            root_pubkey_sha256,
            signatures_verified: sigs_verified,
        })
    }

    fn action_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.hops.len() * 40);
        out.extend_from_slice(b"RATTLE-REQ-V1\0");
        out.push(self.op as u8);
        out.push(self.hops.len() as u8);
        out.extend_from_slice(&self.root_cap_mask.to_le_bytes());
        for hop in &self.hops {
            out.extend_from_slice(&hop.mask.to_le_bytes());
            out.extend_from_slice(&hop.delegate_pubkey);
        }
        out.extend_from_slice(&self.req_cap_mask.to_le_bytes());
        out.extend_from_slice(&self.req_seq.to_le_bytes());
        out.extend_from_slice(&self.req_action_id.to_le_bytes());
        out.extend_from_slice(&self.now_epoch.to_le_bytes());
        out.extend_from_slice(&self.expiry_epoch.to_le_bytes());
        out
    }
}

impl VerifiedEnvelope {
    /// Deterministically constructs the canonical 256-byte `PolicyRequestFrame`
    /// and its SHA-256 digest (`stdin_sha256`).
    pub fn to_request_frame(
        &self,
        state: PolicyState,
    ) -> Result<(PolicyRequestFrame, [u8; 256], Sha256Digest), EnvelopeError> {
        let mut hop_masks = [0u64; MAX_DELEGATION_HOPS];
        for (i, hop) in self.envelope.hops.iter().enumerate() {
            hop_masks[i] = hop.mask;
        }
        let frame = PolicyRequestFrame {
            op: self.envelope.op,
            hop_count: self.envelope.hops.len() as u8,
            state,
            root_cap_mask: self.envelope.root_cap_mask,
            hop_masks,
            req_cap_mask: self.envelope.req_cap_mask,
            req_seq: self.envelope.req_seq,
            req_action_id: self.envelope.req_action_id,
            now_epoch: self.envelope.now_epoch,
            expiry_epoch: self.envelope.expiry_epoch,
            envelope_digest: *self.envelope_sha256.as_bytes(),
        };
        let bytes = frame
            .encode()
            .map_err(|e| EnvelopeError(format!("frame encode failed: {e}")))?;
        let digest = Sha256Digest::of(&bytes);
        Ok((frame, bytes, digest))
    }
}

/// Helper for constructing and signing a valid `ApprovalEnvelope` given a root seed
/// and a sequence of `(attenuation_mask, delegate_seed)` hops.
#[allow(clippy::too_many_arguments)]
pub fn sign_envelope(
    root_seed: &[u8; 32],
    op: Op,
    root_cap_mask: u64,
    hop_specs: &[(u64, [u8; 32])],
    req_cap_mask: u64,
    req_seq: u64,
    req_action_id: u64,
    now_epoch: u64,
    expiry_epoch: u64,
) -> Result<ApprovalEnvelope, EnvelopeError> {
    if hop_specs.len() > MAX_DELEGATION_HOPS {
        return Err(EnvelopeError(format!(
            "hop count {} exceeds max {MAX_DELEGATION_HOPS}",
            hop_specs.len()
        )));
    }
    let mut active_seed = *root_seed;
    let mut prev_sig: Option<[u8; 64]> = None;
    let mut hops = Vec::with_capacity(hop_specs.len());

    for (idx, &(mask, delegate_seed)) in hop_specs.iter().enumerate() {
        let delegate_pubkey = ed25519::public_key_from_seed(&delegate_seed);
        let msg = hop_signing_bytes(
            idx as u8,
            root_cap_mask,
            prev_sig.as_ref(),
            mask,
            &delegate_pubkey,
        );
        let signature = ed25519::sign(&active_seed, &msg);
        hops.push(DelegationHop {
            mask,
            delegate_pubkey,
            signature,
        });
        active_seed = delegate_seed;
        prev_sig = Some(signature);
    }

    let mut env = ApprovalEnvelope {
        schema_version: ENVELOPE_SCHEMA_VERSION.to_owned(),
        op,
        root_cap_mask,
        hops,
        req_cap_mask,
        req_seq,
        req_action_id,
        now_epoch,
        expiry_epoch,
        action_signature: [0u8; 64],
    };
    let action_msg = env.action_signing_bytes();
    env.action_signature = ed25519::sign(&active_seed, &action_msg);
    Ok(env)
}

fn hop_signing_bytes(
    hop_idx: u8,
    root_cap_mask: u64,
    prev_sig: Option<&[u8; 64]>,
    hop_mask: u64,
    delegate_pubkey: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"RATTLE-DELEG-V1\0");
    out.push(hop_idx);
    match prev_sig {
        None => out.extend_from_slice(&root_cap_mask.to_le_bytes()),
        Some(sig) => out.extend_from_slice(sig),
    }
    out.extend_from_slice(&hop_mask.to_le_bytes());
    out.extend_from_slice(delegate_pubkey);
    out
}

fn get_str<'a>(v: &'a JsonValue, key: &str) -> Result<&'a str, EnvelopeError> {
    v.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| EnvelopeError(format!("missing or non-string field {key:?}")))
}

fn get_u64(v: &JsonValue, key: &str) -> Result<u64, EnvelopeError> {
    let val = v
        .get(key)
        .ok_or_else(|| EnvelopeError(format!("missing u64 field {key:?}")))?;
    match val {
        JsonValue::Int(n) if *n >= 0 => Ok(*n as u64),
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
                    .map_err(|_| EnvelopeError(format!("invalid hex u64 in {key:?}")))
            } else {
                trimmed
                    .parse::<u64>()
                    .map_err(|_| EnvelopeError(format!("invalid decimal u64 in {key:?}")))
            }
        }
        _ => Err(EnvelopeError(format!(
            "field {key:?} must be non-negative integer or hex string"
        ))),
    }
}

fn u64_to_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(format!("0x{v:016x}"))
    }
}

fn decode_fixed<const N: usize>(hex: &str, field: &str) -> Result<[u8; N], EnvelopeError> {
    let bytes = hex_decode(hex)
        .map_err(|e| EnvelopeError(format!("invalid hex in {field:?}: {e}")))?;
    if bytes.len() != N {
        return Err(EnvelopeError(format!(
            "field {field:?} expected {N} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_hop_envelope_signs_and_verifies_and_detects_tampering() {
        let root_seed = [0x11u8; 32];
        let hop1_seed = [0x22u8; 32];
        let hop2_seed = [0x33u8; 32];
        let root_pk = ed25519::public_key_from_seed(&root_seed);

        let env = sign_envelope(
            &root_seed,
            Op::EvalAction,
            0x0f,
            &[(0x07, hop1_seed), (0x03, hop2_seed)],
            0x03,
            41,
            1001,
            1_700_000_000,
            1_700_003_600,
        )
        .expect("sign");

        let json = env.to_json_string();
        let verified = ApprovalEnvelope::parse_and_verify(json.as_bytes(), &root_pk)
            .expect("verify 2-hop chain");
        assert_eq!(verified.signatures_verified, 3);

        // Tamper with req_cap_mask in JSON -> must fail Ed25519 verification
        let tampered = json.replace("0x0000000000000003", "0x0000000000000007");
        let err = ApprovalEnvelope::parse_and_verify(tampered.as_bytes(), &root_pk)
            .expect_err("tampered envelope must fail");
        assert!(err.0.contains("verification failed"));
    }
}
