//! Canonical little-endian wire framing (`PolicyRequestFrame` = 256B,
//! `PolicyResponseFrame` = 64B) and pure reference evaluator mirroring
//! `core/attested_policy/src/main.rt` byte-for-byte.

use crate::{
    FRAME_VERSION, MAX_DELEGATION_HOPS, REQUEST_FRAME_BYTES, REQUEST_MAGIC, RESPONSE_FRAME_BYTES,
    RESPONSE_MAGIC,
};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    EvalAction = 1,
    Revoke = 2,
}

impl Op {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::EvalAction),
            2 => Some(Self::Revoke),
            _ => None,
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, String> {
        match s {
            "EVAL_ACTION" => Ok(Self::EvalAction),
            "REVOKE" => Ok(Self::Revoke),
            other => Err(format!(
                "unsupported op {other:?}; expected EVAL_ACTION or REVOKE"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EvalAction => "EVAL_ACTION",
            Self::Revoke => "REVOKE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Decision {
    Deny = 0,
    Allow = 1,
}

impl Decision {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Deny),
            1 => Some(Self::Allow),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "DENY",
            Self::Allow => "ALLOW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ReasonCode {
    Ok = 0,
    Malformed = 1,
    UnsupportedVersion = 2,
    Revoked = 3,
    SeqMismatch = 4,
    Expired = 5,
    CapInsufficient = 6,
    SeqOverflow = 7,
}

impl ReasonCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Malformed),
            2 => Some(Self::UnsupportedVersion),
            3 => Some(Self::Revoked),
            4 => Some(Self::SeqMismatch),
            5 => Some(Self::Expired),
            6 => Some(Self::CapInsufficient),
            7 => Some(Self::SeqOverflow),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Malformed => "MALFORMED",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::Revoked => "REVOKED",
            Self::SeqMismatch => "SEQ_MISMATCH",
            Self::Expired => "EXPIRED",
            Self::CapInsufficient => "CAP_INSUFFICIENT",
            Self::SeqOverflow => "SEQ_OVERFLOW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyState {
    pub next_seq: u64,
    pub revoked: bool,
    pub last_action_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRequestFrame {
    pub op: Op,
    pub hop_count: u8,
    pub state: PolicyState,
    pub root_cap_mask: u64,
    pub hop_masks: [u64; MAX_DELEGATION_HOPS],
    pub req_cap_mask: u64,
    pub req_seq: u64,
    pub req_action_id: u64,
    pub now_epoch: u64,
    pub expiry_epoch: u64,
    pub envelope_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyResponseFrame {
    pub decision: Decision,
    pub reason_code: ReasonCode,
    pub next_seq: u64,
    pub next_revoked: bool,
    pub next_last_action_id: u64,
    pub effective_cap_mask: u64,
    pub envelope_digest_prefix: [u8; 24],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub String);

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PolicyRequestFrame {
    /// Serializes to exact 256-byte canonical little-endian wire layout (Spec 4 §3).
    pub fn encode(&self) -> Result<[u8; REQUEST_FRAME_BYTES], WireError> {
        let hops = self.hop_count as usize;
        if hops > MAX_DELEGATION_HOPS {
            return Err(WireError(format!(
                "hop_count {} exceeds max {}",
                hops, MAX_DELEGATION_HOPS
            )));
        }
        for (idx, &mask) in self.hop_masks.iter().enumerate().skip(hops) {
            if mask != 0 {
                return Err(WireError(format!(
                    "unused hop_masks[{idx}] must be 0, got 0x{mask:016x}"
                )));
            }
        }

        let mut buf = [0u8; REQUEST_FRAME_BYTES];
        buf[0..4].copy_from_slice(&REQUEST_MAGIC);
        buf[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        buf[6] = self.op as u8;
        buf[7] = self.hop_count;
        buf[8..16].copy_from_slice(&self.state.next_seq.to_le_bytes());
        buf[16] = u8::from(self.state.revoked);
        // 17..24 state_reserved = 0
        buf[24..32].copy_from_slice(&self.state.last_action_id.to_le_bytes());
        buf[32..40].copy_from_slice(&self.root_cap_mask.to_le_bytes());
        for (i, &mask) in self.hop_masks.iter().enumerate() {
            let off = 40 + i * 8;
            buf[off..off + 8].copy_from_slice(&mask.to_le_bytes());
        }
        buf[104..112].copy_from_slice(&self.req_cap_mask.to_le_bytes());
        buf[112..120].copy_from_slice(&self.req_seq.to_le_bytes());
        buf[120..128].copy_from_slice(&self.req_action_id.to_le_bytes());
        buf[128..136].copy_from_slice(&self.now_epoch.to_le_bytes());
        buf[136..144].copy_from_slice(&self.expiry_epoch.to_le_bytes());
        buf[144..176].copy_from_slice(&self.envelope_digest);
        // 176..256 reserved_zero = 0
        Ok(buf)
    }

    /// Parses and validates an exact 256-byte `PolicyRequestFrame`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != REQUEST_FRAME_BYTES {
            return Err(WireError(format!(
                "expected {REQUEST_FRAME_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes[0..4] != REQUEST_MAGIC {
            return Err(WireError("invalid PolicyRequestFrame magic".to_owned()));
        }
        let version = read_u16_le(bytes, 4);
        if version != FRAME_VERSION {
            return Err(WireError(format!("unsupported version {version}")));
        }
        let op = Op::from_u8(bytes[6])
            .ok_or_else(|| WireError(format!("invalid op byte {}", bytes[6])))?;
        let hop_count = bytes[7];
        if (hop_count as usize) > MAX_DELEGATION_HOPS {
            return Err(WireError(format!("hop_count {hop_count} > 8")));
        }
        let revoked = match bytes[16] {
            0 => false,
            1 => true,
            v => return Err(WireError(format!("invalid state_revoked byte {v}"))),
        };
        if bytes[17..24].iter().any(|&b| b != 0) {
            return Err(WireError("non-zero state_reserved bytes".to_owned()));
        }
        if bytes[176..256].iter().any(|&b| b != 0) {
            return Err(WireError("non-zero reserved_zero bytes".to_owned()));
        }
        let mut hop_masks = [0u64; MAX_DELEGATION_HOPS];
        for (i, slot) in hop_masks.iter_mut().enumerate() {
            let m = read_u64_le(bytes, 40 + i * 8);
            if i >= (hop_count as usize) && m != 0 {
                return Err(WireError(format!("non-zero unused hop_masks[{i}]")));
            }
            *slot = m;
        }
        let mut envelope_digest = [0u8; 32];
        envelope_digest.copy_from_slice(&bytes[144..176]);
        Ok(Self {
            op,
            hop_count,
            state: PolicyState {
                next_seq: read_u64_le(bytes, 8),
                revoked,
                last_action_id: read_u64_le(bytes, 24),
            },
            root_cap_mask: read_u64_le(bytes, 32),
            hop_masks,
            req_cap_mask: read_u64_le(bytes, 104),
            req_seq: read_u64_le(bytes, 112),
            req_action_id: read_u64_le(bytes, 120),
            now_epoch: read_u64_le(bytes, 128),
            expiry_epoch: read_u64_le(bytes, 136),
            envelope_digest,
        })
    }
}

impl PolicyResponseFrame {
    pub fn encode(&self) -> [u8; RESPONSE_FRAME_BYTES] {
        let mut out = [0u8; RESPONSE_FRAME_BYTES];
        out[0..4].copy_from_slice(&RESPONSE_MAGIC);
        out[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        out[6] = self.decision as u8;
        out[7] = self.reason_code as u8;
        out[8..16].copy_from_slice(&self.next_seq.to_le_bytes());
        out[16] = u8::from(self.next_revoked);
        // 17..24 reserved_zero = 0
        out[24..32].copy_from_slice(&self.next_last_action_id.to_le_bytes());
        out[32..40].copy_from_slice(&self.effective_cap_mask.to_le_bytes());
        out[40..64].copy_from_slice(&self.envelope_digest_prefix);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() != RESPONSE_FRAME_BYTES {
            return Err(WireError(format!(
                "expected {RESPONSE_FRAME_BYTES} response bytes, got {}",
                bytes.len()
            )));
        }
        if bytes[0..4] != RESPONSE_MAGIC {
            return Err(WireError("invalid PolicyResponseFrame magic".to_owned()));
        }
        let version = read_u16_le(bytes, 4);
        if version != FRAME_VERSION {
            return Err(WireError(format!("unsupported response version {version}")));
        }
        let decision = Decision::from_u8(bytes[6])
            .ok_or_else(|| WireError(format!("invalid decision byte {}", bytes[6])))?;
        let reason_code = ReasonCode::from_u8(bytes[7])
            .ok_or_else(|| WireError(format!("invalid reason_code byte {}", bytes[7])))?;
        let next_revoked = match bytes[16] {
            0 => false,
            1 => true,
            v => return Err(WireError(format!("invalid next_revoked byte {v}"))),
        };
        if bytes[17..24].iter().any(|&b| b != 0) {
            return Err(WireError("non-zero response reserved_zero bytes".to_owned()));
        }
        let mut envelope_digest_prefix = [0u8; 24];
        envelope_digest_prefix.copy_from_slice(&bytes[40..64]);
        Ok(Self {
            decision,
            reason_code,
            next_seq: read_u64_le(bytes, 8),
            next_revoked,
            next_last_action_id: read_u64_le(bytes, 24),
            effective_cap_mask: read_u64_le(bytes, 32),
            envelope_digest_prefix,
        })
    }
}

/// Pure-Rust reference evaluator mirroring `core/attested_policy/src/main.rt`
/// (`run_once` + `eval_frame_bytes` + `eval_step`) byte-for-byte.
///
/// Used for differential parity testing against the compiled Rattle ELF and
/// offline vector generation. Never panics on any byte slice of any length.
pub fn eval_frame_reference(input: &[u8]) -> [u8; RESPONSE_FRAME_BYTES] {
    if input.len() != REQUEST_FRAME_BYTES {
        return PolicyResponseFrame {
            decision: Decision::Deny,
            reason_code: ReasonCode::Malformed,
            next_seq: 0,
            next_revoked: false,
            next_last_action_id: 0,
            effective_cap_mask: 0,
            envelope_digest_prefix: [0u8; 24],
        }
        .encode();
    }

    let mut digest_prefix = [0u8; 24];
    digest_prefix.copy_from_slice(&input[144..168]);

    let raw_next_seq = read_u64_le(input, 8);
    let raw_revoked = input[16];
    let raw_last_action_id = read_u64_le(input, 24);

    let encode_raw = |decision: u8,
                      reason: u8,
                      next_seq: u64,
                      revoked: u8,
                      last_action_id: u64,
                      effective: u64|
     -> [u8; RESPONSE_FRAME_BYTES] {
        let mut out = [0u8; RESPONSE_FRAME_BYTES];
        out[0..4].copy_from_slice(&RESPONSE_MAGIC);
        out[4..6].copy_from_slice(&FRAME_VERSION.to_le_bytes());
        out[6] = decision;
        out[7] = reason;
        out[8..16].copy_from_slice(&next_seq.to_le_bytes());
        out[16] = revoked;
        out[24..32].copy_from_slice(&last_action_id.to_le_bytes());
        out[32..40].copy_from_slice(&effective.to_le_bytes());
        out[40..64].copy_from_slice(&digest_prefix);
        out
    };

    if input[0..4] != REQUEST_MAGIC {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::Malformed as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            0,
        );
    }

    if read_u16_le(input, 4) != FRAME_VERSION {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::UnsupportedVersion as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            0,
        );
    }

    let op = input[6];
    let hop_count = input[7] as usize;
    if (op != Op::EvalAction as u8 && op != Op::Revoke as u8)
        || hop_count > MAX_DELEGATION_HOPS
        || (raw_revoked != 0 && raw_revoked != 1)
        || input[17..24].iter().any(|&b| b != 0)
        || input[176..256].iter().any(|&b| b != 0)
    {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::Malformed as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            0,
        );
    }

    let mut hop_masks = [0u64; MAX_DELEGATION_HOPS];
    for (h, slot) in hop_masks.iter_mut().enumerate() {
        let m = read_u64_le(input, 40 + h * 8);
        if h >= hop_count && m != 0 {
            return encode_raw(
                Decision::Deny as u8,
                ReasonCode::Malformed as u8,
                raw_next_seq,
                raw_revoked,
                raw_last_action_id,
                0,
            );
        }
        *slot = m;
    }

    let root_caps = read_u64_le(input, 32);
    let mut effective_caps = root_caps;
    for &m in hop_masks.iter().take(hop_count) {
        effective_caps &= m;
    }

    let req_caps = read_u64_le(input, 104);
    let req_seq = read_u64_le(input, 112);
    let req_action_id = read_u64_le(input, 120);
    let now_epoch = read_u64_le(input, 128);
    let expiry_epoch = read_u64_le(input, 136);

    if raw_revoked != 0 {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::Revoked as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            effective_caps,
        );
    }
    if req_seq != raw_next_seq {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::SeqMismatch as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            effective_caps,
        );
    }
    if raw_next_seq == u64::MAX {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::SeqOverflow as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            effective_caps,
        );
    }
    if now_epoch > expiry_epoch {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::Expired as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            effective_caps,
        );
    }

    if op == Op::Revoke as u8 {
        return encode_raw(
            Decision::Allow as u8,
            ReasonCode::Ok as u8,
            raw_next_seq + 1,
            1,
            raw_last_action_id,
            effective_caps,
        );
    }

    if req_caps == 0 || (req_caps & effective_caps) != req_caps {
        return encode_raw(
            Decision::Deny as u8,
            ReasonCode::CapInsufficient as u8,
            raw_next_seq,
            raw_revoked,
            raw_last_action_id,
            effective_caps,
        );
    }

    encode_raw(
        Decision::Allow as u8,
        ReasonCode::Ok as u8,
        raw_next_seq + 1,
        0,
        req_action_id,
        effective_caps,
    )
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req() -> PolicyRequestFrame {
        PolicyRequestFrame {
            op: Op::EvalAction,
            hop_count: 2,
            state: PolicyState {
                next_seq: 41,
                revoked: false,
                last_action_id: 7,
            },
            root_cap_mask: 0x0f,
            hop_masks: [0x07, 0x03, 0, 0, 0, 0, 0, 0],
            req_cap_mask: 0x03,
            req_seq: 41,
            req_action_id: 99,
            now_epoch: 1700000000,
            expiry_epoch: 1700003600,
            envelope_digest: [0xab; 32],
        }
    }

    #[test]
    fn roundtrip_request_and_allow_step() {
        let req = sample_req();
        let bytes = req.encode().expect("encode");
        assert_eq!(bytes.len(), 256);
        let decoded = PolicyRequestFrame::decode(&bytes).expect("decode");
        assert_eq!(decoded, req);

        let resp_bytes = eval_frame_reference(&bytes);
        let resp = PolicyResponseFrame::decode(&resp_bytes).expect("decode resp");
        assert_eq!(resp.decision, Decision::Allow);
        assert_eq!(resp.reason_code, ReasonCode::Ok);
        assert_eq!(resp.next_seq, 42);
        assert!(!resp.next_revoked);
        assert_eq!(resp.next_last_action_id, 99);
        assert_eq!(resp.effective_cap_mask, 0x03);
        assert_eq!(resp.envelope_digest_prefix, [0xab; 24]);
    }

    #[test]
    fn short_and_oversized_frames_return_malformed_without_panic() {
        for len in [0usize, 1, 100, 255, 257, 512] {
            let input = vec![0x42u8; len];
            let out = eval_frame_reference(&input);
            let resp = PolicyResponseFrame::decode(&out).expect("valid response");
            assert_eq!(resp.decision, Decision::Deny);
            assert_eq!(resp.reason_code, ReasonCode::Malformed);
            assert_eq!(resp.next_seq, 0);
            assert_eq!(resp.envelope_digest_prefix, [0u8; 24]);
        }
    }

    #[test]
    fn seq_overflow_denies_without_wrap() {
        let mut req = sample_req();
        req.state.next_seq = u64::MAX;
        req.req_seq = u64::MAX;
        let out = eval_frame_reference(&req.encode().expect("encode"));
        let resp = PolicyResponseFrame::decode(&out).expect("resp");
        assert_eq!(resp.decision, Decision::Deny);
        assert_eq!(resp.reason_code, ReasonCode::SeqOverflow);
        assert_eq!(resp.next_seq, u64::MAX);
    }
}
