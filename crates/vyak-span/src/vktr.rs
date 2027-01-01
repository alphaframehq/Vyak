//! Tamper-evident `VKTR` v1 binary execution trace container (`#![forbid(unsafe_code)]`).
//!
//! Layout:
//! - Header: magic (`b"VKTR"`), `version: u16` (`1`), `flags: u16`, `backend_id: u8`, `reserved[3]`
//! - Program identity: `program_sha3_256: [u8; 32]` (binds trace to compiled `.vkb` digest)
//! - Outcome: `exit_code: i32`, optional `trap_code` / `trap_message`, captured `stdout`
//! - Ordered capability & scheduler event stream (`TraceCapEvent` records)
//! - Trailing 32-byte FIPS 202 `SHA3-256` checksum verified in constant time (`ct_eq`).

use crate::pqc;
use crate::Diagnostic;

pub const VKTR_MAGIC: [u8; 4] = *b"VKTR";
pub const VKTR_VERSION: u16 = 1;
pub const VKTR_FLAG_SECRET_REDACTED: u16 = 1 << 0;

pub const BACKEND_VM: u8 = 0;
pub const BACKEND_WASM: u8 = 1;
pub const BACKEND_NATIVE: u8 = 2;

pub const SWITCH_SPAWN: u8 = 0;
pub const SWITCH_QUANTA: u8 = 1;
pub const SWITCH_BLOCK_SEND: u8 = 2;
pub const SWITCH_BLOCK_RECV: u8 = 3;
pub const SWITCH_WAKE: u8 = 4;
pub const SWITCH_JOIN: u8 = 5;
pub const SWITCH_SCOPE_ENTER: u8 = 6;
pub const SWITCH_SCOPE_EXIT: u8 = 7;
pub const SWITCH_FINISH: u8 = 8;

/// Redacted byte placeholder persisted whenever `@secret` data crosses an observed boundary.
pub const REDACTED_MARKER: &[u8] = b"[REDACTED:SECRET]";

/// Returns `(true, REDACTED_MARKER)` when `is_secret` is true so raw secret material
/// is never written into `.vktr` trace artifacts.
pub fn redact_secret_bytes(is_secret: bool, raw: &[u8]) -> (bool, Vec<u8>) {
    if is_secret {
        (true, REDACTED_MARKER.to_vec())
    } else {
        (false, raw.to_vec())
    }
}

/// Ordered capability boundary, scheduler switch, or trap recorded in a `.vktr` trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceCapEvent {
    SchedSwitch {
        step: u64,
        from_task: u64,
        to_task: u64,
        reason: u8,
    },
    CapIo {
        step: u64,
        task_id: u64,
        op: u8,
        secret_redacted: bool,
        payload: Vec<u8>,
    },
    CapFs {
        step: u64,
        task_id: u64,
        op: u8,
        path: String,
        ok: bool,
        payload: Vec<u8>,
    },
    CapNet {
        step: u64,
        task_id: u64,
        op: u8,
        secret_redacted: bool,
        payload: Vec<u8>,
    },
    CapClock {
        step: u64,
        task_id: u64,
        nanos: u64,
    },
    CapRng {
        step: u64,
        task_id: u64,
        bytes: Vec<u8>,
    },
    Trap {
        step: u64,
        task_id: u64,
        code: String,
        message: String,
    },
}

impl TraceCapEvent {
    pub fn step(&self) -> u64 {
        match self {
            Self::SchedSwitch { step, .. }
            | Self::CapIo { step, .. }
            | Self::CapFs { step, .. }
            | Self::CapNet { step, .. }
            | Self::CapClock { step, .. }
            | Self::CapRng { step, .. }
            | Self::Trap { step, .. } => *step,
        }
    }

    pub fn task_id(&self) -> u64 {
        match self {
            Self::SchedSwitch { to_task, .. } => *to_task,
            Self::CapIo { task_id, .. }
            | Self::CapFs { task_id, .. }
            | Self::CapNet { task_id, .. }
            | Self::CapClock { task_id, .. }
            | Self::CapRng { task_id, .. }
            | Self::Trap { task_id, .. } => *task_id,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::SchedSwitch { .. } => "sched_switch",
            Self::CapIo { .. } => "io",
            Self::CapFs { .. } => "fs",
            Self::CapNet { .. } => "net",
            Self::CapClock { .. } => "clock",
            Self::CapRng { .. } => "rng",
            Self::Trap { .. } => "trap",
        }
    }
}

/// Complete decoded `VKTR` v1 trace archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VktrTrace {
    pub flags: u16,
    pub backend_id: u8,
    pub program_sha3_256: [u8; 32],
    pub exit_code: i32,
    pub trap_code: String,
    pub trap_message: String,
    pub stdout: Vec<u8>,
    pub events: Vec<TraceCapEvent>,
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8, Diagnostic> {
    let &b = data.get(*pos).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "unexpected EOF in .vktr trace",
            None,
        )
    })?;
    *pos += 1;
    Ok(b)
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16, Diagnostic> {
    let end = pos.saturating_add(2);
    let sl = data.get(*pos..end).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "truncated u16 in .vktr trace",
            None,
        )
    })?;
    *pos = end;
    Ok(u16::from_le_bytes([sl[0], sl[1]]))
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, Diagnostic> {
    let end = pos.saturating_add(4);
    let sl = data.get(*pos..end).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "truncated u32 in .vktr trace",
            None,
        )
    })?;
    *pos = end;
    Ok(u32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]]))
}

fn read_u64(data: &[u8], pos: &mut usize) -> Result<u64, Diagnostic> {
    let end = pos.saturating_add(8);
    let sl = data.get(*pos..end).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "truncated u64 in .vktr trace",
            None,
        )
    })?;
    *pos = end;
    Ok(u64::from_le_bytes([
        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
    ]))
}

fn read_bytes(data: &[u8], pos: &mut usize) -> Result<Vec<u8>, Diagnostic> {
    let len = read_u32(data, pos)? as usize;
    let end = pos.checked_add(len).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "length overflow in .vktr trace",
            None,
        )
    })?;
    let sl = data.get(*pos..end).ok_or_else(|| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "truncated slice in .vktr trace",
            None,
        )
    })?;
    *pos = end;
    Ok(sl.to_vec())
}

fn read_str(data: &[u8], pos: &mut usize) -> Result<String, Diagnostic> {
    let raw = read_bytes(data, pos)?;
    String::from_utf8(raw).map_err(|_| {
        Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "invalid UTF-8 string in .vktr trace",
            None,
        )
    })
}

/// Serializes `trace` into a SHA3-256-sealed `VKTR` v1 binary artifact.
pub fn encode_vktr(trace: &VktrTrace) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + trace.events.len() * 32);
    out.extend_from_slice(&VKTR_MAGIC);
    out.extend_from_slice(&VKTR_VERSION.to_le_bytes());
    out.extend_from_slice(&trace.flags.to_le_bytes());
    out.push(trace.backend_id);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&trace.program_sha3_256);
    out.extend_from_slice(&trace.exit_code.to_le_bytes());
    push_str(&mut out, &trace.trap_code);
    push_str(&mut out, &trace.trap_message);
    push_bytes(&mut out, &trace.stdout);
    out.extend_from_slice(&(trace.events.len() as u32).to_le_bytes());

    for ev in &trace.events {
        match ev {
            TraceCapEvent::SchedSwitch {
                step,
                from_task,
                to_task,
                reason,
            } => {
                out.push(0x01);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&from_task.to_le_bytes());
                out.extend_from_slice(&to_task.to_le_bytes());
                out.push(*reason);
            }
            TraceCapEvent::CapIo {
                step,
                task_id,
                op,
                secret_redacted,
                payload,
            } => {
                out.push(0x02);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.push(*op);
                out.push(u8::from(*secret_redacted));
                if *secret_redacted {
                    push_bytes(&mut out, REDACTED_MARKER);
                } else {
                    push_bytes(&mut out, payload);
                }
            }
            TraceCapEvent::CapFs {
                step,
                task_id,
                op,
                path,
                ok,
                payload,
            } => {
                out.push(0x03);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.push(*op);
                push_str(&mut out, path);
                out.push(u8::from(*ok));
                push_bytes(&mut out, payload);
            }
            TraceCapEvent::CapNet {
                step,
                task_id,
                op,
                secret_redacted,
                payload,
            } => {
                out.push(0x04);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.push(*op);
                out.push(u8::from(*secret_redacted));
                if *secret_redacted {
                    push_bytes(&mut out, REDACTED_MARKER);
                } else {
                    push_bytes(&mut out, payload);
                }
            }
            TraceCapEvent::CapClock {
                step,
                task_id,
                nanos,
            } => {
                out.push(0x05);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                out.extend_from_slice(&nanos.to_le_bytes());
            }
            TraceCapEvent::CapRng {
                step,
                task_id,
                bytes,
            } => {
                out.push(0x06);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                push_bytes(&mut out, bytes);
            }
            TraceCapEvent::Trap {
                step,
                task_id,
                code,
                message,
            } => {
                out.push(0x07);
                out.extend_from_slice(&step.to_le_bytes());
                out.extend_from_slice(&task_id.to_le_bytes());
                push_str(&mut out, code);
                push_str(&mut out, message);
            }
        }
    }

    let digest = pqc::sha3_256_bytes(&out);
    out.extend_from_slice(&digest);
    out
}

/// Decodes and cryptographically verifies a `VKTR` v1 binary trace artifact.
/// Fails with `E_REPLAY02_TRACE_CORRUPT` on any structural corruption or checksum mismatch.
pub fn decode_vktr(bytes: &[u8]) -> Result<VktrTrace, Diagnostic> {
    if bytes.len() < 48 + 32 {
        return Err(Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "truncated .vktr trace file",
            None,
        ));
    }
    let body_end = bytes.len() - 32;
    let body = &bytes[..body_end];
    let got_digest = &bytes[body_end..];
    let expected_digest = pqc::sha3_256_bytes(body);
    if !pqc::ct_eq(got_digest, &expected_digest) {
        return Err(Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            ".vktr trace SHA3-256 integrity verification failed (corrupted or tampered trace)",
            None,
        ));
    }
    if body[0..4] != VKTR_MAGIC {
        return Err(Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "invalid .vktr magic header",
            None,
        ));
    }
    let mut pos = 4usize;
    let version = read_u16(body, &mut pos)?;
    if version != VKTR_VERSION {
        return Err(Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            format!("unsupported .vktr version {version}"),
            None,
        ));
    }
    let flags = read_u16(body, &mut pos)?;
    let backend_id = read_u8(body, &mut pos)?;
    let _reserved = &body[pos..pos + 3];
    pos += 3;
    let mut program_sha3_256 = [0u8; 32];
    let prog_end = pos + 32;
    let prog_sl = body.get(pos..prog_end).ok_or_else(|| {
        Diagnostic::error("E_REPLAY02_TRACE_CORRUPT", "missing program digest", None)
    })?;
    program_sha3_256.copy_from_slice(prog_sl);
    pos = prog_end;

    let exit_code = read_u32(body, &mut pos)? as i32;
    let trap_code = read_str(body, &mut pos)?;
    let trap_message = read_str(body, &mut pos)?;
    let stdout = read_bytes(body, &mut pos)?;
    let count = read_u32(body, &mut pos)? as usize;

    let mut events = Vec::with_capacity(count.min(65536));
    for _ in 0..count {
        let tag = read_u8(body, &mut pos)?;
        let ev = match tag {
            0x01 => TraceCapEvent::SchedSwitch {
                step: read_u64(body, &mut pos)?,
                from_task: read_u64(body, &mut pos)?,
                to_task: read_u64(body, &mut pos)?,
                reason: read_u8(body, &mut pos)?,
            },
            0x02 => TraceCapEvent::CapIo {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                op: read_u8(body, &mut pos)?,
                secret_redacted: read_u8(body, &mut pos)? != 0,
                payload: read_bytes(body, &mut pos)?,
            },
            0x03 => TraceCapEvent::CapFs {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                op: read_u8(body, &mut pos)?,
                path: read_str(body, &mut pos)?,
                ok: read_u8(body, &mut pos)? != 0,
                payload: read_bytes(body, &mut pos)?,
            },
            0x04 => TraceCapEvent::CapNet {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                op: read_u8(body, &mut pos)?,
                secret_redacted: read_u8(body, &mut pos)? != 0,
                payload: read_bytes(body, &mut pos)?,
            },
            0x05 => TraceCapEvent::CapClock {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                nanos: read_u64(body, &mut pos)?,
            },
            0x06 => TraceCapEvent::CapRng {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                bytes: read_bytes(body, &mut pos)?,
            },
            0x07 => TraceCapEvent::Trap {
                step: read_u64(body, &mut pos)?,
                task_id: read_u64(body, &mut pos)?,
                code: read_str(body, &mut pos)?,
                message: read_str(body, &mut pos)?,
            },
            _ => {
                return Err(Diagnostic::error(
                    "E_REPLAY02_TRACE_CORRUPT",
                    format!("unknown .vktr event tag 0x{tag:02x}"),
                    None,
                ))
            }
        };
        events.push(ev);
    }

    if pos != body.len() {
        return Err(Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            "trailing bytes inside .vktr trace payload",
            None,
        ));
    }

    Ok(VktrTrace {
        flags,
        backend_id,
        program_sha3_256,
        exit_code,
        trap_code,
        trap_message,
        stdout,
        events,
    })
}

/// Checks that `trace` matches `expected_sha3` using constant-time equality,
/// failing with `E_REPLAY01_BINARY_MISMATCH` otherwise.
pub fn verify_vktr_binary_digest(
    trace: &VktrTrace,
    expected_sha3: &[u8; 32],
) -> Result<(), Diagnostic> {
    if !pqc::ct_eq(&trace.program_sha3_256, expected_sha3) {
        return Err(Diagnostic::error(
            "E_REPLAY01_BINARY_MISMATCH",
            "trace `.vkb` SHA3-256 digest does not match target program binary",
            None,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vktr_roundtrip_tamper_and_binary_mismatch_and_redaction() {
        let prog_digest = pqc::sha3_256_bytes(b"program-vkb-v1");
        let other_digest = pqc::sha3_256_bytes(b"program-vkb-v2");
        let (sec_flag, redacted_payload) = redact_secret_bytes(true, b"TOP_SECRET_CANARY");
        assert!(sec_flag);
        assert_eq!(redacted_payload.as_slice(), REDACTED_MARKER);

        let trace = VktrTrace {
            flags: VKTR_FLAG_SECRET_REDACTED,
            backend_id: BACKEND_VM,
            program_sha3_256: prog_digest,
            exit_code: 0,
            trap_code: String::new(),
            trap_message: String::new(),
            stdout: b"hello replay\n".to_vec(),
            events: vec![
                TraceCapEvent::CapClock {
                    step: 1,
                    task_id: 0,
                    nanos: 1_700_000_000_123,
                },
                TraceCapEvent::CapRng {
                    step: 2,
                    task_id: 0,
                    bytes: 42i64.to_le_bytes().to_vec(),
                },
                TraceCapEvent::SchedSwitch {
                    step: 3,
                    from_task: 0,
                    to_task: 1,
                    reason: SWITCH_SPAWN,
                },
                TraceCapEvent::CapIo {
                    step: 4,
                    task_id: 1,
                    op: 1,
                    secret_redacted: true,
                    payload: redacted_payload,
                },
            ],
        };

        let bytes = encode_vktr(&trace);
        assert!(
            !bytes.windows(17).any(|w| w == b"TOP_SECRET_CANARY"),
            "raw secret canary leaked into encoded .vktr trace"
        );
        let decoded = decode_vktr(&bytes).expect("valid vktr must decode");
        assert_eq!(decoded, trace);
        verify_vktr_binary_digest(&decoded, &prog_digest).expect("matching digest passes");
        let mismatch_err = verify_vktr_binary_digest(&decoded, &other_digest).unwrap_err();
        assert_eq!(mismatch_err.code, "E_REPLAY01_BINARY_MISMATCH");

        let mut tampered = bytes.clone();
        tampered[20] ^= 0x01;
        let corrupt_err = decode_vktr(&tampered).unwrap_err();
        assert_eq!(corrupt_err.code, "E_REPLAY02_TRACE_CORRUPT");
    }

    #[test]
    fn vktr_rejects_truncated_and_hostile_fuzzed_inputs_without_panicking() {
        let trace = VktrTrace {
            flags: VKTR_FLAG_SECRET_REDACTED,
            backend_id: BACKEND_WASM,
            program_sha3_256: pqc::sha3_256_bytes(b"fuzz-bin"),
            exit_code: 0,
            trap_code: String::new(),
            trap_message: String::new(),
            stdout: b"out".to_vec(),
            events: vec![TraceCapEvent::CapClock {
                step: 1,
                task_id: 0,
                nanos: 123,
            }],
        };
        let valid = encode_vktr(&trace);

        for cut in 0..valid.len() {
            let err = decode_vktr(&valid[..cut]).unwrap_err();
            assert_eq!(err.code, "E_REPLAY02_TRACE_CORRUPT");
        }
        for idx in 0..valid.len() {
            let mut mutated = valid.clone();
            mutated[idx] ^= 0x42;
            let err = decode_vktr(&mutated).unwrap_err();
            assert_eq!(err.code, "E_REPLAY02_TRACE_CORRUPT");
        }

        // Valid trailer digest around hostile body (bad event tag, huge event count, bad magic)
        let mut bogus_magic = b"NOPE\x01\x00\x00\x00".to_vec();
        bogus_magic.extend_from_slice(&[0u8; 40]);
        let d = pqc::sha3_256_bytes(&bogus_magic);
        bogus_magic.extend_from_slice(&d);
        assert_eq!(
            decode_vktr(&bogus_magic).unwrap_err().code,
            "E_REPLAY02_TRACE_CORRUPT"
        );

        let mut huge_count = Vec::new();
        huge_count.extend_from_slice(&VKTR_MAGIC);
        huge_count.extend_from_slice(&1u16.to_le_bytes());
        huge_count.push(0);
        huge_count.push(BACKEND_VM);
        huge_count.extend_from_slice(&[0u8; 32]);
        huge_count.extend_from_slice(&0i64.to_le_bytes());
        huge_count.extend_from_slice(&0u32.to_le_bytes()); // trap_code len
        huge_count.extend_from_slice(&0u32.to_le_bytes()); // trap_message len
        huge_count.extend_from_slice(&0u32.to_le_bytes()); // stdout len
        huge_count.extend_from_slice(&u32::MAX.to_le_bytes()); // hostile event count
        let d2 = pqc::sha3_256_bytes(&huge_count);
        huge_count.extend_from_slice(&d2);
        assert_eq!(
            decode_vktr(&huge_count).unwrap_err().code,
            "E_REPLAY02_TRACE_CORRUPT"
        );
    }
}
