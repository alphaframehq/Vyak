//! Pure-Rust in-process WebAssembly Preview 1 (`wasm32-wasip1`) bytecode interpreter
//! (`#![forbid(unsafe_code)]`) for live verification, `vk run --backend wasm`, and 3-way
//! VM vs Cranelift vs WASI differential testing.

use std::collections::{hash_map::RandomState, BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use vyak_span::vktr::{redact_secret_bytes, TraceCapEvent, VktrTrace};

const PAGE_SIZE: usize = 65_536;
const MAX_PAGES: u32 = 2048; // 128 MiB cap
const MAX_CALL_DEPTH: usize = 512;
const MAX_STEPS: u64 = 500_000_000;
const SCHED_QUANTA: u64 = 16;
const SCHED_REASON_QUANTUM: u8 = 0;
const SCHED_REASON_CHAN: u8 = 1;
const SCHED_REASON_YIELD: u8 = 2;
const SCHED_REASON_JOIN: u8 = 3;

/// Sandbox policy controlling fuel, linear memory limits, and host capabilities
/// for deterministic in-process `wasm32-wasip1` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExecPolicy {
    pub max_steps: u64,
    pub max_pages: u32,
    pub allow_io: bool,
    pub allow_fs: bool,
    pub allow_clock: bool,
    pub allow_rng: bool,
    pub allow_net: bool,
}

impl Default for WasmExecPolicy {
    fn default() -> Self {
        Self {
            max_steps: MAX_STEPS,
            max_pages: MAX_PAGES,
            allow_io: true,
            allow_fs: true,
            allow_clock: false,
            allow_rng: false,
            allow_net: false,
        }
    }
}

/// Output captured from executing a `wasm32-wasip1` binary module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub enum WasmExecMode {
    Live,
    Record {
        backend_id: u8,
        program_sha3_256: [u8; 32],
    },
    Replay {
        trace: VktrTrace,
        stop_at_step: Option<u64>,
    },
}

#[derive(Debug, Clone)]
pub struct WasmReplayOutcome {
    pub output: WasmExecOutput,
    pub trace: Option<VktrTrace>,
    pub stopped_at_step: Option<u64>,
    pub current_task: u64,
    pub active_tasks: Vec<u64>,
    pub blocked_tasks: Vec<u64>,
    pub last_event: Option<String>,
    pub steps_executed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValType {
    I32,
    I64,
    F32,
    F64,
}

#[derive(Debug, Clone, Copy)]
enum Val {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl Val {
    fn zero(ty: ValType) -> Self {
        match ty {
            ValType::I32 => Self::I32(0),
            ValType::I64 => Self::I64(0),
            ValType::F32 => Self::F32(0.0),
            ValType::F64 => Self::F64(0.0),
        }
    }

    fn as_i32(self) -> Result<i32, String> {
        match self {
            Self::I32(v) => Ok(v),
            other => Err(format!("expected i32 on stack, got {other:?}")),
        }
    }

    fn as_i64(self) -> Result<i64, String> {
        match self {
            Self::I64(v) => Ok(v),
            other => Err(format!("expected i64 on stack, got {other:?}")),
        }
    }

    fn as_f64(self) -> Result<f64, String> {
        match self {
            Self::F64(v) => Ok(v),
            other => Err(format!("expected f64 on stack, got {other:?}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

#[derive(Debug, Clone)]
struct ImportFunc {
    module: String,
    name: String,
    type_idx: u32,
}

#[derive(Debug, Clone, Copy)]
enum Instr {
    Unreachable,
    Nop,
    Block {
        arity: usize,
        end_pc: usize,
    },
    Loop {
        end_pc: usize,
    },
    If {
        arity: usize,
        else_pc: Option<usize>,
        end_pc: usize,
    },
    Else {
        end_pc: usize,
    },
    End,
    Br(u32),
    BrIf(u32),
    BrTable {
        tbl_idx: usize,
        default: u32,
    },
    Return,
    Call(u32),
    CallIndirect(u32),
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    Load {
        op: u8,
        offset: u32,
    },
    Store {
        op: u8,
        offset: u32,
    },
    MemorySize,
    MemoryGrow,
    MemoryFill,
    I32Const(i32),
    I64Const(i64),
    F32Const(f32),
    F64Const(f64),
    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32LeS,
    I32GeS,
    I64Eqz,
    I64Eq,
    I64Ne,
    I64LtS,
    I64LtU,
    I64GtS,
    I64GtU,
    I64LeS,
    I64GeS,
    I32Add,
    I32Sub,
    I32Mul,
    I32And,
    I32Or,
    I64Add,
    I64Sub,
    I64Mul,
    I64DivS,
    I64RemS,
    I64And,
    I64Or,
    I64Shl,
    I64ShrS,
    I64ShrU,
    I32WrapI64,
    SimpleOp(u8),
}

struct CompiledFn {
    type_idx: u32,
    extra_locals: Vec<ValType>,
    code: Vec<Instr>,
    br_tables: Vec<Vec<u32>>,
}

struct Module {
    types: Vec<FuncType>,
    imports: Vec<ImportFunc>,
    defined_fns: Vec<CompiledFn>,
    table: Vec<Option<u32>>,
    mem_initial: u32,
    globals: Vec<Val>,
    exports: HashMap<String, (u8, u32)>,
    data_segments: Vec<(usize, Vec<u8>)>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or_else(|| format!("unexpected EOF at {}", self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "slice overflow".to_string())?;
        if end > self.bytes.len() {
            return Err("truncated WASM slice".to_string());
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_uleb(&mut self) -> Result<u32, String> {
        let mut val = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.read_byte()?;
            val |= u32::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    }

    fn read_sleb_i32(&mut self) -> Result<i32, String> {
        Ok(self.read_sleb_i64()? as i32)
    }

    fn read_sleb_i64(&mut self) -> Result<i64, String> {
        let mut val = 0i64;
        let mut shift = 0u32;
        let mut last;
        loop {
            let b = self.read_byte()?;
            if shift < 64 {
                val |= i64::from(b & 0x7f) << shift;
            }
            last = b;
            shift += 7;
            if (b & 0x80) == 0 {
                break;
            }
        }
        if shift < 64 && (last & 0x40) != 0 {
            val |= !0i64 << shift;
        }
        Ok(val)
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_uleb()? as usize;
        let raw = self.read_bytes(len)?;
        String::from_utf8(raw.to_vec()).map_err(|e| format!("invalid UTF-8: {e}"))
    }

    fn read_valtype(&mut self) -> Result<ValType, String> {
        match self.read_byte()? {
            0x7f => Ok(ValType::I32),
            0x7e => Ok(ValType::I64),
            0x7d => Ok(ValType::F32),
            0x7c => Ok(ValType::F64),
            other => Err(format!("invalid valtype 0x{other:02x}")),
        }
    }
}

fn eval_init_expr(r: &mut Reader<'_>, globals: &[Val]) -> Result<Val, String> {
    let op = r.read_byte()?;
    let val = match op {
        0x41 => Val::I32(r.read_sleb_i32()?),
        0x42 => Val::I64(r.read_sleb_i64()?),
        0x43 => {
            let raw = r.read_bytes(4)?;
            Val::F32(f32::from_le_bytes(raw.try_into().expect("4B")))
        }
        0x44 => {
            let raw = r.read_bytes(8)?;
            Val::F64(f64::from_le_bytes(raw.try_into().expect("8B")))
        }
        0x23 => {
            let g = r.read_uleb()? as usize;
            *globals
                .get(g)
                .ok_or_else(|| format!("global {g} out of range in init expr"))?
        }
        other => return Err(format!("unsupported init expr opcode 0x{other:02x}")),
    };
    if r.read_byte()? != 0x0b {
        return Err("expected `end` in init expr".to_string());
    }
    Ok(val)
}

fn decode_fn_body(body: &[u8], type_idx: u32) -> Result<CompiledFn, String> {
    let mut r = Reader::new(body);
    let lg_cnt = r.read_uleb()?;
    let mut extra_locals = Vec::new();
    for _ in 0..lg_cnt {
        let count = r.read_uleb()?;
        let vt = r.read_valtype()?;
        for _ in 0..count {
            extra_locals.push(vt);
        }
    }

    let mut code = Vec::new();
    let mut br_tables = Vec::new();
    // Stack of open control-flow entries: (is_if, instr_pc, else_pc)
    let mut ctrl_stack: Vec<(bool, usize, Option<usize>)> = vec![(false, usize::MAX, None)];

    while !ctrl_stack.is_empty() {
        let op = r.read_byte()?;
        let pc = code.len();
        match op {
            0x00 => code.push(Instr::Unreachable),
            0x01 => code.push(Instr::Nop),
            0x02..=0x04 => {
                let bt = r.read_byte()?;
                let arity = if bt == 0x40 { 0 } else { 1 };
                ctrl_stack.push((op == 0x04, pc, None));
                let instr = match op {
                    0x02 => Instr::Block { arity, end_pc: 0 },
                    0x03 => Instr::Loop { end_pc: 0 },
                    _ => Instr::If {
                        arity,
                        else_pc: None,
                        end_pc: 0,
                    },
                };
                code.push(instr);
            }
            0x05 => {
                let top = ctrl_stack
                    .last_mut()
                    .ok_or_else(|| "unexpected `else`".to_string())?;
                if !top.0 || top.2.is_some() {
                    return Err("mismatched `else`".to_string());
                }
                top.2 = Some(pc);
                if let Instr::If { else_pc, .. } = &mut code[top.1] {
                    *else_pc = Some(pc);
                }
                code.push(Instr::Else { end_pc: 0 });
            }
            0x0b => {
                let (_is_if, open_pc, else_pc) = ctrl_stack
                    .pop()
                    .ok_or_else(|| "unexpected `end`".to_string())?;
                if open_pc != usize::MAX {
                    match &mut code[open_pc] {
                        Instr::Block { end_pc, .. }
                        | Instr::Loop { end_pc, .. }
                        | Instr::If { end_pc, .. } => *end_pc = pc,
                        _ => {}
                    }
                    if let Some(epc) = else_pc {
                        if let Instr::Else { end_pc } = &mut code[epc] {
                            *end_pc = pc;
                        }
                    }
                }
                code.push(Instr::End);
            }
            0x0c => code.push(Instr::Br(r.read_uleb()?)),
            0x0d => code.push(Instr::BrIf(r.read_uleb()?)),
            0x0e => {
                let cnt = r.read_uleb()?;
                let mut targets = Vec::with_capacity(cnt as usize);
                for _ in 0..cnt {
                    targets.push(r.read_uleb()?);
                }
                let default = r.read_uleb()?;
                let tbl_idx = br_tables.len();
                br_tables.push(targets);
                code.push(Instr::BrTable { tbl_idx, default });
            }
            0x0f => code.push(Instr::Return),
            0x10 => code.push(Instr::Call(r.read_uleb()?)),
            0x11 => {
                let tidx = r.read_uleb()?;
                let _tbl = r.read_byte()?;
                code.push(Instr::CallIndirect(tidx));
            }
            0x1a => code.push(Instr::Drop),
            0x1b => code.push(Instr::Select),
            0x20 => code.push(Instr::LocalGet(r.read_uleb()?)),
            0x21 => code.push(Instr::LocalSet(r.read_uleb()?)),
            0x22 => code.push(Instr::LocalTee(r.read_uleb()?)),
            0x23 => code.push(Instr::GlobalGet(r.read_uleb()?)),
            0x24 => code.push(Instr::GlobalSet(r.read_uleb()?)),
            0x28..=0x35 => {
                let _align = r.read_uleb()?;
                let offset = r.read_uleb()?;
                code.push(Instr::Load { op, offset });
            }
            0x36..=0x3e => {
                let _align = r.read_uleb()?;
                let offset = r.read_uleb()?;
                code.push(Instr::Store { op, offset });
            }
            0x3f => {
                let _ = r.read_byte()?;
                code.push(Instr::MemorySize);
            }
            0x40 => {
                let _ = r.read_byte()?;
                code.push(Instr::MemoryGrow);
            }
            0x41 => code.push(Instr::I32Const(r.read_sleb_i32()?)),
            0x42 => code.push(Instr::I64Const(r.read_sleb_i64()?)),
            0x43 => {
                let raw = r.read_bytes(4)?;
                code.push(Instr::F32Const(f32::from_le_bytes(
                    raw.try_into().expect("4B"),
                )));
            }
            0x44 => {
                let raw = r.read_bytes(8)?;
                code.push(Instr::F64Const(f64::from_le_bytes(
                    raw.try_into().expect("8B"),
                )));
            }
            0x45 => code.push(Instr::I32Eqz),
            0x46 => code.push(Instr::I32Eq),
            0x47 => code.push(Instr::I32Ne),
            0x48 => code.push(Instr::I32LtS),
            0x49 => code.push(Instr::I32LtU),
            0x4a => code.push(Instr::I32GtS),
            0x4b => code.push(Instr::I32GtU),
            0x4c => code.push(Instr::I32LeS),
            0x4e => code.push(Instr::I32GeS),
            0x50 => code.push(Instr::I64Eqz),
            0x51 => code.push(Instr::I64Eq),
            0x52 => code.push(Instr::I64Ne),
            0x53 => code.push(Instr::I64LtS),
            0x54 => code.push(Instr::I64LtU),
            0x55 => code.push(Instr::I64GtS),
            0x56 => code.push(Instr::I64GtU),
            0x57 => code.push(Instr::I64LeS),
            0x59 => code.push(Instr::I64GeS),
            0x6a => code.push(Instr::I32Add),
            0x6b => code.push(Instr::I32Sub),
            0x6c => code.push(Instr::I32Mul),
            0x71 => code.push(Instr::I32And),
            0x72 => code.push(Instr::I32Or),
            0x7c => code.push(Instr::I64Add),
            0x7d => code.push(Instr::I64Sub),
            0x7e => code.push(Instr::I64Mul),
            0x7f => code.push(Instr::I64DivS),
            0x81 => code.push(Instr::I64RemS),
            0x83 => code.push(Instr::I64And),
            0x84 => code.push(Instr::I64Or),
            0x86 => code.push(Instr::I64Shl),
            0x87 => code.push(Instr::I64ShrS),
            0x88 => code.push(Instr::I64ShrU),
            0xa7 => code.push(Instr::I32WrapI64),
            0x4d
            | 0x4f
            | 0x58
            | 0x5a..=0x69
            | 0x6d..=0x70
            | 0x73..=0x7b
            | 0x80
            | 0x82
            | 0x85
            | 0x89..=0xa6
            | 0xa8..=0xc4 => code.push(Instr::SimpleOp(op)),
            0xfc => {
                let sub = r.read_uleb()?;
                if sub != 0x0b {
                    return Err(format!("unsupported WASM 0xfc sub-opcode 0x{sub:02x}"));
                }
                let mem = r.read_byte()?;
                if mem != 0x00 {
                    return Err(format!("unsupported memory index {mem} in memory.fill"));
                }
                code.push(Instr::MemoryFill);
            }
            other => return Err(format!("unsupported WASM opcode 0x{other:02x}")),
        }
    }

    Ok(CompiledFn {
        type_idx,
        extra_locals,
        code,
        br_tables,
    })
}

fn parse_module(wasm: &[u8]) -> Result<Module, String> {
    if wasm.len() < 8 || &wasm[0..8] != b"\0asm\x01\x00\x00\x00" {
        return Err("invalid WASM header".to_string());
    }
    let mut r = Reader::new(&wasm[8..]);
    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut fn_type_indices = Vec::new();
    let mut defined_fns = Vec::new();
    let mut table = Vec::new();
    let mut mem_initial = 0u32;
    let mut globals = Vec::new();
    let mut exports = HashMap::new();
    let mut data_segments = Vec::new();

    while r.remaining() > 0 {
        let sec_id = r.read_byte()?;
        let sec_len = r.read_uleb()? as usize;
        let payload = r.read_bytes(sec_len)?;
        let mut s = Reader::new(payload);
        match sec_id {
            0 => continue,
            1 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    if s.read_byte()? != 0x60 {
                        return Err("expected 0x60 functype".to_string());
                    }
                    let pc = s.read_uleb()?;
                    let mut params = Vec::with_capacity(pc as usize);
                    for _ in 0..pc {
                        params.push(s.read_valtype()?);
                    }
                    let rc = s.read_uleb()?;
                    let mut results = Vec::with_capacity(rc as usize);
                    for _ in 0..rc {
                        results.push(s.read_valtype()?);
                    }
                    types.push(FuncType { params, results });
                }
            }
            2 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let module = s.read_str()?;
                    let name = s.read_str()?;
                    let kind = s.read_byte()?;
                    if kind != 0x00 {
                        return Err(format!("unsupported import kind 0x{kind:02x}"));
                    }
                    let type_idx = s.read_uleb()?;
                    imports.push(ImportFunc {
                        module,
                        name,
                        type_idx,
                    });
                }
            }
            3 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    fn_type_indices.push(s.read_uleb()?);
                }
            }
            4 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let _elem = s.read_byte()?;
                    let flags = s.read_byte()?;
                    let min_sz = s.read_uleb()?;
                    if flags == 0x01 {
                        let _max = s.read_uleb()?;
                    }
                    table.resize(min_sz as usize, None);
                }
            }
            5 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let flags = s.read_byte()?;
                    mem_initial = s.read_uleb()?;
                    if flags == 0x01 {
                        let _max = s.read_uleb()?;
                    }
                }
            }
            6 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let _vt = s.read_valtype()?;
                    let _mutability = s.read_byte()?;
                    let val = eval_init_expr(&mut s, &globals)?;
                    globals.push(val);
                }
            }
            7 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let name = s.read_str()?;
                    let kind = s.read_byte()?;
                    let idx = s.read_uleb()?;
                    exports.insert(name, (kind, idx));
                }
            }
            9 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let _tbl_idx = s.read_uleb()?;
                    let offset = eval_init_expr(&mut s, &globals)?.as_i32()? as usize;
                    let n = s.read_uleb()?;
                    if offset + n as usize > table.len() {
                        table.resize(offset + n as usize, None);
                    }
                    for i in 0..n as usize {
                        let fidx = s.read_uleb()?;
                        table[offset + i] = Some(fidx);
                    }
                }
            }
            10 => {
                let cnt = s.read_uleb()? as usize;
                for i in 0..cnt {
                    let blen = s.read_uleb()? as usize;
                    let body = s.read_bytes(blen)?;
                    let tidx = *fn_type_indices
                        .get(i)
                        .ok_or_else(|| format!("missing type index for fn {i}"))?;
                    defined_fns.push(decode_fn_body(body, tidx)?);
                }
            }
            11 => {
                let cnt = s.read_uleb()?;
                for _ in 0..cnt {
                    let _mem_idx = s.read_uleb()?;
                    let offset = eval_init_expr(&mut s, &globals)?.as_i32()? as usize;
                    let dlen = s.read_uleb()? as usize;
                    let data = s.read_bytes(dlen)?.to_vec();
                    data_segments.push((offset, data));
                }
            }
            other => return Err(format!("unexpected section {other}")),
        }
    }

    Ok(Module {
        types,
        imports,
        defined_fns,
        table,
        mem_initial,
        globals,
        exports,
        data_segments,
    })
}

struct OpenFd {
    path: String,
    cursor: usize,
    append: bool,
}

#[derive(Debug, Clone, Copy)]
enum LabelKind {
    Fn,
    Block,
    Loop,
}

#[derive(Debug, Clone, Copy)]
struct Label {
    kind: LabelKind,
    start_pc: usize,
    end_pc: usize,
    stack_height: usize,
    arity: usize,
}

struct WasmFrame {
    fn_idx: u32,
    def_idx: usize,
    code_len: usize,
    pc: usize,
    locals: Vec<Val>,
    labels: Vec<Label>,
}

#[derive(Debug, Clone)]
enum WasmTaskState {
    Runnable,
    BlockedChanSend,
    BlockedChanRecv,
    BlockedJoin,
    BlockedScopeExit(Vec<u64>),
    Finished(i64),
}

struct WasmTask {
    frames: Vec<WasmFrame>,
    saved_stack: Vec<Val>,
    state: WasmTaskState,
    join_waiter: Option<u64>,
}

struct WasmChan {
    capacity: usize,
    queue: VecDeque<i64>,
    send_waiters: VecDeque<u64>,
    recv_waiters: VecDeque<u64>,
}

struct WasmScope {
    children: Vec<u64>,
}

enum WasmReplayState {
    Live,
    Record {
        backend_id: u8,
        program_sha3_256: [u8; 32],
        events: Vec<TraceCapEvent>,
        step: u64,
    },
    Replay {
        trace: VktrTrace,
        cursor: usize,
        stop_at_step: Option<u64>,
        step: u64,
        last_event: Option<String>,
    },
}

enum ConcStep {
    AdvancePc,
    Yielded,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum WasmMapKey {
    Signed(i64),
    Unsigned(u64),
    Bytes(Vec<u8>),
}

struct VmState {
    module: Module,
    mem: Vec<u8>,
    stack: Vec<Val>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    vfs_files: BTreeMap<String, Vec<u8>>,
    vfs_dirs: HashSet<String>,
    open_fds: BTreeMap<u32, OpenFd>,
    next_fd: u32,
    call_stack: Vec<u32>,
    frame_pool: Vec<Vec<Val>>,
    label_pool: Vec<Vec<Label>>,
    steps: u64,
    exited: Option<i32>,
    policy: WasmExecPolicy,
    linked: Vec<(String, Box<VmState>)>,
    tasks: BTreeMap<u64, WasmTask>,
    active_frames: Vec<WasmFrame>,
    ready: VecDeque<u64>,
    current_task: u64,
    quanta_left: u64,
    next_task_id: u64,
    next_scope_id: u64,
    next_chan_id: i64,
    next_map_id: i64,
    next_set_id: i64,
    scopes: BTreeMap<u64, WasmScope>,
    channels: BTreeMap<i64, WasmChan>,
    maps: BTreeMap<i64, (i64, BTreeMap<WasmMapKey, i64>)>,
    sets: BTreeMap<i64, (i64, BTreeSet<WasmMapKey>)>,
    replay: WasmReplayState,
    paused_at_step: Option<u64>,
}

impl VmState {
    fn new(module: Module, policy: WasmExecPolicy) -> Result<Self, String> {
        Self::new_with_mode(module, policy, WasmExecMode::Live)
    }

    fn new_with_mode(
        module: Module,
        policy: WasmExecPolicy,
        mode: WasmExecMode,
    ) -> Result<Self, String> {
        if module.mem_initial > policy.max_pages {
            return Err(format!(
                "WASM memory exceeds max_pages limit ({} > {})",
                module.mem_initial, policy.max_pages
            ));
        }
        let mut mem = vec![0u8; module.mem_initial as usize * PAGE_SIZE];
        for (off, data) in &module.data_segments {
            let end = off
                .checked_add(data.len())
                .ok_or_else(|| "data segment overflow".to_string())?;
            if end > mem.len() {
                return Err("data segment out of bounds of initial memory".to_string());
            }
            mem[*off..end].copy_from_slice(data);
        }
        let mut tasks = BTreeMap::new();
        tasks.insert(
            0,
            WasmTask {
                frames: Vec::new(),
                saved_stack: Vec::new(),
                state: WasmTaskState::Runnable,
                join_waiter: None,
            },
        );
        let replay = match mode {
            WasmExecMode::Live => WasmReplayState::Live,
            WasmExecMode::Record {
                backend_id,
                program_sha3_256,
            } => WasmReplayState::Record {
                backend_id,
                program_sha3_256,
                events: Vec::new(),
                step: 0,
            },
            WasmExecMode::Replay {
                trace,
                stop_at_step,
            } => WasmReplayState::Replay {
                trace,
                cursor: 0,
                stop_at_step,
                step: 0,
                last_event: None,
            },
        };
        Ok(Self {
            module,
            mem,
            stack: Vec::with_capacity(256),
            stdout: Vec::new(),
            stderr: Vec::new(),
            vfs_files: BTreeMap::new(),
            vfs_dirs: HashSet::new(),
            open_fds: BTreeMap::new(),
            next_fd: 4,
            call_stack: Vec::new(),
            frame_pool: Vec::with_capacity(16),
            label_pool: Vec::with_capacity(16),
            steps: 0,
            exited: None,
            policy,
            linked: Vec::new(),
            tasks,
            active_frames: Vec::new(),
            ready: VecDeque::new(),
            current_task: 0,
            quanta_left: SCHED_QUANTA,
            next_task_id: 1,
            next_scope_id: 1,
            next_chan_id: 1,
            next_map_id: 1,
            next_set_id: 1,
            scopes: BTreeMap::new(),
            channels: BTreeMap::new(),
            maps: BTreeMap::new(),
            sets: BTreeMap::new(),
            replay,
            paused_at_step: None,
        })
    }

    #[inline(always)]
    fn read_u32(&self, addr: usize) -> Result<u32, String> {
        let bytes = self
            .mem
            .get(addr..addr + 4)
            .ok_or_else(|| format!("memory OOB u32 read at 0x{addr:x}"))?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4B")))
    }

    #[inline(always)]
    fn read_u64(&self, addr: usize) -> Result<u64, String> {
        let bytes = self
            .mem
            .get(addr..addr + 8)
            .ok_or_else(|| format!("memory OOB u64 read at 0x{addr:x}"))?;
        Ok(u64::from_le_bytes(bytes.try_into().expect("8B")))
    }

    #[inline(always)]
    fn write_u32(&mut self, addr: usize, v: u32) -> Result<(), String> {
        let slot = self
            .mem
            .get_mut(addr..addr + 4)
            .ok_or_else(|| format!("memory OOB u32 write at 0x{addr:x}"))?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    #[inline(always)]
    fn write_u64(&mut self, addr: usize, v: u64) -> Result<(), String> {
        let slot = self
            .mem
            .get_mut(addr..addr + 8)
            .ok_or_else(|| format!("memory OOB u64 write at 0x{addr:x}"))?;
        slot.copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    fn push_defined_frame(
        &mut self,
        tid: u64,
        fn_idx: u32,
        stack_drain_base: Option<usize>,
    ) -> Result<(), String> {
        let imp_len = self.module.imports.len() as u32;
        let def_idx = (fn_idx - imp_len) as usize;
        if def_idx >= self.module.defined_fns.len() {
            return Err(format!("call function index {fn_idx} out of range"));
        }
        let tidx = self.module.defined_fns[def_idx].type_idx as usize;
        let pcount = self.module.types[tidx].params.len();
        let rcount = self.module.types[tidx].results.len();
        let base = if let Some(b) = stack_drain_base {
            b
        } else {
            if self.stack.len() < pcount {
                return Err("stack underflow at call".to_string());
            }
            self.stack.len() - pcount
        };
        let mut locals = self
            .frame_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(16));
        locals.clear();
        locals.extend(self.stack.drain(base..));
        for &vt in &self.module.defined_fns[def_idx].extra_locals {
            locals.push(Val::zero(vt));
        }

        let code_len = self.module.defined_fns[def_idx].code.len();
        self.call_stack.push(fn_idx);
        let mut labels = self
            .label_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(8));
        labels.clear();
        labels.push(Label {
            kind: LabelKind::Fn,
            start_pc: 0,
            end_pc: code_len.saturating_sub(1),
            stack_height: base,
            arity: rcount,
        });
        let frames = if tid == self.current_task {
            &mut self.active_frames
        } else {
            &mut self.tasks.get_mut(&tid).ok_or("missing wasm task")?.frames
        };
        if frames.len() >= MAX_CALL_DEPTH {
            return Err("WASM call stack overflow".to_string());
        }
        frames.push(WasmFrame {
            fn_idx,
            def_idx,
            code_len,
            pc: 0,
            locals,
            labels,
        });
        Ok(())
    }

    fn record_or_replay_event<F>(&mut self, build_live: F) -> Result<(), String>
    where
        F: FnOnce(u64, u64) -> Result<TraceCapEvent, String>,
    {
        let tid = self.current_task;
        match &mut self.replay {
            WasmReplayState::Live => {
                let _ = build_live(0, tid)?;
            }
            WasmReplayState::Record { events, step, .. } => {
                *step += 1;
                let s = *step;
                let ev = build_live(s, tid)?;
                events.push(ev);
            }
            WasmReplayState::Replay {
                trace,
                cursor,
                stop_at_step,
                step,
                last_event,
            } => {
                let ev = trace
                    .events
                    .get(*cursor)
                    .cloned()
                    .ok_or_else(|| "E_REPLAY02_TRACE_CORRUPT: trace ended early".to_string())?;
                *cursor += 1;
                *step += 1;
                *last_event = Some(format!("{ev:?}"));
                if stop_at_step.is_some_and(|lim| *step >= lim) {
                    self.paused_at_step = Some(*step);
                }
            }
        }
        Ok(())
    }

    fn switch_task(&mut self, from_tid: u64, reason: u8) -> Result<(), String> {
        let Some(next_tid) = self.ready.pop_front() else {
            let msg = "E_CONC03_DEADLOCK: all runnable tasks blocked on channel or join\n";
            self.stderr = msg.as_bytes().to_vec();
            self.exited = Some(101);
            if let WasmReplayState::Record { events, step, .. } = &mut self.replay {
                *step += 1;
                events.push(TraceCapEvent::Trap {
                    step: *step,
                    task_id: from_tid,
                    code: "E_CONC03_DEADLOCK".to_string(),
                    message: msg.trim().to_string(),
                });
            }
            return Ok(());
        };
        if next_tid != from_tid {
            let cur_stack = std::mem::take(&mut self.stack);
            let cur_frames = std::mem::take(&mut self.active_frames);
            if let Some(ft) = self.tasks.get_mut(&from_tid) {
                ft.saved_stack = cur_stack;
                ft.frames = cur_frames;
            }
            if let Some(nt) = self.tasks.get_mut(&next_tid) {
                self.stack = std::mem::take(&mut nt.saved_stack);
                self.active_frames = std::mem::take(&mut nt.frames);
            }
            self.current_task = next_tid;
            self.quanta_left = SCHED_QUANTA;
            self.record_or_replay_event(|step, _| {
                Ok(TraceCapEvent::SchedSwitch {
                    step,
                    from_task: from_tid,
                    to_task: next_tid,
                    reason,
                })
            })?;
        } else {
            self.quanta_left = SCHED_QUANTA;
        }
        Ok(())
    }

    fn advance_scope_exit(&mut self, waiter_id: u64) {
        let remaining = match self.tasks.get(&waiter_id).map(|t| &t.state) {
            Some(WasmTaskState::BlockedScopeExit(rem)) => rem.clone(),
            _ => return,
        };
        for (idx, &cid) in remaining.iter().enumerate() {
            let done = matches!(
                self.tasks.get(&cid).map(|t| &t.state),
                Some(WasmTaskState::Finished(_)) | None
            );
            if !done {
                if let Some(child) = self.tasks.get_mut(&cid) {
                    child.join_waiter = Some(waiter_id);
                }
                if let Some(w) = self.tasks.get_mut(&waiter_id) {
                    w.state = WasmTaskState::BlockedScopeExit(remaining[idx..].to_vec());
                }
                return;
            }
        }
        if let Some(w) = self.tasks.get_mut(&waiter_id) {
            w.state = WasmTaskState::Runnable;
        }
        self.ready.push_back(waiter_id);
    }

    fn finish_active_frame(&mut self, caller_depth_base: usize) -> Result<bool, String> {
        let tid = self.current_task;
        let finished = self.active_frames.pop().ok_or("empty frame stack")?;
        self.call_stack.pop();
        if self.frame_pool.len() < 64 {
            self.frame_pool.push(finished.locals);
        }
        if self.label_pool.len() < 64 {
            self.label_pool.push(finished.labels);
        }
        let rem_len = self.active_frames.len();
        if rem_len <= caller_depth_base {
            if tid == 0 || rem_len > 0 {
                return Ok(true);
            }
            let tidx = self.module.defined_fns[finished.def_idx].type_idx as usize;
            let rcount = self.module.types[tidx].results.len();
            let res_word = if rcount > 0 && !self.stack.is_empty() {
                match self.pop()? {
                    Val::I64(v) => v,
                    Val::I32(v) => i64::from(v),
                    Val::F64(f) => f.to_bits() as i64,
                    Val::F32(f) => i64::from(f.to_bits()),
                }
            } else {
                0
            };
            let waiter = {
                let task = self.tasks.get_mut(&tid).expect("task");
                task.state = WasmTaskState::Finished(res_word);
                task.join_waiter.take()
            };
            if let Some(w_id) = waiter {
                match self.tasks.get(&w_id).map(|w| w.state.clone()) {
                    Some(WasmTaskState::BlockedJoin) => {
                        if let Some(w) = self.tasks.get_mut(&w_id) {
                            w.state = WasmTaskState::Runnable;
                        }
                        self.ready.push_back(w_id);
                    }
                    Some(WasmTaskState::BlockedScopeExit(_)) => {
                        self.advance_scope_exit(w_id);
                    }
                    _ => {}
                }
            }
            self.switch_task(tid, SCHED_REASON_JOIN)?;
        }
        Ok(false)
    }

    fn call_func(&mut self, fn_idx: u32, depth: usize) -> Result<(), String> {
        if self.exited.is_some() || self.paused_at_step.is_some() {
            return Ok(());
        }
        if depth > MAX_CALL_DEPTH {
            return Err("WASM call stack overflow".to_string());
        }
        let imp_len = self.module.imports.len() as u32;
        if fn_idx < imp_len {
            let mod_name = self.module.imports[fn_idx as usize].module.as_str();
            if mod_name == "wasi_snapshot_preview1" {
                return self.call_wasi_import(fn_idx as usize);
            } else if mod_name == "vyak_conc" {
                let _ = self.call_conc_import(fn_idx as usize)?;
                return Ok(());
            } else if mod_name == "vyak_std" {
                return self.call_std_import(fn_idx as usize, depth);
            } else if mod_name == "vyak_http" {
                return self.call_http_import(fn_idx as usize, depth);
            } else {
                return self.call_linked_component(fn_idx as usize, depth);
            }
        }
        let tid = self.current_task;
        let caller_depth_base = self.active_frames.len();
        self.push_defined_frame(tid, fn_idx, None)?;

        while self.exited.is_none() && self.paused_at_step.is_none() {
            if self.exec_one_step(caller_depth_base, depth)? {
                break;
            }
        }
        Ok(())
    }

    fn exec_one_step(&mut self, caller_depth_base: usize, depth: usize) -> Result<bool, String> {
        let tid = self.current_task;
        let (fn_idx, def_idx, code_len, mut pc) = {
            let f = self.active_frames.last().ok_or("no active frame")?;
            (f.fn_idx, f.def_idx, f.code_len, f.pc)
        };
        let instr = loop {
            if pc >= code_len {
                self.active_frames.last_mut().unwrap().pc = pc;
                return self.finish_active_frame(caller_depth_base);
            }
            self.steps += 1;
            if self.steps > self.policy.max_steps {
                self.active_frames.last_mut().unwrap().pc = pc;
                return Err(format!(
                    "E_FUEL_EXCEEDED: WASM execution step limit ({}) exceeded in fn {} (def {}) at pc {}",
                    self.policy.max_steps, fn_idx, def_idx, pc
                ));
            }
            let cur = self.module.defined_fns[def_idx].code[pc];
            match cur {
                Instr::Nop => pc += 1,
                Instr::Drop => {
                    self.pop()?;
                    pc += 1;
                }
                Instr::LocalGet(idx) => {
                    let v = self.active_frames.last().unwrap().locals[idx as usize];
                    self.stack.push(v);
                    pc += 1;
                }
                Instr::LocalSet(idx) => {
                    let v = self.pop()?;
                    self.active_frames.last_mut().unwrap().locals[idx as usize] = v;
                    pc += 1;
                }
                Instr::LocalTee(idx) => {
                    let v = *self.stack.last().ok_or("stack underflow at local.tee")?;
                    self.active_frames.last_mut().unwrap().locals[idx as usize] = v;
                    pc += 1;
                }
                Instr::GlobalGet(idx) => {
                    self.stack.push(self.module.globals[idx as usize]);
                    pc += 1;
                }
                Instr::GlobalSet(idx) => {
                    let v = self.pop()?;
                    self.module.globals[idx as usize] = v;
                    pc += 1;
                }
                Instr::Unreachable
                | Instr::Block { .. }
                | Instr::Loop { .. }
                | Instr::If { .. }
                | Instr::Else { .. }
                | Instr::End
                | Instr::Br(_)
                | Instr::BrIf(_)
                | Instr::BrTable { .. }
                | Instr::Return
                | Instr::Call(_)
                | Instr::CallIndirect { .. }
                | Instr::Select => {
                    self.active_frames.last_mut().unwrap().pc = pc;
                    break cur;
                }
                other => {
                    pc = self.exec_nonctrl_instr(fn_idx, def_idx, pc, other)?;
                }
            }
        };
        match instr {
            Instr::Unreachable => return Err("WASM trap: unreachable executed".to_string()),
            Instr::Block { arity, end_pc } => {
                let sh = self.stack.len();
                let f = self.active_frames.last_mut().unwrap();
                f.labels.push(Label {
                    kind: LabelKind::Block,
                    start_pc: pc,
                    end_pc,
                    stack_height: sh,
                    arity,
                });
                f.pc += 1;
            }
            Instr::Loop { end_pc } => {
                let sh = self.stack.len();
                let f = self.active_frames.last_mut().unwrap();
                f.labels.push(Label {
                    kind: LabelKind::Loop,
                    start_pc: pc,
                    end_pc,
                    stack_height: sh,
                    arity: 0,
                });
                f.pc += 1;
            }
            Instr::If {
                arity,
                else_pc,
                end_pc,
            } => {
                let cond = self.pop()?.as_i32()?;
                let sh = self.stack.len();
                let f = self.active_frames.last_mut().unwrap();
                if cond != 0 {
                    f.labels.push(Label {
                        kind: LabelKind::Block,
                        start_pc: pc,
                        end_pc,
                        stack_height: sh,
                        arity,
                    });
                    f.pc += 1;
                } else if let Some(epc) = else_pc {
                    f.labels.push(Label {
                        kind: LabelKind::Block,
                        start_pc: epc,
                        end_pc,
                        stack_height: sh,
                        arity,
                    });
                    f.pc = epc + 1;
                } else {
                    f.pc = end_pc + 1;
                }
            }
            Instr::Else { end_pc } => {
                let f = self.active_frames.last_mut().unwrap();
                let _ = f.labels.pop();
                f.pc = end_pc + 1;
            }
            Instr::End => {
                let empty = {
                    let f = self.active_frames.last_mut().unwrap();
                    f.labels.pop();
                    if f.labels.is_empty() {
                        true
                    } else {
                        f.pc += 1;
                        false
                    }
                };
                if empty {
                    return self.finish_active_frame(caller_depth_base);
                }
            }
            Instr::Br(lbl) => {
                let mut labels = std::mem::take(&mut self.active_frames.last_mut().unwrap().labels);
                let next_pc = self.branch_to(lbl, &mut labels)?;
                let empty = labels.is_empty();
                {
                    let f = self.active_frames.last_mut().unwrap();
                    f.labels = labels;
                    f.pc = next_pc;
                }
                if empty {
                    return self.finish_active_frame(caller_depth_base);
                }
            }
            Instr::BrIf(lbl) => {
                let cond = self.pop()?.as_i32()?;
                if cond != 0 {
                    let mut labels =
                        std::mem::take(&mut self.active_frames.last_mut().unwrap().labels);
                    let next_pc = self.branch_to(lbl, &mut labels)?;
                    let empty = labels.is_empty();
                    {
                        let f = self.active_frames.last_mut().unwrap();
                        f.labels = labels;
                        f.pc = next_pc;
                    }
                    if empty {
                        return self.finish_active_frame(caller_depth_base);
                    }
                } else {
                    self.active_frames.last_mut().unwrap().pc += 1;
                }
            }
            Instr::BrTable { tbl_idx, default } => {
                let idx = self.pop()?.as_i32()? as u32 as usize;
                let lbl = self.module.defined_fns[def_idx].br_tables[tbl_idx]
                    .get(idx)
                    .copied()
                    .unwrap_or(default);
                let mut labels = std::mem::take(&mut self.active_frames.last_mut().unwrap().labels);
                let next_pc = self.branch_to(lbl, &mut labels)?;
                let empty = labels.is_empty();
                {
                    let f = self.active_frames.last_mut().unwrap();
                    f.labels = labels;
                    f.pc = next_pc;
                }
                if empty {
                    return self.finish_active_frame(caller_depth_base);
                }
            }
            Instr::Return => {
                let fn_lbl = self.active_frames.last().unwrap().labels[0];
                self.unwind_stack(fn_lbl.stack_height, fn_lbl.arity)?;
                return self.finish_active_frame(caller_depth_base);
            }
            Instr::Call(target) => {
                let imp_len = self.module.imports.len() as u32;
                if target < imp_len {
                    let mod_name = self.module.imports[target as usize].module.clone();
                    if mod_name == "vyak_conc" {
                        match self.call_conc_import(target as usize)? {
                            ConcStep::AdvancePc => {
                                self.active_frames.last_mut().unwrap().pc += 1;
                            }
                            ConcStep::Yielded | ConcStep::Blocked => {}
                        }
                    } else if mod_name == "wasi_snapshot_preview1" {
                        self.call_wasi_import(target as usize)?;
                        self.active_frames.last_mut().unwrap().pc += 1;
                    } else if mod_name == "vyak_std" {
                        self.call_std_import(target as usize, depth + 1)?;
                        self.active_frames.last_mut().unwrap().pc += 1;
                    } else if mod_name == "vyak_http" {
                        self.call_http_import(target as usize, depth + 1)?;
                        self.active_frames.last_mut().unwrap().pc += 1;
                    } else {
                        self.call_linked_component(target as usize, depth + 1)?;
                        self.active_frames.last_mut().unwrap().pc += 1;
                    }
                } else {
                    self.active_frames.last_mut().unwrap().pc += 1;
                    self.push_defined_frame(tid, target, None)?;
                }
            }
            Instr::CallIndirect(exp_tidx) => {
                let elem_idx = self.pop()?.as_i32()? as u32 as usize;
                let target = self
                    .module
                    .table
                    .get(elem_idx)
                    .and_then(|o| *o)
                    .ok_or_else(|| format!("uninitialized indirect table slot {elem_idx}"))?;
                let actual_tidx = self.fn_type_idx(target)?;
                let exp_ft = self
                    .module
                    .types
                    .get(exp_tidx as usize)
                    .ok_or_else(|| format!("missing expected call_indirect type {exp_tidx}"))?;
                let actual_ft =
                    self.module.types.get(actual_tidx as usize).ok_or_else(|| {
                        format!("missing actual call_indirect type {actual_tidx}")
                    })?;
                if actual_ft != exp_ft {
                    return Err(format!(
                        "indirect call type mismatch: expected {exp_ft:?}, got {actual_ft:?}"
                    ));
                }
                let imp_len = self.module.imports.len() as u32;
                if target < imp_len {
                    self.call_func(target, depth + 1)?;
                    self.active_frames.last_mut().unwrap().pc += 1;
                } else {
                    self.active_frames.last_mut().unwrap().pc += 1;
                    self.push_defined_frame(tid, target, None)?;
                }
            }
            Instr::Drop => {
                self.pop()?;
                self.active_frames.last_mut().unwrap().pc += 1;
            }
            Instr::Select => {
                let c = self.pop()?.as_i32()?;
                let v2 = self.pop()?;
                let v1 = self.pop()?;
                self.stack.push(if c != 0 { v1 } else { v2 });
                self.active_frames.last_mut().unwrap().pc += 1;
            }
            _ => unreachable!("non-control instruction handled in fast loop"),
        }
        Ok(false)
    }

    #[inline(always)]
    fn exec_nonctrl_instr(
        &mut self,
        _fn_idx: u32,
        _def_idx: usize,
        mut pc: usize,
        instr: Instr,
    ) -> Result<usize, String> {
        match instr {
            Instr::Load { op, offset } => {
                let base = self.pop()?.as_i32()? as u32 as usize;
                let addr = base
                    .checked_add(offset as usize)
                    .ok_or("memory address overflow")?;
                let val = match op {
                    0x28 => Val::I32(self.read_u32(addr)? as i32),
                    0x29 => Val::I64(self.read_u64(addr)? as i64),
                    0x2a => Val::F32(f32::from_bits(self.read_u32(addr)?)),
                    0x2b => Val::F64(f64::from_bits(self.read_u64(addr)?)),
                    0x2c => {
                        let b = *self.mem.get(addr).ok_or("memory OOB load8_s")?;
                        Val::I32(i32::from(b as i8))
                    }
                    0x2d => {
                        let b = *self.mem.get(addr).ok_or("memory OOB load8_u")?;
                        Val::I32(i32::from(b))
                    }
                    0x2e => {
                        let s = self.mem.get(addr..addr + 2).ok_or("memory OOB load16_s")?;
                        Val::I32(i32::from(i16::from_le_bytes(s.try_into().expect("2B"))))
                    }
                    0x2f => {
                        let s = self.mem.get(addr..addr + 2).ok_or("memory OOB load16_u")?;
                        Val::I32(i32::from(u16::from_le_bytes(s.try_into().expect("2B"))))
                    }
                    0x30 => {
                        let b = *self.mem.get(addr).ok_or("memory OOB i64.load8_s")?;
                        Val::I64(i64::from(b as i8))
                    }
                    0x31 => {
                        let b = *self.mem.get(addr).ok_or("memory OOB i64.load8_u")?;
                        Val::I64(i64::from(b))
                    }
                    _ => return Err(format!("unsupported load op 0x{op:02x}")),
                };
                self.stack.push(val);
                pc += 1;
            }
            Instr::Store { op, offset } => {
                let val = self.pop()?;
                let base = self.pop()?.as_i32()? as u32 as usize;
                let addr = base
                    .checked_add(offset as usize)
                    .ok_or("memory address overflow")?;
                match op {
                    0x36 => self.write_u32(addr, val.as_i32()? as u32)?,
                    0x37 => self.write_u64(addr, val.as_i64()? as u64)?,
                    0x38 => {
                        let Val::F32(f) = val else {
                            return Err("expected f32 for store".into());
                        };
                        self.write_u32(addr, f.to_bits())?;
                    }
                    0x39 => self.write_u64(addr, val.as_f64()?.to_bits())?,
                    0x3a => {
                        let slot = self.mem.get_mut(addr).ok_or("memory OOB store8")?;
                        *slot = val.as_i32()? as u8;
                    }
                    0x3b => {
                        let slot = self
                            .mem
                            .get_mut(addr..addr + 2)
                            .ok_or("memory OOB store16")?;
                        slot.copy_from_slice(&(val.as_i32()? as u16).to_le_bytes());
                    }
                    0x3c => {
                        let slot = self.mem.get_mut(addr).ok_or("memory OOB i64.store8")?;
                        *slot = val.as_i64()? as u8;
                    }
                    0x3d => {
                        let slot = self
                            .mem
                            .get_mut(addr..addr + 2)
                            .ok_or("memory OOB i64.store16")?;
                        slot.copy_from_slice(&(val.as_i64()? as u16).to_le_bytes());
                    }
                    0x3e => self.write_u32(addr, val.as_i64()? as u32)?,
                    _ => return Err(format!("unsupported store op 0x{op:02x}")),
                }
                pc += 1;
            }
            Instr::MemorySize => {
                self.stack
                    .push(Val::I32((self.mem.len() / PAGE_SIZE) as i32));
                pc += 1;
            }
            Instr::MemoryGrow => {
                let delta = self.pop()?.as_i32()? as u32;
                let old_pages = (self.mem.len() / PAGE_SIZE) as u32;
                if let Some(new_pages) = old_pages.checked_add(delta) {
                    if new_pages <= self.policy.max_pages {
                        self.mem.resize(new_pages as usize * PAGE_SIZE, 0);
                        self.stack.push(Val::I32(old_pages as i32));
                    } else {
                        self.stack.push(Val::I32(-1));
                    }
                } else {
                    self.stack.push(Val::I32(-1));
                }
                pc += 1;
            }
            Instr::MemoryFill => {
                let len = self.pop()?.as_i32()? as u32 as usize;
                let val = self.pop()?.as_i32()? as u8;
                let dst = self.pop()?.as_i32()? as u32 as usize;
                let end = dst.checked_add(len).ok_or("memory.fill address overflow")?;
                let slice = self.mem.get_mut(dst..end).ok_or("memory.fill OOB")?;
                slice.fill(val);
                pc += 1;
            }
            Instr::I32Const(v) => {
                self.stack.push(Val::I32(v));
                pc += 1;
            }
            Instr::I64Const(v) => {
                self.stack.push(Val::I64(v));
                pc += 1;
            }
            Instr::F32Const(v) => {
                self.stack.push(Val::F32(v));
                pc += 1;
            }
            Instr::F64Const(v) => {
                self.stack.push(Val::F64(v));
                pc += 1;
            }
            Instr::I32Eqz => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a == 0)));
                pc += 1;
            }
            Instr::I32Eq => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a == b)));
                pc += 1;
            }
            Instr::I32Ne => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a != b)));
                pc += 1;
            }
            Instr::I32LtS => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a < b)));
                pc += 1;
            }
            Instr::I32LtU => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack
                    .push(Val::I32(i32::from((a as u32) < (b as u32))));
                pc += 1;
            }
            Instr::I32GtS => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a > b)));
                pc += 1;
            }
            Instr::I32GtU => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack
                    .push(Val::I32(i32::from((a as u32) > (b as u32))));
                pc += 1;
            }
            Instr::I32LeS => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a <= b)));
                pc += 1;
            }
            Instr::I32GeS => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a >= b)));
                pc += 1;
            }
            Instr::I64Eqz => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a == 0)));
                pc += 1;
            }
            Instr::I64Eq => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a == b)));
                pc += 1;
            }
            Instr::I64Ne => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a != b)));
                pc += 1;
            }
            Instr::I64LtS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a < b)));
                pc += 1;
            }
            Instr::I64LtU => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack
                    .push(Val::I32(i32::from((a as u64) < (b as u64))));
                pc += 1;
            }
            Instr::I64GtS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a > b)));
                pc += 1;
            }
            Instr::I64GtU => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack
                    .push(Val::I32(i32::from((a as u64) > (b as u64))));
                pc += 1;
            }
            Instr::I64LeS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a <= b)));
                pc += 1;
            }
            Instr::I64GeS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a >= b)));
                pc += 1;
            }
            Instr::I32Add => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.wrapping_add(b)));
                pc += 1;
            }
            Instr::I32Sub => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.wrapping_sub(b)));
                pc += 1;
            }
            Instr::I32Mul => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.wrapping_mul(b)));
                pc += 1;
            }
            Instr::I32And => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a & b));
                pc += 1;
            }
            Instr::I32Or => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a | b));
                pc += 1;
            }
            Instr::I64Add => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_add(b)));
                pc += 1;
            }
            Instr::I64Sub => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_sub(b)));
                pc += 1;
            }
            Instr::I64Mul => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_mul(b)));
                pc += 1;
            }
            Instr::I64DivS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                let res = a.checked_div(b).ok_or("i64 div overflow/zero")?;
                self.stack.push(Val::I64(res));
                pc += 1;
            }
            Instr::I64RemS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_rem(b)));
                pc += 1;
            }
            Instr::I64And => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a & b));
                pc += 1;
            }
            Instr::I64Or => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a | b));
                pc += 1;
            }
            Instr::I64Shl => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_shl(b as u32)));
                pc += 1;
            }
            Instr::I64ShrS => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.wrapping_shr(b as u32)));
                pc += 1;
            }
            Instr::I64ShrU => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                self.stack
                    .push(Val::I64(((a as u64).wrapping_shr(b as u32)) as i64));
                pc += 1;
            }
            Instr::I32WrapI64 => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(a as i32));
                pc += 1;
            }
            Instr::SimpleOp(op) => {
                self.exec_simple_op(op)?;
                pc += 1;
            }
            _ => return Err("unexpected control instruction in exec_nonctrl_instr".to_string()),
        }
        Ok(pc)
    }

    fn call_conc_import(&mut self, idx: usize) -> Result<ConcStep, String> {
        let name = self.module.imports[idx].name.clone();
        let tid = self.current_task;
        match name.as_str() {
            "scope_enter" => {
                let sid = self.next_scope_id;
                self.next_scope_id += 1;
                self.scopes.insert(
                    sid,
                    WasmScope {
                        children: Vec::new(),
                    },
                );
                self.stack.push(Val::I64(sid as i64));
                Ok(ConcStep::AdvancePc)
            }
            "scope_exit" => {
                let sid = self
                    .stack
                    .last()
                    .ok_or("stack underflow in scope_exit")?
                    .as_i64()? as u64;
                let children = self
                    .scopes
                    .get(&sid)
                    .map(|s| s.children.clone())
                    .unwrap_or_default();
                let unfinished: Vec<u64> = children
                    .into_iter()
                    .filter(|&cid| {
                        !matches!(
                            self.tasks.get(&cid).map(|t| &t.state),
                            Some(WasmTaskState::Finished(_)) | None
                        )
                    })
                    .collect();
                if unfinished.is_empty() {
                    let _ = self.pop()?;
                    self.scopes.remove(&sid);
                    Ok(ConcStep::AdvancePc)
                } else {
                    let first_child = unfinished[0];
                    if let Some(ch) = self.tasks.get_mut(&first_child) {
                        ch.join_waiter = Some(tid);
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = WasmTaskState::BlockedScopeExit(unfinished);
                    }
                    self.switch_task(tid, SCHED_REASON_JOIN)?;
                    Ok(ConcStep::Blocked)
                }
            }
            "spawn" => {
                let env_ptr = self.pop()?.as_i64()?;
                let table_slot = self.pop()?.as_i64()? as usize;
                let scope_id = self.pop()?.as_i64()? as u64;
                let fn_idx = self
                    .module
                    .table
                    .get(table_slot)
                    .and_then(|o| *o)
                    .ok_or_else(|| format!("missing wasm table slot {table_slot} for spawn"))?;
                let imp_len = self.module.imports.len() as u32;
                let def_idx = (fn_idx - imp_len) as usize;
                let tidx = self.module.defined_fns[def_idx].type_idx as usize;
                let rcount = self.module.types[tidx].results.len();
                let code_len = self.module.defined_fns[def_idx].code.len();
                let mut locals = vec![Val::I64(env_ptr)];
                for &vt in &self.module.defined_fns[def_idx].extra_locals {
                    locals.push(Val::zero(vt));
                }
                let frame = WasmFrame {
                    fn_idx,
                    def_idx,
                    code_len,
                    pc: 0,
                    locals,
                    labels: vec![Label {
                        kind: LabelKind::Fn,
                        start_pc: 0,
                        end_pc: code_len.saturating_sub(1),
                        stack_height: 0,
                        arity: rcount,
                    }],
                };
                let cid = self.next_task_id;
                self.next_task_id += 1;
                self.tasks.insert(
                    cid,
                    WasmTask {
                        frames: vec![frame],
                        saved_stack: Vec::new(),
                        state: WasmTaskState::Runnable,
                        join_waiter: None,
                    },
                );
                self.ready.push_back(cid);
                if let Some(sc) = self.scopes.get_mut(&scope_id) {
                    sc.children.push(cid);
                }
                self.stack.push(Val::I64(cid as i64));
                Ok(ConcStep::AdvancePc)
            }
            "chan_new" => {
                let cap = self.pop()?.as_i64()?;
                if cap <= 0 {
                    return Err("chan capacity must be >= 1".to_string());
                }
                let id = self.next_chan_id;
                self.next_chan_id += 1;
                self.channels.insert(
                    id,
                    WasmChan {
                        capacity: cap as usize,
                        queue: VecDeque::new(),
                        send_waiters: VecDeque::new(),
                        recv_waiters: VecDeque::new(),
                    },
                );
                self.stack.push(Val::I64(id));
                Ok(ConcStep::AdvancePc)
            }
            "chan_send" => {
                let slen = self.stack.len();
                if slen < 2 {
                    return Err("stack underflow in chan_send".to_string());
                }
                let val = self.stack[slen - 1].as_i64()?;
                let ch_id = self.stack[slen - 2].as_i64()?;
                let is_full = self
                    .channels
                    .get(&ch_id)
                    .ok_or_else(|| format!("unknown wasm channel {ch_id}"))?
                    .queue
                    .len()
                    >= self.channels[&ch_id].capacity;
                if !is_full {
                    let _ = self.pop()?;
                    let _ = self.pop()?;
                    let wake_rx = {
                        let ch = self.channels.get_mut(&ch_id).expect("checked");
                        ch.queue.push_back(val);
                        ch.recv_waiters.pop_front()
                    };
                    if let Some(rx_id) = wake_rx {
                        if let Some(rx) = self.tasks.get_mut(&rx_id) {
                            if matches!(rx.state, WasmTaskState::BlockedChanRecv) {
                                rx.state = WasmTaskState::Runnable;
                                self.ready.push_back(rx_id);
                            }
                        }
                    }
                    Ok(ConcStep::AdvancePc)
                } else {
                    if let Some(ch) = self.channels.get_mut(&ch_id) {
                        if !ch.send_waiters.contains(&tid) {
                            ch.send_waiters.push_back(tid);
                        }
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = WasmTaskState::BlockedChanSend;
                    }
                    self.switch_task(tid, SCHED_REASON_CHAN)?;
                    Ok(ConcStep::Blocked)
                }
            }
            "chan_recv" => {
                let ch_id = self
                    .stack
                    .last()
                    .ok_or("stack underflow in chan_recv")?
                    .as_i64()?;
                let popped = {
                    let ch = self
                        .channels
                        .get_mut(&ch_id)
                        .ok_or_else(|| format!("unknown wasm channel {ch_id}"))?;
                    ch.queue.pop_front()
                };
                if let Some(val) = popped {
                    let _ = self.pop()?;
                    let wake_tx = self
                        .channels
                        .get_mut(&ch_id)
                        .and_then(|ch| ch.send_waiters.pop_front());
                    if let Some(tx_id) = wake_tx {
                        if let Some(tx) = self.tasks.get_mut(&tx_id) {
                            if matches!(tx.state, WasmTaskState::BlockedChanSend) {
                                tx.state = WasmTaskState::Runnable;
                                self.ready.push_back(tx_id);
                            }
                        }
                    }
                    self.stack.push(Val::I64(val));
                    Ok(ConcStep::AdvancePc)
                } else {
                    if let Some(ch) = self.channels.get_mut(&ch_id) {
                        if !ch.recv_waiters.contains(&tid) {
                            ch.recv_waiters.push_back(tid);
                        }
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = WasmTaskState::BlockedChanRecv;
                    }
                    self.switch_task(tid, SCHED_REASON_CHAN)?;
                    Ok(ConcStep::Blocked)
                }
            }
            "join" => {
                let target_id = self
                    .stack
                    .last()
                    .ok_or("stack underflow in join")?
                    .as_i64()? as u64;
                let status = self
                    .tasks
                    .get(&target_id)
                    .map(|t| t.state.clone())
                    .ok_or_else(|| format!("unknown wasm task {target_id} in join"))?;
                if let WasmTaskState::Finished(res) = status {
                    let _ = self.pop()?;
                    self.stack.push(Val::I64(res));
                    Ok(ConcStep::AdvancePc)
                } else {
                    if let Some(target) = self.tasks.get_mut(&target_id) {
                        target.join_waiter = Some(tid);
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = WasmTaskState::BlockedJoin;
                    }
                    self.switch_task(tid, SCHED_REASON_JOIN)?;
                    Ok(ConcStep::Blocked)
                }
            }
            "yield_task" => {
                self.active_frames.last_mut().unwrap().pc += 1;
                if !self.ready.is_empty() {
                    self.ready.push_back(tid);
                    self.switch_task(tid, SCHED_REASON_YIELD)?;
                } else {
                    self.quanta_left = SCHED_QUANTA;
                }
                Ok(ConcStep::Yielded)
            }
            "sched_tick" => {
                self.active_frames.last_mut().unwrap().pc += 1;
                if !self.ready.is_empty() {
                    if self.quanta_left > 1 {
                        self.quanta_left -= 1;
                    } else {
                        self.quanta_left = SCHED_QUANTA;
                        self.ready.push_back(tid);
                        self.switch_task(tid, SCHED_REASON_QUANTUM)?;
                    }
                } else {
                    self.quanta_left = SCHED_QUANTA;
                }
                Ok(ConcStep::Yielded)
            }
            other => Err(format!("unknown vyak_conc import `{other}`")),
        }
    }

    fn fn_type_idx(&self, fn_idx: u32) -> Result<u32, String> {
        let imp_len = self.module.imports.len() as u32;
        if fn_idx < imp_len {
            Ok(self.module.imports[fn_idx as usize].type_idx)
        } else {
            self.module
                .defined_fns
                .get((fn_idx - imp_len) as usize)
                .map(|f| f.type_idx)
                .ok_or_else(|| format!("fn_idx {fn_idx} out of range"))
        }
    }

    #[inline(always)]
    fn pop(&mut self) -> Result<Val, String> {
        self.stack
            .pop()
            .ok_or_else(|| "WASM operand stack underflow".to_string())
    }

    fn unwind_stack(&mut self, height: usize, arity: usize) -> Result<(), String> {
        if self.stack.len() < height + arity {
            return Err("stack underflow during branch/return".to_string());
        }
        if arity == 0 {
            self.stack.truncate(height);
            return Ok(());
        }
        if arity == 1 {
            let top = self.stack[self.stack.len() - 1];
            self.stack.truncate(height);
            self.stack.push(top);
            return Ok(());
        }
        let mut results = Vec::with_capacity(arity);
        let tail_start = self.stack.len() - arity;
        results.extend_from_slice(&self.stack[tail_start..]);
        self.stack.truncate(height);
        self.stack.extend_from_slice(&results);
        Ok(())
    }

    fn branch_to(&mut self, lbl: u32, labels: &mut Vec<Label>) -> Result<usize, String> {
        let idx = lbl as usize;
        if idx >= labels.len() {
            return Err(format!("branch label {lbl} out of range"));
        }
        let target_pos = labels.len() - 1 - idx;
        let target = labels[target_pos];
        self.unwind_stack(target.stack_height, target.arity)?;
        match target.kind {
            LabelKind::Loop => {
                labels.truncate(target_pos + 1);
                Ok(target.start_pc + 1)
            }
            LabelKind::Block | LabelKind::Fn => {
                labels.truncate(target_pos);
                Ok(target.end_pc + 1)
            }
        }
    }

    #[inline(always)]
    fn exec_simple_op(&mut self, op: u8) -> Result<(), String> {
        match op {
            // i32 test/cmp
            0x45 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(i32::from(a == 0)));
            }
            0x46..=0x4f => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                let res = match op {
                    0x46 => a == b,
                    0x47 => a != b,
                    0x48 => a < b,
                    0x49 => (a as u32) < (b as u32),
                    0x4a => a > b,
                    0x4b => (a as u32) > (b as u32),
                    0x4c => a <= b,
                    0x4d => (a as u32) <= (b as u32),
                    0x4e => a >= b,
                    _ => (a as u32) >= (b as u32),
                };
                self.stack.push(Val::I32(i32::from(res)));
            }
            // i64 test/cmp
            0x50 => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(i32::from(a == 0)));
            }
            0x51..=0x5a => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                let res = match op {
                    0x51 => a == b,
                    0x52 => a != b,
                    0x53 => a < b,
                    0x54 => (a as u64) < (b as u64),
                    0x55 => a > b,
                    0x56 => (a as u64) > (b as u64),
                    0x57 => a <= b,
                    0x58 => (a as u64) <= (b as u64),
                    0x59 => a >= b,
                    _ => (a as u64) >= (b as u64),
                };
                self.stack.push(Val::I32(i32::from(res)));
            }
            // f64 cmp
            0x61..=0x66 => {
                let b = self.pop()?.as_f64()?;
                let a = self.pop()?.as_f64()?;
                let res = match op {
                    0x61 => a == b,
                    0x62 => a != b,
                    0x63 => a < b,
                    0x64 => a > b,
                    0x65 => a <= b,
                    _ => a >= b,
                };
                self.stack.push(Val::I32(i32::from(res)));
            }
            // i32 unary
            0x67 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.leading_zeros() as i32));
            }
            0x68 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.trailing_zeros() as i32));
            }
            0x69 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I32(a.count_ones() as i32));
            }
            // i32 binary
            0x6a..=0x78 => {
                let b = self.pop()?.as_i32()?;
                let a = self.pop()?.as_i32()?;
                let res = match op {
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    0x6d => a.checked_div(b).ok_or("i32 div overflow/zero")?,
                    0x6e => (a as u32).checked_div(b as u32).ok_or("u32 div by zero")? as i32,
                    0x6f => a.wrapping_rem(b),
                    0x70 => ((a as u32).checked_rem(b as u32).ok_or("u32 rem zero")?) as i32,
                    0x71 => a & b,
                    0x72 => a | b,
                    0x73 => a ^ b,
                    0x74 => a.wrapping_shl(b as u32),
                    0x75 => a.wrapping_shr(b as u32),
                    0x76 => ((a as u32).wrapping_shr(b as u32)) as i32,
                    0x77 => a.rotate_left(b as u32),
                    _ => a.rotate_right(b as u32),
                };
                self.stack.push(Val::I32(res));
            }
            // i64 unary
            0x79 => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.leading_zeros() as i64));
            }
            0x7a => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.trailing_zeros() as i64));
            }
            0x7b => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I64(a.count_ones() as i64));
            }
            // i64 binary
            0x7c..=0x8a => {
                let b = self.pop()?.as_i64()?;
                let a = self.pop()?.as_i64()?;
                let res = match op {
                    0x7c => a.wrapping_add(b),
                    0x7d => a.wrapping_sub(b),
                    0x7e => a.wrapping_mul(b),
                    0x7f => a.checked_div(b).ok_or("i64 div overflow/zero")?,
                    0x80 => (a as u64).checked_div(b as u64).ok_or("u64 div by zero")? as i64,
                    0x81 => a.wrapping_rem(b),
                    0x82 => ((a as u64).checked_rem(b as u64).ok_or("u64 rem zero")?) as i64,
                    0x83 => a & b,
                    0x84 => a | b,
                    0x85 => a ^ b,
                    0x86 => a.wrapping_shl(b as u32),
                    0x87 => a.wrapping_shr(b as u32),
                    0x88 => ((a as u64).wrapping_shr(b as u32)) as i64,
                    0x89 => a.rotate_left(b as u32),
                    _ => a.rotate_right(b as u32),
                };
                self.stack.push(Val::I64(res));
            }
            // f64 unary
            0x99..=0x9f => {
                let a = self.pop()?.as_f64()?;
                let res = match op {
                    0x99 => a.abs(),
                    0x9a => -a,
                    0x9b => a.ceil(),
                    0x9c => a.floor(),
                    0x9d => a.trunc(),
                    0x9e => a.round_ties_even(),
                    _ => a.sqrt(),
                };
                self.stack.push(Val::F64(res));
            }
            // f64 binary
            0xa0..=0xa6 => {
                let b = self.pop()?.as_f64()?;
                let a = self.pop()?.as_f64()?;
                let res = match op {
                    0xa0 => a + b,
                    0xa1 => a - b,
                    0xa2 => a * b,
                    0xa3 => a / b,
                    0xa4 => a.min(b),
                    0xa5 => a.max(b),
                    _ => a.copysign(b),
                };
                self.stack.push(Val::F64(res));
            }
            // conversions & reinterpretations
            0xa7 => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::I32(a as i32));
            }
            0xaa => {
                let a = self.pop()?.as_f64()?;
                self.stack.push(Val::I32(a.trunc() as i32));
            }
            0xab => {
                let a = self.pop()?.as_f64()?;
                self.stack.push(Val::I32(a.trunc() as u32 as i32));
            }
            0xac => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I64(i64::from(a)));
            }
            0xad => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::I64(i64::from(a as u32)));
            }
            0xb0 => {
                let a = self.pop()?.as_f64()?;
                self.stack.push(Val::I64(a.trunc() as i64));
            }
            0xb1 => {
                let a = self.pop()?.as_f64()?;
                self.stack.push(Val::I64(a.trunc() as u64 as i64));
            }
            0xb7 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::F64(f64::from(a)));
            }
            0xb8 => {
                let a = self.pop()?.as_i32()?;
                self.stack.push(Val::F64(f64::from(a as u32)));
            }
            0xb9 => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::F64(a as f64));
            }
            0xba => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::F64((a as u64) as f64));
            }
            0xbd => {
                let a = self.pop()?.as_f64()?;
                self.stack.push(Val::I64(a.to_bits() as i64));
            }
            0xbf => {
                let a = self.pop()?.as_i64()?;
                self.stack.push(Val::F64(f64::from_bits(a as u64)));
            }
            other => return Err(format!("unsupported simple WASM opcode 0x{other:02x}")),
        }
        Ok(())
    }

    fn read_mem_str(&self, ptr: u32, len: u32) -> Result<String, String> {
        let p = ptr as usize;
        let l = len as usize;
        let raw = self
            .mem
            .get(p..p.saturating_add(l))
            .ok_or_else(|| "WASI string OOB".to_string())?;
        Ok(String::from_utf8_lossy(raw).into_owned())
    }

    fn alloc_in_self(&mut self, len: usize, depth: usize) -> Result<u32, String> {
        let Some(&(0x00, realloc_idx)) = self.module.exports.get("cabi_realloc") else {
            return Err("missing `cabi_realloc` export for Canonical ABI memory allocation".into());
        };
        self.stack.push(Val::I32(0));
        self.stack.push(Val::I32(0));
        self.stack.push(Val::I32(1));
        self.stack.push(Val::I32(len as i32));
        self.call_func(realloc_idx, depth + 1)?;
        Ok(self.pop()?.as_i32()? as u32)
    }

    fn read_packed_wasm_bytes(&self, packed: i64) -> Result<Vec<u8>, String> {
        let ptr = ((packed as u64) >> 32) as usize;
        let len = (packed as u32) as usize;
        self.mem
            .get(ptr..ptr.saturating_add(len))
            .map(|s| s.to_vec())
            .ok_or_else(|| "wasm packed string OOB".to_string())
    }

    fn read_packed_wasm_str(&self, packed: i64) -> Result<String, String> {
        let b = self.read_packed_wasm_bytes(packed)?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    fn alloc_wasm_str(&mut self, bytes: &[u8], depth: usize) -> Result<i64, String> {
        let ptr = self.alloc_in_self(bytes.len().max(1), depth)?;
        let start = ptr as usize;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| "wasm str alloc overflow".to_string())?;
        let dst = self
            .mem
            .get_mut(start..end)
            .ok_or_else(|| "wasm str alloc OOB".to_string())?;
        dst.copy_from_slice(bytes);
        Ok((((ptr as u64) << 32) | (bytes.len() as u64)) as i64)
    }

    fn alloc_wasm_vec(&mut self, items: &[i64], depth: usize) -> Result<i64, String> {
        let cap = items.len().max(8);
        let hdr_ptr = self.alloc_in_self(24, depth)?;
        let buf_ptr = self.alloc_in_self(cap * 8, depth)?;
        self.write_u64(hdr_ptr as usize, items.len() as u64)?;
        self.write_u64(hdr_ptr as usize + 8, cap as u64)?;
        self.write_u64(hdr_ptr as usize + 16, buf_ptr as u64)?;
        for (idx, &item) in items.iter().enumerate() {
            self.write_u64(buf_ptr as usize + idx * 8, item as u64)?;
        }
        Ok(i64::from(hdr_ptr))
    }

    fn read_wasm_map_key(&self, key_kind: i64, raw: i64) -> Result<WasmMapKey, String> {
        match key_kind {
            2 => Ok(WasmMapKey::Bytes(self.read_packed_wasm_bytes(raw)?)),
            1 => Ok(WasmMapKey::Unsigned(raw as u64)),
            _ => Ok(WasmMapKey::Signed(raw)),
        }
    }

    fn wasm_key_to_raw(&mut self, key: &WasmMapKey, depth: usize) -> Result<i64, String> {
        match key {
            WasmMapKey::Signed(v) => Ok(*v),
            WasmMapKey::Unsigned(v) => Ok(*v as i64),
            WasmMapKey::Bytes(b) => self.alloc_wasm_str(b, depth),
        }
    }

    fn call_http_import(&mut self, idx: usize, depth: usize) -> Result<(), String> {
        let name = self.module.imports[idx].name.clone();
        if name != "request" {
            return Err(format!("unknown vyak_http import `{name}`"));
        }
        let body_raw = self.pop()?.as_i64()?;
        let headers_raw = self.pop()?.as_i64()?;
        let url_raw = self.pop()?.as_i64()?;
        let method_raw = self.pop()?.as_i64()?;
        let method = self.read_packed_wasm_str(method_raw)?;
        let url = self.read_packed_wasm_str(url_raw)?;
        let headers = self.read_packed_wasm_str(headers_raw)?;
        let body = self.read_packed_wasm_str(body_raw)?;

        if !self.policy.allow_net && !matches!(self.replay, WasmReplayState::Replay { .. }) {
            return Err(
                "E_CAPABILITY_DENIED: unauthorized WASI/host `net` (`vyak_http::request`)".into(),
            );
        }

        let resp_bytes: Vec<u8> = if let WasmReplayState::Replay {
            trace,
            cursor,
            stop_at_step,
            step,
            last_event,
        } = &mut self.replay
        {
            let mut found = None;
            while let Some(ev) = trace.events.get(*cursor) {
                *cursor += 1;
                *step += 1;
                if let TraceCapEvent::CapNet {
                    op: 10, payload, ..
                } = ev
                {
                    *last_event = Some(format!("{ev:?}"));
                    found = Some(payload.clone());
                    break;
                }
            }
            if stop_at_step.is_some_and(|lim| *step >= lim) {
                self.paused_at_step = Some(*step);
            }
            found.ok_or_else(|| {
                "E_REPLAY02_TRACE_CORRUPT: missing CapNet HttpRequest event in Wasm trace"
                    .to_string()
            })?
        } else {
            let resp = vyak_span::net::http_request(&method, &url, &headers, &body);
            let bytes = resp.into_bytes();
            let ev_bytes = bytes.clone();
            self.record_or_replay_event(|step, task_id| {
                Ok(TraceCapEvent::CapNet {
                    step,
                    task_id,
                    op: 10,
                    secret_redacted: false,
                    payload: ev_bytes,
                })
            })?;
            bytes
        };

        let packed = self.alloc_wasm_str(&resp_bytes, depth)?;
        self.stack.push(Val::I64(packed));
        Ok(())
    }

    fn call_std_import(&mut self, idx: usize, depth: usize) -> Result<(), String> {
        let name = self.module.imports[idx].name.clone();
        match name.as_str() {
            "json_parse_raw" => {
                let raw = self.pop()?.as_i64()?;
                let s = self.read_packed_wasm_str(raw)?;
                let out = vyak_span::json::json_parse_result(&s);
                let packed = self.alloc_wasm_str(out.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "json_field_raw" => {
                let k_raw = self.pop()?.as_i64()?;
                let s_raw = self.pop()?.as_i64()?;
                let s = self.read_packed_wasm_str(s_raw)?;
                let k = self.read_packed_wasm_str(k_raw)?;
                let out = vyak_span::json::json_field_result(&s, &k);
                let packed = self.alloc_wasm_str(out.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "json_serialize_map" => {
                let handle = self.pop()?.as_i64()?;
                let pairs: Vec<(WasmMapKey, i64)> = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .1
                    .iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                let mut map = BTreeMap::new();
                for (k, v_raw) in pairs {
                    let k_str = match k {
                        WasmMapKey::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
                        WasmMapKey::Signed(n) => n.to_string(),
                        WasmMapKey::Unsigned(u) => u.to_string(),
                    };
                    let v_str = self.read_packed_wasm_str(v_raw)?;
                    map.insert(k_str, v_str);
                }
                let out = vyak_span::json::json_serialize_str_map(&map);
                let packed = self.alloc_wasm_str(out.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "pqc_sha3_512" => {
                let raw = self.pop()?.as_i64()?;
                let b = self.read_packed_wasm_bytes(raw)?;
                let hex = vyak_span::pqc::sha3_512_hex(&b);
                let packed = self.alloc_wasm_str(hex.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "pqc_hybrid_pk" => {
                let raw = self.pop()?.as_i64()?;
                let seed = self.read_packed_wasm_str(raw)?;
                let mut kp = vyak_span::pqc::hybrid_keygen(&seed);
                let out = format!("{}:{}", kp.pk_ed25519, kp.pk_slh_dsa);
                kp.sk_ed25519.clear();
                kp.sk_slh_dsa.clear();
                let packed = self.alloc_wasm_str(out.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "pqc_hybrid_sk" => {
                let raw = self.pop()?.as_i64()?;
                let seed = self.read_packed_wasm_str(raw)?;
                let mut kp = vyak_span::pqc::hybrid_keygen(&seed);
                let out = format!("{}:{}", kp.sk_ed25519, kp.sk_slh_dsa);
                kp.sk_ed25519.clear();
                kp.sk_slh_dsa.clear();
                let packed = self.alloc_wasm_str(out.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "pqc_hybrid_sign" => {
                let msg_raw = self.pop()?.as_i64()?;
                let sk_raw = self.pop()?.as_i64()?;
                let pair = self.read_packed_wasm_str(sk_raw)?;
                let msg = self.read_packed_wasm_bytes(msg_raw)?;
                let Some((sk_ed, sk_slh)) = pair.split_once(':') else {
                    return Err("pqc_hybrid_sign: invalid secret key pair".into());
                };
                let sig =
                    vyak_span::pqc::hybrid_sign(sk_ed, sk_slh, &msg).map_err(|e| e.to_string())?;
                let packed = self.alloc_wasm_str(sig.as_bytes(), depth)?;
                self.stack.push(Val::I64(packed));
            }
            "pqc_hybrid_verify" => {
                let sig_raw = self.pop()?.as_i64()?;
                let msg_raw = self.pop()?.as_i64()?;
                let pk_raw = self.pop()?.as_i64()?;
                let pair = self.read_packed_wasm_str(pk_raw)?;
                let msg = self.read_packed_wasm_bytes(msg_raw)?;
                let sig = self.read_packed_wasm_str(sig_raw)?;
                let ok = pair.split_once(':').is_some_and(|(pk_ed, pk_slh)| {
                    vyak_span::pqc::hybrid_verify(pk_ed, pk_slh, &msg, &sig)
                });
                self.stack.push(Val::I64(i64::from(ok)));
            }
            "map_new" => {
                let key_kind = self.pop()?.as_i64()?;
                let id = self.next_map_id;
                self.next_map_id += 1;
                self.maps.insert(id, (key_kind, BTreeMap::new()));
                self.stack.push(Val::I64(id));
            }
            "map_insert" => {
                let val_raw = self.pop()?.as_i64()?;
                let key_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, key_raw)?;
                self.maps
                    .get_mut(&handle)
                    .expect("checked")
                    .1
                    .insert(key, val_raw);
            }
            "map_get" => {
                let key_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, key_raw)?;
                let val = *self
                    .maps
                    .get(&handle)
                    .expect("checked")
                    .1
                    .get(&key)
                    .ok_or_else(|| "map_get: key not found".to_string())?;
                self.stack.push(Val::I64(val));
            }
            "map_get_or" => {
                let fb_raw = self.pop()?.as_i64()?;
                let key_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, key_raw)?;
                let val = self
                    .maps
                    .get(&handle)
                    .expect("checked")
                    .1
                    .get(&key)
                    .copied()
                    .unwrap_or(fb_raw);
                self.stack.push(Val::I64(val));
            }
            "map_remove" => {
                let key_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, key_raw)?;
                let removed = self
                    .maps
                    .get_mut(&handle)
                    .expect("checked")
                    .1
                    .remove(&key)
                    .is_some();
                self.stack.push(Val::I64(i64::from(removed)));
            }
            "map_contains" => {
                let key_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, key_raw)?;
                let has = self
                    .maps
                    .get(&handle)
                    .expect("checked")
                    .1
                    .contains_key(&key);
                self.stack.push(Val::I64(i64::from(has)));
            }
            "map_len" => {
                let handle = self.pop()?.as_i64()?;
                let len = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .1
                    .len();
                self.stack.push(Val::I64(len as i64));
            }
            "map_keys" => {
                let handle = self.pop()?.as_i64()?;
                let keys: Vec<WasmMapKey> = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .1
                    .keys()
                    .cloned()
                    .collect();
                let mut raws = Vec::with_capacity(keys.len());
                for k in &keys {
                    raws.push(self.wasm_key_to_raw(k, depth)?);
                }
                let vec_ptr = self.alloc_wasm_vec(&raws, depth)?;
                self.stack.push(Val::I64(vec_ptr));
            }
            "map_values" => {
                let handle = self.pop()?.as_i64()?;
                let vals: Vec<i64> = self
                    .maps
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Map handle {handle}"))?
                    .1
                    .values()
                    .copied()
                    .collect();
                let vec_ptr = self.alloc_wasm_vec(&vals, depth)?;
                self.stack.push(Val::I64(vec_ptr));
            }
            "set_new" => {
                let key_kind = self.pop()?.as_i64()?;
                let id = self.next_set_id;
                self.next_set_id += 1;
                self.sets.insert(id, (key_kind, BTreeSet::new()));
                self.stack.push(Val::I64(id));
            }
            "set_insert" => {
                let item_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .sets
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Set handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, item_raw)?;
                let inserted = self.sets.get_mut(&handle).expect("checked").1.insert(key);
                self.stack.push(Val::I64(i64::from(inserted)));
            }
            "set_remove" => {
                let item_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .sets
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Set handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, item_raw)?;
                let removed = self.sets.get_mut(&handle).expect("checked").1.remove(&key);
                self.stack.push(Val::I64(i64::from(removed)));
            }
            "set_contains" => {
                let item_raw = self.pop()?.as_i64()?;
                let handle = self.pop()?.as_i64()?;
                let key_kind = self
                    .sets
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Set handle {handle}"))?
                    .0;
                let key = self.read_wasm_map_key(key_kind, item_raw)?;
                let has = self.sets.get(&handle).expect("checked").1.contains(&key);
                self.stack.push(Val::I64(i64::from(has)));
            }
            "set_len" => {
                let handle = self.pop()?.as_i64()?;
                let len = self
                    .sets
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Set handle {handle}"))?
                    .1
                    .len();
                self.stack.push(Val::I64(len as i64));
            }
            "set_values" => {
                let handle = self.pop()?.as_i64()?;
                let items: Vec<WasmMapKey> = self
                    .sets
                    .get(&handle)
                    .ok_or_else(|| format!("unknown Wasm Set handle {handle}"))?
                    .1
                    .iter()
                    .cloned()
                    .collect();
                let mut raws = Vec::with_capacity(items.len());
                for k in &items {
                    raws.push(self.wasm_key_to_raw(k, depth)?);
                }
                let vec_ptr = self.alloc_wasm_vec(&raws, depth)?;
                self.stack.push(Val::I64(vec_ptr));
            }
            other => return Err(format!("unknown vyak_std import `{other}`")),
        }
        Ok(())
    }

    fn call_linked_component(&mut self, imp_idx: usize, depth: usize) -> Result<(), String> {
        let imp = self.module.imports[imp_idx].clone();
        let imp_ft = self
            .module
            .types
            .get(imp.type_idx as usize)
            .cloned()
            .ok_or_else(|| format!("missing import type {}", imp.type_idx))?;
        let mut caller_args = Vec::with_capacity(imp_ft.params.len());
        for _ in 0..imp_ft.params.len() {
            caller_args.push(self.pop()?);
        }
        caller_args.reverse();

        let comp_pos = self
            .linked
            .iter()
            .position(|(m, vm)| {
                vm.module.exports.contains_key(&imp.name)
                    && (m == &imp.module
                        || imp.module == "wit"
                        || imp.module.starts_with("wit:")
                        || imp.module == "env")
            })
            .ok_or_else(|| {
                format!(
                    "E_WASM_UNRESOLVED_IMPORT: unresolved component import `{}::{}`",
                    imp.module, imp.name
                )
            })?;

        let mut comp = std::mem::replace(
            &mut self.linked[comp_pos].1,
            Box::new(VmState::new(
                Module {
                    types: vec![],
                    imports: vec![],
                    defined_fns: vec![],
                    table: vec![],
                    mem_initial: 0,
                    globals: vec![],
                    exports: HashMap::new(),
                    data_segments: vec![],
                },
                self.policy.clone(),
            )?),
        );
        comp.policy.max_steps = self.policy.max_steps.saturating_sub(self.steps);
        comp.steps = 0;

        let export_name = if comp.module.exports.contains_key(&imp.name) {
            imp.name.clone()
        } else {
            imp.name.replace('_', "-")
        };
        let res = (|| -> Result<Option<Val>, String> {
            let &(kind, exp_idx) = comp
                .module
                .exports
                .get(&export_name)
                .ok_or_else(|| format!("missing export `{}`", imp.name))?;
            if kind != 0x00 {
                return Err(format!("export `{}` is not a function", imp.name));
            }
            let exp_ft = comp.module.types[comp.fn_type_idx(exp_idx)? as usize].clone();

            // Case 1: direct scalar signature match
            if exp_ft.params.len() == caller_args.len()
                && exp_ft.params == imp_ft.params
                && exp_ft.results.len() <= 1
            {
                for v in &caller_args {
                    comp.stack.push(*v);
                }
                comp.call_func(exp_idx, depth + 1)?;
                let ret = if exp_ft.results.is_empty() {
                    if imp_ft.results.is_empty() {
                        None
                    } else {
                        Some(Val::I64(0))
                    }
                } else {
                    Some(comp.pop()?)
                };
                return Ok(ret);
            }

            // Case 2: WIT Canonical ABI linear-memory lowering/lifting for `str` / `bytes`
            // Caller passes I64 = ((ptr as u64) << 32) | len; foreign export expects (ptr: i32, len: i32, ..., [retptr: i32]).
            let Some(&(0x00, f_realloc)) = comp.module.exports.get("cabi_realloc") else {
                return Err(format!(
                    "foreign component exporting `{}` lacks `cabi_realloc` for Canonical ABI",
                    imp.name
                ));
            };
            let mut fi = 0usize;
            for v in &caller_args {
                if fi >= exp_ft.params.len() {
                    return Err(format!(
                        "Canonical ABI param count mismatch on `{}`",
                        imp.name
                    ));
                }
                match (v, exp_ft.params[fi], exp_ft.params.get(fi + 1).copied()) {
                    (Val::I64(handle), ValType::I32, Some(ValType::I32)) => {
                        let vptr = ((*handle as u64) >> 32) as usize;
                        let vlen = (*handle as u32) as usize;
                        let slice = self
                            .mem
                            .get(vptr..vptr.saturating_add(vlen))
                            .ok_or("Canonical ABI caller buffer OOB")?
                            .to_vec();
                        comp.stack.push(Val::I32(0));
                        comp.stack.push(Val::I32(0));
                        comp.stack.push(Val::I32(1));
                        comp.stack.push(Val::I32(vlen as i32));
                        comp.call_func(f_realloc, depth + 1)?;
                        let fptr = comp.pop()?.as_i32()? as u32 as usize;
                        let dst = comp
                            .mem
                            .get_mut(fptr..fptr.saturating_add(vlen))
                            .ok_or("Canonical ABI foreign cabi_realloc OOB")?;
                        dst.copy_from_slice(&slice);
                        comp.stack.push(Val::I32(fptr as i32));
                        comp.stack.push(Val::I32(vlen as i32));
                        fi += 2;
                    }
                    (scalar, _, _) => {
                        comp.stack.push(*scalar);
                        fi += 1;
                    }
                }
            }

            let uses_retptr = exp_ft.results.is_empty()
                && fi < exp_ft.params.len()
                && exp_ft.params[fi] == ValType::I32;
            if uses_retptr {
                comp.stack.push(Val::I32(0));
                comp.stack.push(Val::I32(0));
                comp.stack.push(Val::I32(4));
                comp.stack.push(Val::I32(8));
                comp.call_func(f_realloc, depth + 1)?;
                let retptr = comp.pop()?.as_i32()?;
                comp.stack.push(Val::I32(retptr));
                comp.call_func(exp_idx, depth + 1)?;
                let out_ptr = comp.read_u32(retptr as u32 as usize)? as usize;
                let out_len = comp.read_u32((retptr as u32 as usize) + 4)? as usize;
                let out_bytes = comp
                    .mem
                    .get(out_ptr..out_ptr.saturating_add(out_len))
                    .ok_or("Canonical ABI returned buffer OOB in foreign component")?
                    .to_vec();
                let vout_ptr = self.alloc_in_self(out_len, depth + 1)? as usize;
                let vdst = self
                    .mem
                    .get_mut(vout_ptr..vout_ptr.saturating_add(out_len))
                    .ok_or("Canonical ABI host allocation OOB")?;
                vdst.copy_from_slice(&out_bytes);
                if let Some(&(0x00, post_idx)) =
                    comp.module.exports.get(&format!("cabi_post_{}", imp.name))
                {
                    comp.stack.push(Val::I32(out_ptr as i32));
                    let _ = comp.call_func(post_idx, depth + 1);
                }
                Ok(Some(Val::I64(
                    (((vout_ptr as u64) << 32) | (out_len as u64)) as i64,
                )))
            } else {
                comp.call_func(exp_idx, depth + 1)?;
                if exp_ft.results.is_empty() {
                    Ok(if imp_ft.results.is_empty() {
                        None
                    } else {
                        Some(Val::I64(0))
                    })
                } else {
                    Ok(Some(comp.pop()?))
                }
            }
        })();

        self.steps = self.steps.saturating_add(comp.steps);
        comp.steps = 0;
        self.linked[comp_pos].1 = comp;

        if let Some(val) = res? {
            self.stack.push(val);
        }
        Ok(())
    }

    fn call_wasi_import(&mut self, idx: usize) -> Result<(), String> {
        let imp = &self.module.imports[idx];
        if imp.module != "wasi_snapshot_preview1" {
            return Err(format!("unknown WASI module `{}`", imp.module));
        }
        match imp.name.as_str() {
            "fd_write" => {
                let nwritten_ptr = self.pop()?.as_i32()? as u32 as usize;
                let iovs_len = self.pop()?.as_i32()? as u32 as usize;
                let iovs_ptr = self.pop()?.as_i32()? as u32 as usize;
                let fd = self.pop()?.as_i32()? as u32;
                if fd == 1 && !self.policy.allow_io {
                    return Err("E_CAPABILITY_DENIED: unauthorized WASI `io` (`fd_write`)".into());
                }
                if fd > 2 && !self.policy.allow_fs {
                    return Err("E_CAPABILITY_DENIED: unauthorized WASI `fs` (`fd_write`)".into());
                }
                let mut total = 0u32;
                let mut buf = Vec::new();
                for i in 0..iovs_len {
                    let p = self.read_u32(iovs_ptr + i * 8)? as usize;
                    let l = self.read_u32(iovs_ptr + i * 8 + 4)? as usize;
                    let slice = self.mem.get(p..p + l).ok_or("WASI iov OOB")?;
                    buf.extend_from_slice(slice);
                    total += l as u32;
                }
                match fd {
                    1 => {
                        self.stdout.extend_from_slice(&buf);
                        self.record_or_replay_event(|step, task_id| {
                            let (red, pl) = redact_secret_bytes(false, &buf);
                            Ok(TraceCapEvent::CapIo {
                                step,
                                task_id,
                                op: 1,
                                secret_redacted: red,
                                payload: pl,
                            })
                        })?;
                    }
                    2 => self.stderr.extend_from_slice(&buf),
                    other => {
                        if let Some(ofd) = self.open_fds.get_mut(&other) {
                            let path = ofd.path.clone();
                            let file = self.vfs_files.entry(path.clone()).or_default();
                            if ofd.append {
                                file.extend_from_slice(&buf);
                                ofd.cursor = file.len();
                            } else {
                                if ofd.cursor + buf.len() > file.len() {
                                    file.resize(ofd.cursor + buf.len(), 0);
                                }
                                file[ofd.cursor..ofd.cursor + buf.len()].copy_from_slice(&buf);
                                ofd.cursor += buf.len();
                            }
                            self.record_or_replay_event(|step, task_id| {
                                Ok(TraceCapEvent::CapFs {
                                    step,
                                    task_id,
                                    op: 1,
                                    path,
                                    ok: true,
                                    payload: Vec::new(),
                                })
                            })?;
                        } else {
                            self.stack.push(Val::I32(8)); // EBADF
                            return Ok(());
                        }
                    }
                }
                self.write_u32(nwritten_ptr, total)?;
                self.stack.push(Val::I32(0));
            }
            "proc_exit" => {
                let code = self.pop()?.as_i32()?;
                if code != 0 && self.stderr.is_empty() {
                    self.stderr =
                        format!("wasm proc_exit({code}) call_stack={:?}\n", self.call_stack)
                            .into_bytes();
                }
                self.exited = Some(code);
            }
            "path_open" => {
                if !self.policy.allow_fs {
                    return Err("E_CAPABILITY_DENIED: unauthorized WASI `fs` (`path_open`)".into());
                }
                let opened_fd_ptr = self.pop()?.as_i32()? as u32 as usize;
                let fdflags = self.pop()?.as_i32()? as u32;
                let _rights_inh = self.pop()?.as_i64()?;
                let _rights_base = self.pop()?.as_i64()?;
                let oflags = self.pop()?.as_i32()? as u32;
                let path_len = self.pop()?.as_i32()? as u32;
                let path_ptr = self.pop()?.as_i32()? as u32;
                let _dirflags = self.pop()?.as_i32()?;
                let _dirfd = self.pop()?.as_i32()?;
                let path = self.read_mem_str(path_ptr, path_len)?;
                let creat = (oflags & 0x01) != 0;
                let trunc = (oflags & 0x08) != 0;
                let append = (fdflags & 0x01) != 0;
                if !self.vfs_files.contains_key(&path) {
                    if creat {
                        self.vfs_files.insert(path.clone(), Vec::new());
                    } else {
                        self.stack.push(Val::I32(44)); // ENOENT
                        return Ok(());
                    }
                } else if trunc {
                    if let Some(f) = self.vfs_files.get_mut(&path) {
                        f.clear();
                    }
                }
                let fd = self.next_fd;
                self.next_fd += 1;
                self.open_fds.insert(
                    fd,
                    OpenFd {
                        path,
                        cursor: 0,
                        append,
                    },
                );
                self.write_u32(opened_fd_ptr, fd)?;
                self.stack.push(Val::I32(0));
            }
            "fd_read" => {
                if !self.policy.allow_fs {
                    return Err("E_CAPABILITY_DENIED: unauthorized WASI `fs` (`fd_read`)".into());
                }
                let nread_ptr = self.pop()?.as_i32()? as u32 as usize;
                let iovs_len = self.pop()?.as_i32()? as u32 as usize;
                let iovs_ptr = self.pop()?.as_i32()? as u32 as usize;
                let fd = self.pop()?.as_i32()? as u32;
                let Some(ofd_path) = self.open_fds.get(&fd).map(|o| (o.path.clone(), o.cursor))
                else {
                    self.stack.push(Val::I32(8));
                    return Ok(());
                };
                let (path, mut cursor) = ofd_path;
                let mut iovs = Vec::with_capacity(iovs_len);
                for i in 0..iovs_len {
                    let p = self.read_u32(iovs_ptr + i * 8)? as usize;
                    let l = self.read_u32(iovs_ptr + i * 8 + 4)? as usize;
                    iovs.push((p, l));
                }
                let data = self.vfs_files.get(&path).cloned().unwrap_or_default();
                let mut total = 0u32;
                for (p, l) in iovs {
                    let avail = data.len().saturating_sub(cursor).min(l);
                    let dst = self.mem.get_mut(p..p + avail).ok_or("WASI read iov OOB")?;
                    dst.copy_from_slice(&data[cursor..cursor + avail]);
                    cursor += avail;
                    total += avail as u32;
                }
                if let Some(ofd) = self.open_fds.get_mut(&fd) {
                    ofd.cursor = cursor;
                }
                self.write_u32(nread_ptr, total)?;
                self.stack.push(Val::I32(0));
            }
            "fd_close" => {
                let fd = self.pop()?.as_i32()? as u32;
                self.open_fds.remove(&fd);
                self.stack.push(Val::I32(0));
            }
            "path_unlink_file" => {
                if !self.policy.allow_fs {
                    return Err(
                        "E_CAPABILITY_DENIED: unauthorized WASI `fs` (`path_unlink_file`)".into(),
                    );
                }
                let plen = self.pop()?.as_i32()? as u32;
                let pptr = self.pop()?.as_i32()? as u32;
                let _dirfd = self.pop()?.as_i32()?;
                let path = self.read_mem_str(pptr, plen)?;
                let rc = if self.vfs_files.remove(&path).is_some() {
                    0
                } else {
                    44
                };
                self.stack.push(Val::I32(rc));
            }
            "path_create_directory" => {
                if !self.policy.allow_fs {
                    return Err(
                        "E_CAPABILITY_DENIED: unauthorized WASI `fs` (`path_create_directory`)"
                            .into(),
                    );
                }
                let plen = self.pop()?.as_i32()? as u32;
                let pptr = self.pop()?.as_i32()? as u32;
                let _dirfd = self.pop()?.as_i32()?;
                let path = self.read_mem_str(pptr, plen)?;
                self.vfs_dirs.insert(path);
                self.stack.push(Val::I32(0));
            }
            "clock_time_get" => {
                if !self.policy.allow_clock
                    && !matches!(self.replay, WasmReplayState::Replay { .. })
                {
                    return Err(
                        "E_CAPABILITY_DENIED: unauthorized WASI `clock` (`clock_time_get`)".into(),
                    );
                }
                let time_ptr = self.pop()?.as_i32()? as u32 as usize;
                let _precision = self.pop()?.as_i64()?;
                let _clock_id = self.pop()?.as_i32()?;
                let nanos: u64 = if let WasmReplayState::Replay {
                    trace,
                    cursor,
                    stop_at_step,
                    step,
                    last_event,
                } = &mut self.replay
                {
                    let mut found = None;
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapClock { nanos, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            found = Some(*nanos);
                            break;
                        }
                    }
                    if stop_at_step.is_some_and(|lim| *step >= lim) {
                        self.paused_at_step = Some(*step);
                    }
                    found.ok_or_else(|| {
                        "E_REPLAY02_TRACE_CORRUPT: missing CapClock event in Wasm trace".to_string()
                    })?
                } else {
                    let ns = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    self.record_or_replay_event(|step, task_id| {
                        Ok(TraceCapEvent::CapClock {
                            step,
                            task_id,
                            nanos: ns,
                        })
                    })?;
                    ns
                };
                self.write_u64(time_ptr, nanos)?;
                self.stack.push(Val::I32(0));
            }
            "random_get" => {
                if !self.policy.allow_rng && !matches!(self.replay, WasmReplayState::Replay { .. })
                {
                    return Err(
                        "E_CAPABILITY_DENIED: unauthorized WASI `rng` (`random_get`)".into(),
                    );
                }
                let buf_len = self.pop()?.as_i32()? as u32 as usize;
                let buf_ptr = self.pop()?.as_i32()? as u32 as usize;
                if let WasmReplayState::Replay {
                    trace,
                    cursor,
                    stop_at_step,
                    step,
                    last_event,
                } = &mut self.replay
                {
                    let mut found = None;
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapRng { bytes, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            found = Some(bytes.clone());
                            break;
                        }
                    }
                    if stop_at_step.is_some_and(|lim| *step >= lim) {
                        self.paused_at_step = Some(*step);
                    }
                    let rec = found.ok_or_else(|| {
                        "E_REPLAY02_TRACE_CORRUPT: missing CapRng event in Wasm trace".to_string()
                    })?;
                    let slot = self
                        .mem
                        .get_mut(buf_ptr..buf_ptr.saturating_add(buf_len))
                        .ok_or("WASI random_get OOB")?;
                    let n = rec.len().min(slot.len());
                    slot[..n].copy_from_slice(&rec[..n]);
                } else {
                    let mut rand_bytes = vec![0u8; buf_len];
                    let read_ok = std::fs::File::open("/dev/urandom")
                        .and_then(|mut f| f.read_exact(&mut rand_bytes))
                        .is_ok();
                    if !read_ok {
                        let mut h_off = 0usize;
                        while h_off < buf_len {
                            let v = RandomState::new().build_hasher().finish().to_le_bytes();
                            let take = (buf_len - h_off).min(8);
                            rand_bytes[h_off..h_off + take].copy_from_slice(&v[..take]);
                            h_off += take;
                        }
                    }
                    let slot = self
                        .mem
                        .get_mut(buf_ptr..buf_ptr.saturating_add(buf_len))
                        .ok_or("WASI random_get OOB")?;
                    slot.copy_from_slice(&rand_bytes);
                    self.record_or_replay_event(|step, task_id| {
                        Ok(TraceCapEvent::CapRng {
                            step,
                            task_id,
                            bytes: rand_bytes,
                        })
                    })?;
                }
                self.stack.push(Val::I32(0));
            }
            other => return Err(format!("unsupported WASI syscall `{other}`")),
        }
        Ok(())
    }
}

/// Executes an emitted `wasm32-wasip1` binary with default sandbox policy.
pub fn execute_wasm32_wasip1(wasm: &[u8]) -> Result<WasmExecOutput, String> {
    execute_wasm32_with_policy(wasm, &WasmExecPolicy::default(), &[])
}

/// Executes an emitted `wasm32-wasip1` binary with an explicit sandbox policy and linked
/// external `.wasm` components supporting Canonical ABI lifting/lowering.
pub fn execute_wasm32_with_policy(
    wasm: &[u8],
    policy: &WasmExecPolicy,
    components: &[(&str, &[u8])],
) -> Result<WasmExecOutput, String> {
    let out = execute_wasm32_with_mode(wasm, policy, components, WasmExecMode::Live)?;
    Ok(out.output)
}

/// Executes an emitted `wasm32-wasip1` binary with record/replay support (`VKTR` v1).
pub fn execute_wasm32_with_mode(
    wasm: &[u8],
    policy: &WasmExecPolicy,
    components: &[(&str, &[u8])],
    mode: WasmExecMode,
) -> Result<WasmReplayOutcome, String> {
    let module = parse_module(wasm)?;
    let Some(&(0x00, start_idx)) = module.exports.get("_start") else {
        return Err("missing `_start` export in WASI module".to_string());
    };
    let mut vm = VmState::new_with_mode(module, policy.clone(), mode)?;
    for &(name, comp_bytes) in components {
        let comp_mod = parse_module(comp_bytes)?;
        let comp_vm = VmState::new(comp_mod, policy.clone())?;
        vm.linked.push((name.to_string(), Box::new(comp_vm)));
    }
    vm.call_func(start_idx, 0)?;
    let exit_code = vm.exited.unwrap_or(0);
    let stdout = String::from_utf8_lossy(&vm.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&vm.stderr).into_owned();
    let mut active_tasks = Vec::new();
    let mut blocked_tasks = Vec::new();
    for (tid, t) in &vm.tasks {
        match &t.state {
            WasmTaskState::Runnable => active_tasks.push(*tid),
            WasmTaskState::Finished(_) => {}
            _ => blocked_tasks.push(*tid),
        }
    }
    let (trace, steps_executed, last_event) = match vm.replay {
        WasmReplayState::Live => (None, 0, None),
        WasmReplayState::Record {
            backend_id,
            program_sha3_256,
            events,
            step,
        } => (
            Some(VktrTrace {
                flags: 0,
                backend_id,
                program_sha3_256,
                exit_code,
                trap_code: if exit_code == 0 {
                    String::new()
                } else {
                    "E_WASM_TRAP".to_string()
                },
                trap_message: stderr.clone(),
                stdout: vm.stdout,
                events,
            }),
            step,
            None,
        ),
        WasmReplayState::Replay {
            step, last_event, ..
        } => (None, step, last_event),
    };
    Ok(WasmReplayOutcome {
        output: WasmExecOutput {
            exit_code,
            stdout,
            stderr,
        },
        trace,
        stopped_at_step: vm.paused_at_step,
        current_task: vm.current_task,
        active_tasks,
        blocked_tasks,
        last_event,
        steps_executed,
    })
}

#[cfg(test)]
mod adversarial_tests {
    use super::*;
    use crate::wasm32::{emit_wasm32_wasip1, write_sleb, write_uleb};

    fn build_foreign_wit_component_wasm() -> Vec<u8> {
        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        let sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
            out.push(id);
            write_uleb(out, payload.len() as u32);
            out.extend_from_slice(payload);
        };
        let write_str = |out: &mut Vec<u8>, s: &str| {
            write_uleb(out, s.len() as u32);
            out.extend_from_slice(s.as_bytes());
        };

        // Types: 0=(i32,i32,i32,i32)->i32 [cabi_realloc], 1=(i64,i64,i64)->i64 [mul_add], 2=(i32,i32,i32)->() [shout_utf8]
        let mut t = Vec::new();
        write_uleb(&mut t, 3);
        t.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        t.extend_from_slice(&[0x60, 3, 0x7e, 0x7e, 0x7e, 1, 0x7e]);
        t.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 0]);
        sec(&mut wasm, 1, &t);

        // Functions: 0->t0, 1->t1, 2->t2
        sec(&mut wasm, 3, &[3, 0, 1, 2]);
        // Memory: min=1 page
        sec(&mut wasm, 5, &[1, 0, 1]);
        // Global[0]: mut i32 heap_ptr = 4096
        let mut g = vec![1, 0x7f, 0x01, 0x41];
        write_sleb(&mut g, 4096);
        g.push(0x0b);
        sec(&mut wasm, 6, &g);

        // Exports: memory, cabi_realloc, mul_add, shout_utf8
        let mut e = Vec::new();
        write_uleb(&mut e, 4);
        write_str(&mut e, "memory");
        e.extend_from_slice(&[0x02, 0x00]);
        write_str(&mut e, "cabi_realloc");
        e.extend_from_slice(&[0x00, 0x00]);
        write_str(&mut e, "mul_add");
        e.extend_from_slice(&[0x00, 0x01]);
        write_str(&mut e, "shout_utf8");
        e.extend_from_slice(&[0x00, 0x02]);
        sec(&mut wasm, 7, &e);

        // Code bodies
        // fn 0 cabi_realloc(0,1,2,3=size) -> ptr: bump align-8 from global[0]
        let f0 = vec![
            0x01, 0x01, 0x7f, // local 4: ptr
            0x23, 0x00, 0x21, 0x04, // ptr = global.get 0
            0x20, 0x04, 0x20, 0x03, 0x6a, 0x41, 0x07, 0x6a, 0x41, 0x78, 0x71, 0x24,
            0x00, // global[0] = (ptr+sz+7)&~7
            0x20, 0x04, 0x0b,
        ];
        // fn 1 mul_add(a, b, c) -> a*b + c
        let f1 = vec![0x00, 0x20, 0x00, 0x20, 0x01, 0x7e, 0x20, 0x02, 0x7c, 0x0b];
        // fn 2 shout_utf8(in_ptr=0, in_len=1, retptr=2): extra i32 locals [3]=out_ptr, [4]=i, [5]=b
        let f2 = vec![
            0x01, 0x03, 0x7f, 0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x20, 0x01, 0x10, 0x00, 0x21,
            0x03, // out_ptr = cabi_realloc(0,0,1,in_len)
            0x41, 0x00, 0x21, 0x04, // i = 0
            0x02, 0x40, 0x03, 0x40, // block { loop {
            0x20, 0x04, 0x20, 0x01, 0x4d, 0x0d, 0x01, // if i >= in_len br break
            0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, 0x21,
            0x05, // b = load8_u(in_ptr + i)
            0x20, 0x05, 0x41, 0x61,
            0x4d, // b >= 'a' (0x61 -> signed SLEB? wait 0x61 = 97 -> fits 7-bit unsigned? NO, bit6 set -> use 2-byte SLEB!)
            // patch 'a' (0x61) and 'z' (0x7a) below cleanly via push
            0x0b, 0x0b, 0x0b,
        ];
        // Build f2 cleanly with write_sleb for 'a' (97), 'z' (122), 32
        drop(f2);
        let mut f2 = vec![
            0x01, 0x03, 0x7f, 0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x20, 0x01, 0x10, 0x00, 0x21,
            0x03, 0x41, 0x00, 0x21, 0x04, 0x02, 0x40, 0x03, 0x40, 0x20, 0x04, 0x20, 0x01, 0x4f,
            0x0d, 0x01, // u>= br_if break
            0x20, 0x00, 0x20, 0x04, 0x6a, 0x2d, 0x00, 0x00, 0x21,
            0x05, // b = load8_u(in_ptr + i)
            0x20, 0x05, 0x41,
        ];
        write_sleb(&mut f2, 97); // 'a'
        f2.extend_from_slice(&[0x4e, 0x20, 0x05, 0x41]); // i32.ge_s
        write_sleb(&mut f2, 122); // 'z'
        f2.extend_from_slice(&[
            0x4c, 0x71, 0x04, 0x40, 0x20, 0x05, 0x41, 0x20, 0x6b, 0x21, 0x05, 0x0b,
        ]); // i32.le_s, and, if { b = b - 32 }
        f2.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x6a, 0x20, 0x05, 0x3a, 0x00, 0x00]); // store8(out_ptr + i, b)
        f2.extend_from_slice(&[
            0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c, 0x00, 0x0b, 0x0b,
        ]); // i += 1; br loop; end; end
        f2.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0x36, 0x02, 0x00]); // store retptr[0] = out_ptr
        f2.extend_from_slice(&[0x20, 0x02, 0x20, 0x01, 0x36, 0x02, 0x04, 0x0b]); // store retptr[4] = in_len; end

        let mut c = Vec::new();
        write_uleb(&mut c, 3);
        for body in [&f0, &f1, &f2] {
            write_uleb(&mut c, body.len() as u32);
            c.extend_from_slice(body);
        }
        sec(&mut wasm, 10, &c);
        wasm
    }

    fn build_wasi_probe_wasm(import_name: &str, init_pages: u32) -> Vec<u8> {
        let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        let sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
            out.push(id);
            write_uleb(out, payload.len() as u32);
            out.extend_from_slice(payload);
        };
        let write_str = |out: &mut Vec<u8>, s: &str| {
            write_uleb(out, s.len() as u32);
            out.extend_from_slice(s.as_bytes());
        };
        // Type 0 = ()->(), Type 1 = (i32, i64, i32)->i32 [clock_time_get], Type 2 = (i32, i32)->i32 [random_get]
        let t = vec![
            3, 0x60, 0, 0, 0x60, 3, 0x7f, 0x7e, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f,
        ];
        sec(&mut wasm, 1, &t);

        let tidx = if import_name == "clock_time_get" {
            1
        } else {
            2
        };
        let mut imp = Vec::new();
        write_uleb(&mut imp, 1);
        write_str(&mut imp, "wasi_snapshot_preview1");
        write_str(&mut imp, import_name);
        imp.extend_from_slice(&[0x00, tidx]);
        sec(&mut wasm, 2, &imp);

        sec(&mut wasm, 3, &[1, 0]);
        let mut mem = vec![1, 0];
        write_uleb(&mut mem, init_pages);
        sec(&mut wasm, 5, &mem);

        let mut exp = Vec::new();
        write_uleb(&mut exp, 2);
        write_str(&mut exp, "memory");
        exp.extend_from_slice(&[0x02, 0x00]);
        write_str(&mut exp, "_start");
        exp.extend_from_slice(&[0x00, 0x01]);
        sec(&mut wasm, 7, &exp);

        let mut body = vec![0x00];
        if import_name == "clock_time_get" {
            body.extend_from_slice(&[0x41, 0x00, 0x42, 0x00, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b]);
        } else {
            body.extend_from_slice(&[0x41, 0x10, 0x41, 0x08, 0x10, 0x00, 0x1a, 0x0b]);
        }
        let mut code = vec![1];
        write_uleb(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        sec(&mut wasm, 10, &code);
        wasm
    }

    #[test]
    fn real_foreign_wasm_component_canonical_abi_arith_and_utf8_string() {
        let foreign_wasm = build_foreign_wit_component_wasm();
        crate::validate_wasm32_module(&foreign_wasm).expect("valid foreign wasm module");

        let src = r#"
            extern "wit:ext:demo" sutra mul_add(a:karma: i64, b:karma: i64, c:karma: i64) -> i64;
            extern "wit:ext:demo" sutra shout_utf8(text:karma: str) -> str;

            sutra main() -> i64 {
                let n: i64 = mul_add(6:karma, 7:karma, 4:karma);
                let msg: str = shout_utf8("vyak-नमस्ते-🔐":karma);
                println(n:karana);
                println(msg:karana);
                phala 0;
            }
        "#;
        let mir = crate::compile_to_mir("component_interop.vk", src).unwrap();
        let vyak_wasm = emit_wasm32_wasip1(&mir).unwrap();
        crate::validate_wasm32_module(&vyak_wasm).expect("valid vyak wasm module");

        // Unlinked invocation MUST fail loudly with E_WASM_UNRESOLVED_IMPORT (zero silent fallback)
        let unlinked_err = execute_wasm32_wasip1(&vyak_wasm).unwrap_err();
        assert!(
            unlinked_err.contains("E_WASM_UNRESOLVED_IMPORT"),
            "{unlinked_err}"
        );

        // Linked execution via isolated foreign Wasm memory + Canonical ABI cabi_realloc
        let out = execute_wasm32_with_policy(
            &vyak_wasm,
            &WasmExecPolicy::default(),
            &[("wit:ext:demo", &foreign_wasm)],
        )
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "46\nVYAK-नमस्ते-🔐\n");
    }

    #[test]
    fn sandbox_capability_denial_fuel_exhaustion_and_oom_dos() {
        // 1. IO / FS capability denial traps deterministically
        let io_mir = crate::compile_to_mir(
            "cap_io.vk",
            "sutra main() -> unit { println(\"hi\":karana); }",
        )
        .unwrap();
        let io_wasm = emit_wasm32_wasip1(&io_mir).unwrap();
        let io_err = execute_wasm32_with_policy(
            &io_wasm,
            &WasmExecPolicy {
                allow_io: false,
                ..Default::default()
            },
            &[],
        )
        .unwrap_err();
        assert!(io_err.contains("E_CAPABILITY_DENIED"), "{io_err}");

        let fs_mir = crate::compile_to_mir(
            "cap_fs.vk",
            "sutra main() -> unit { write_file(\"a.txt\":karana, \"x\":karana); }",
        )
        .unwrap();
        let fs_wasm = emit_wasm32_wasip1(&fs_mir).unwrap();
        let fs_err = execute_wasm32_with_policy(
            &fs_wasm,
            &WasmExecPolicy {
                allow_fs: false,
                ..Default::default()
            },
            &[],
        )
        .unwrap_err();
        assert!(fs_err.contains("E_CAPABILITY_DENIED"), "{fs_err}");

        // 2. Clock / RNG capability denial traps deterministically
        let clock_wasm = build_wasi_probe_wasm("clock_time_get", 1);
        let clk_err = execute_wasm32_wasip1(&clock_wasm).unwrap_err();
        assert!(clk_err.contains("E_CAPABILITY_DENIED"), "{clk_err}");

        let rng_wasm = build_wasi_probe_wasm("random_get", 1);
        let rng_err = execute_wasm32_wasip1(&rng_wasm).unwrap_err();
        assert!(rng_err.contains("E_CAPABILITY_DENIED"), "{rng_err}");

        // 3. OOM initial memory DoS rejected BEFORE allocation
        let oom_wasm = build_wasi_probe_wasm("random_get", 50_000);
        let oom_err = execute_wasm32_wasip1(&oom_wasm).unwrap_err();
        assert!(oom_err.contains("exceeds max_pages"), "{oom_err}");

        // 4. Infinite loop traps deterministically on fuel exhaustion
        let loop_mir = crate::compile_to_mir(
            "inf.vk",
            "sutra main() -> i64 { let x:karta: i64 = 0; chakra true { x = x + 1; } phala x; }",
        )
        .unwrap();
        let loop_wasm = emit_wasm32_wasip1(&loop_mir).unwrap();
        let fuel_err = execute_wasm32_with_policy(
            &loop_wasm,
            &WasmExecPolicy {
                max_steps: 25_000,
                ..Default::default()
            },
            &[],
        )
        .unwrap_err();
        assert!(fuel_err.contains("E_FUEL_EXCEEDED"), "{fuel_err}");
    }

    #[test]
    fn secret_wasm_heap_buffers_are_wiped_with_memory_fill_before_exit() {
        let src = r#"
            sutra use_secret() -> bool {
                let @secret k: str = pqc_kdf("MY-SUPER-SECRET-CANARY":karana, "ctx":karana);
                let expected: str = pqc_kdf("MY-SUPER-SECRET-CANARY":karana, "ctx":karana);
                phala pqc_ct_eq(k:karana, expected:karana);
            }
            @cap(io)
            sutra main() -> unit {
                let ok: bool = use_secret();
                println(ok:karana);
            }
        "#;
        let mir = crate::compile_to_mir("zeroize.vk", src).unwrap();
        let wasm = emit_wasm32_wasip1(&mir).unwrap();
        // Verify emitted code contains bulk-memory `memory.fill` (0xfc 0x0b 0x00)
        assert!(
            wasm.windows(3).any(|w| w == [0xfc, 0x0b, 0x00]),
            "emitted wasm must contain memory.fill opcode for @secret zeroization"
        );

        let module = parse_module(&wasm).unwrap();
        assert!(
            module
                .defined_fns
                .iter()
                .any(|f| f.code.iter().any(|ins| matches!(ins, Instr::MemoryFill))),
            "decoded Wasm instructions must include Instr::MemoryFill"
        );
        let &(_, start_idx) = module.exports.get("_start").unwrap();
        let heap_base = module.globals[1].as_i32().unwrap() as usize;
        let mut vm = VmState::new(module, WasmExecPolicy::default()).unwrap();
        vm.call_func(start_idx, 0).unwrap();
        assert_eq!(String::from_utf8_lossy(&vm.stdout), "true\n");

        // Compute the exact 64-char lowercase hex derived by `pqc_kdf("MY-SUPER-SECRET-CANARY", "ctx")`
        let expected_hex = {
            let unsec_mir = crate::compile_to_mir(
                "pub.vk",
                "sutra main() -> unit { println(pqc_kdf(\"MY-SUPER-SECRET-CANARY\":karana, \"ctx\":karana)); }",
            )
            .unwrap();
            let pub_wasm = emit_wasm32_wasip1(&unsec_mir).unwrap();
            execute_wasm32_wasip1(&pub_wasm)
                .unwrap()
                .stdout
                .trim()
                .to_string()
        };
        assert_eq!(expected_hex.len(), 64);

        // In the public baseline, the 64-byte hex string IS present on heap;
        // in `@secret`, `k` was wiped cleanly to 0s, while `expected` (public) stayed in heap,
        // so only ONE copy remains (whereas two non-secret copies would leave two copies!).
        let count_occurrences = |mem: &[u8], needle: &[u8]| -> usize {
            mem.windows(needle.len()).filter(|&w| w == needle).count()
        };
        let heap_slice = &vm.mem[heap_base..];
        assert_eq!(
            count_occurrences(heap_slice, expected_hex.as_bytes()),
            1,
            "@secret heap buffer `k` must be zeroized by memory.fill while non-secret copy remains"
        );
    }

    #[test]
    fn hostile_wasm_memory_grow_and_oob_trap_cleanly() {
        let build_raw_start_wasm = |body_bytes: &[u8]| -> Vec<u8> {
            let mut wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
            let sec = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
                out.push(id);
                write_uleb(out, payload.len() as u32);
                out.extend_from_slice(payload);
            };
            let write_str = |out: &mut Vec<u8>, s: &str| {
                write_uleb(out, s.len() as u32);
                out.extend_from_slice(s.as_bytes());
            };
            sec(&mut wasm, 1, &[1, 0x60, 0, 0]);
            sec(&mut wasm, 3, &[1, 0]);
            sec(&mut wasm, 5, &[1, 0, 1]); // 1 page initial memory
            let mut exp = Vec::new();
            write_uleb(&mut exp, 2);
            write_str(&mut exp, "memory");
            exp.extend_from_slice(&[0x02, 0x00]);
            write_str(&mut exp, "_start");
            exp.extend_from_slice(&[0x00, 0x00]);
            sec(&mut wasm, 7, &exp);
            let mut code = vec![1];
            write_uleb(&mut code, body_bytes.len() as u32);
            code.extend_from_slice(body_bytes);
            sec(&mut wasm, 10, &code);
            wasm
        };

        // 1. Repeated / oversized memory.grow past `max_pages` returns -1 cleanly without host OOM
        // body: i32.const 64; memory.grow 0; i32.const -1; i32.ne; if (void); unreachable; end; end
        let grow_wasm = build_raw_start_wasm(&[
            0x00, 0x41, 0xc0, 0x00, // signed LEB128(+64) = 0xc0 0x00
            0x40, 0x00, // memory.grow 0
            0x41, 0x7f, // i32.const -1
            0x47, // i32.ne
            0x04, 0x40, 0x00, 0x0b, // if (void) unreachable end
            0x0b,
        ]);
        let grow_mod = parse_module(&grow_wasm).unwrap();
        let &(_, start_idx) = grow_mod.exports.get("_start").unwrap();
        let mut vm = VmState::new(
            grow_mod,
            WasmExecPolicy {
                max_pages: 8,
                ..Default::default()
            },
        )
        .unwrap();
        vm.call_func(start_idx, 0)
            .expect("oversized memory.grow must return -1 safely without trapping or allocating");
        assert_eq!(vm.mem.len(), 65536);

        // 2. Hostile out-of-bounds store (address 65536 on 1-page memory) must trap cleanly
        // body: i32.const 65536 (0x80 0x80 0x04); i32.const 42; i32.store align=2 offset=0; end
        let oob_wasm = build_raw_start_wasm(&[
            0x00, 0x41, 0x80, 0x80, 0x04, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x0b,
        ]);
        let oob_err =
            execute_wasm32_with_policy(&oob_wasm, &WasmExecPolicy::default(), &[]).unwrap_err();
        assert!(!oob_err.is_empty());
    }
}
