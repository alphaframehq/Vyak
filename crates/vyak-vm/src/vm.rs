use crate::compiler::{BytecodeModule, Instr, Reg};
use std::cell::RefCell;
use std::collections::{hash_map::RandomState, BTreeMap, HashMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum VmMapKey {
    Signed(i64),
    Unsigned(u64),
    Bytes(Vec<u8>),
}

pub type VmMapStorage = Rc<RefCell<(i64, BTreeMap<VmMapKey, (Value, Value)>)>>;
pub type VmSetStorage = Rc<RefCell<(i64, BTreeMap<VmMapKey, Value>)>>;

impl VmMapKey {
    fn from_value(kind: i64, val: &Value) -> Result<Self, VmPanic> {
        match (kind, val) {
            (2, Value::Str(s)) => Ok(Self::Bytes(s.as_bytes().to_vec())),
            (2, Value::Bytes(b)) => Ok(Self::Bytes(b.clone())),
            (1, Value::U64(u)) => Ok(Self::Unsigned(*u)),
            (1, Value::U32(u)) => Ok(Self::Unsigned(u64::from(*u))),
            (1, Value::Bool(b)) => Ok(Self::Unsigned(u64::from(*b))),
            (0, Value::I64(n)) => Ok(Self::Signed(*n)),
            (0, Value::I32(n)) => Ok(Self::Signed(i64::from(*n))),
            _ => Err(VmPanic {
                message: format!("invalid Map/Set key kind={kind} for value {val:?}"),
            }),
        }
    }
}
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};
use vyak_hir::{BuiltinKind, Ty};
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::primitives;
use vyak_span::vktr::{redact_secret_bytes, TraceCapEvent, VktrTrace};

const SCHED_REASON_QUANTUM: u8 = 0;
const SCHED_REASON_CHAN: u8 = 1;
const SCHED_REASON_YIELD: u8 = 2;
const SCHED_REASON_JOIN: u8 = 3;

#[derive(Debug, Clone)]
pub enum Value {
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    F64(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
    Gana(Rc<RefCell<HashMap<String, Value>>>),
    Variant(usize, Vec<Value>),
    Array(Rc<RefCell<Vec<Value>>>),
    Vec(Rc<RefCell<Vec<Value>>>),
    Map(VmMapStorage),
    Set(VmSetStorage),
    Closure {
        fn_idx: usize,
        env: Rc<RefCell<HashMap<String, Value>>>,
    },
}

#[derive(Debug, Clone)]
pub struct VmOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub value: Value,
}

#[derive(Debug)]
struct VmPanic {
    message: String,
}

#[derive(Debug, Clone)]
pub enum VmExecMode {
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
pub struct VmReplayOutcome {
    pub output: VmOutput,
    pub trace: Option<VktrTrace>,
    pub stopped_at_step: Option<u64>,
    pub current_task: u64,
    pub active_tasks: Vec<u64>,
    pub blocked_tasks: Vec<u64>,
    pub last_event: Option<String>,
    pub steps_executed: u64,
}

const SCHED_QUANTA: u64 = 16;

#[derive(Debug, Clone)]
struct CallFrame {
    fn_idx: usize,
    ip: usize,
    regs: Vec<Value>,
    secret_regs: Vec<bool>,
    dst_reg: Option<Reg>,
}

#[derive(Debug, Clone)]
enum TaskExecState {
    Runnable,
    BlockedChanSend,
    BlockedChanRecv,
    BlockedJoin,
    BlockedScopeExit(Vec<u64>),
    Finished(Value),
}

struct VmTask {
    frames: Vec<CallFrame>,
    state: TaskExecState,
    join_waiter: Option<u64>,
}

struct VmChan {
    capacity: usize,
    queue: VecDeque<Value>,
    send_waiters: VecDeque<u64>,
    recv_waiters: VecDeque<u64>,
}

struct VmScope {
    children: Vec<u64>,
}

enum StepCtrl {
    NextInstr,
    PausedAtStep(u64),
    MainFinished(Value),
}

enum ReplayState {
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

struct Vm<'a> {
    module: &'a BytecodeModule,
    stdout: String,
    tasks: BTreeMap<u64, VmTask>,
    ready: VecDeque<u64>,
    current_task: u64,
    quanta_left: u64,
    next_task_id: u64,
    next_scope_id: u64,
    next_chan_id: i64,
    scopes: BTreeMap<u64, VmScope>,
    channels: BTreeMap<i64, VmChan>,
    replay: ReplayState,
}

pub fn execute_module(module: &BytecodeModule) -> VmOutput {
    execute_module_with_mode(module, VmExecMode::Live).output
}

pub fn execute_module_with_mode(module: &BytecodeModule, mode: VmExecMode) -> VmReplayOutcome {
    let Some(main_idx) = module.main_idx else {
        let stderr = "panic: missing `sutra main`\n".to_string();
        let trace = match &mode {
            VmExecMode::Record {
                backend_id,
                program_sha3_256,
            } => Some(VktrTrace {
                flags: 0,
                backend_id: *backend_id,
                program_sha3_256: *program_sha3_256,
                exit_code: primitives::PANIC_EXIT_CODE,
                trap_code: "E_VM_NO_MAIN".to_string(),
                trap_message: stderr.clone(),
                stdout: Vec::new(),
                events: Vec::new(),
            }),
            _ => None,
        };
        return VmReplayOutcome {
            output: VmOutput {
                exit_code: primitives::PANIC_EXIT_CODE,
                stdout: String::new(),
                stderr,
                value: Value::Unit,
            },
            trace,
            stopped_at_step: None,
            current_task: 0,
            active_tasks: Vec::new(),
            blocked_tasks: Vec::new(),
            last_event: None,
            steps_executed: 0,
        };
    };

    let replay = match mode {
        VmExecMode::Live => ReplayState::Live,
        VmExecMode::Record {
            backend_id,
            program_sha3_256,
        } => ReplayState::Record {
            backend_id,
            program_sha3_256,
            events: Vec::new(),
            step: 0,
        },
        VmExecMode::Replay {
            trace,
            stop_at_step,
        } => ReplayState::Replay {
            trace,
            cursor: 0,
            stop_at_step,
            step: 0,
            last_event: None,
        },
    };

    let mut vm = Vm {
        module,
        stdout: String::new(),
        tasks: BTreeMap::new(),
        ready: VecDeque::new(),
        current_task: 0,
        quanta_left: SCHED_QUANTA,
        next_task_id: 1,
        next_scope_id: 1,
        next_chan_id: 1,
        scopes: BTreeMap::new(),
        channels: BTreeMap::new(),
        replay,
    };

    let root_frame = vm.make_frame(main_idx, Vec::new(), Vec::new(), None);
    vm.tasks.insert(
        0,
        VmTask {
            frames: vec![root_frame],
            state: TaskExecState::Runnable,
            join_waiter: None,
        },
    );

    let res = vm.run_scheduler();
    let (active_tasks, blocked_tasks) = vm.task_snapshot();
    match res {
        Ok(StepCtrl::MainFinished(val)) => {
            let exit_code = match &val {
                Value::I64(n) => (*n as i32) & 0xff,
                Value::I32(n) => (*n) & 0xff,
                Value::U64(n) => (*n as i32) & 0xff,
                Value::U32(n) => (*n as i32) & 0xff,
                Value::Unit => 0,
                _ => 0,
            };
            let (trace, steps_executed, last_event) = vm.finish_replay_state(exit_code, "", "");
            VmReplayOutcome {
                output: VmOutput {
                    exit_code,
                    stdout: vm.stdout,
                    stderr: String::new(),
                    value: val,
                },
                trace,
                stopped_at_step: None,
                current_task: vm.current_task,
                active_tasks,
                blocked_tasks,
                last_event,
                steps_executed,
            }
        }
        Ok(StepCtrl::PausedAtStep(step)) => {
            let last_ev = match &vm.replay {
                ReplayState::Replay { last_event, .. } => last_event.clone(),
                _ => None,
            };
            VmReplayOutcome {
                output: VmOutput {
                    exit_code: 0,
                    stdout: vm.stdout,
                    stderr: String::new(),
                    value: Value::Unit,
                },
                trace: None,
                stopped_at_step: Some(step),
                current_task: vm.current_task,
                active_tasks,
                blocked_tasks,
                last_event: last_ev,
                steps_executed: step,
            }
        }
        Ok(StepCtrl::NextInstr) => unreachable!(),
        Err(p) => {
            let trap_code = if p.message.starts_with("E_CONC03_DEADLOCK") {
                "E_CONC03_DEADLOCK"
            } else {
                "E_VM_TRAP"
            };
            let stderr = format!("panic: {}\n", p.message);
            vm.emit_trap_event(trap_code, &p.message);
            let (trace, steps_executed, last_event) =
                vm.finish_replay_state(primitives::PANIC_EXIT_CODE, trap_code, &p.message);
            VmReplayOutcome {
                output: VmOutput {
                    exit_code: primitives::PANIC_EXIT_CODE,
                    stdout: vm.stdout,
                    stderr,
                    value: Value::Unit,
                },
                trace,
                stopped_at_step: None,
                current_task: vm.current_task,
                active_tasks,
                blocked_tasks,
                last_event,
                steps_executed,
            }
        }
    }
}

impl<'a> Vm<'a> {
    fn make_frame(
        &self,
        fn_idx: usize,
        args: Vec<Value>,
        arg_secrets: Vec<bool>,
        dst_reg: Option<Reg>,
    ) -> CallFrame {
        let f = &self.module.functions[fn_idx];
        let n = f.num_regs.max(args.len());
        let mut regs = vec![Value::Unit; n];
        let mut secret_regs = vec![false; n];
        for &sr in &f.secret_regs {
            if (sr as usize) < n {
                secret_regs[sr as usize] = true;
            }
        }
        for (i, a) in args.into_iter().enumerate() {
            regs[i] = a;
            if arg_secrets.get(i).copied().unwrap_or(false) {
                secret_regs[i] = true;
            }
        }
        CallFrame {
            fn_idx,
            ip: 0,
            regs,
            secret_regs,
            dst_reg,
        }
    }

    fn task_snapshot(&self) -> (Vec<u64>, Vec<u64>) {
        let mut active = Vec::new();
        let mut blocked = Vec::new();
        for (tid, t) in &self.tasks {
            match &t.state {
                TaskExecState::Runnable => active.push(*tid),
                TaskExecState::Finished(_) => {}
                _ => blocked.push(*tid),
            }
        }
        (active, blocked)
    }

    fn emit_trap_event(&mut self, code: &str, msg: &str) {
        let tid = self.current_task;
        if let ReplayState::Record { events, step, .. } = &mut self.replay {
            *step += 1;
            events.push(TraceCapEvent::Trap {
                step: *step,
                task_id: tid,
                code: code.to_string(),
                message: msg.to_string(),
            });
        }
    }

    fn finish_replay_state(
        &mut self,
        exit_code: i32,
        trap_code: &str,
        trap_message: &str,
    ) -> (Option<VktrTrace>, u64, Option<String>) {
        match &mut self.replay {
            ReplayState::Live => (None, 0, None),
            ReplayState::Record {
                backend_id,
                program_sha3_256,
                events,
                step,
            } => {
                let tr = VktrTrace {
                    flags: 0,
                    backend_id: *backend_id,
                    program_sha3_256: *program_sha3_256,
                    exit_code,
                    trap_code: trap_code.to_string(),
                    trap_message: trap_message.to_string(),
                    stdout: self.stdout.as_bytes().to_vec(),
                    events: std::mem::take(events),
                };
                (Some(tr), *step, None)
            }
            ReplayState::Replay {
                step, last_event, ..
            } => (None, *step, last_event.clone()),
        }
    }

    fn record_or_replay_event<F>(&mut self, build_live: F) -> Result<Option<u64>, VmPanic>
    where
        F: FnOnce(u64, u64) -> Result<TraceCapEvent, VmPanic>,
    {
        let tid = self.current_task;
        match &mut self.replay {
            ReplayState::Live => {
                let _ = build_live(0, tid)?;
                Ok(None)
            }
            ReplayState::Record { events, step, .. } => {
                *step += 1;
                let s = *step;
                let ev = build_live(s, tid)?;
                events.push(ev);
                Ok(None)
            }
            ReplayState::Replay {
                trace,
                cursor,
                stop_at_step,
                step,
                last_event,
            } => {
                let ev = trace.events.get(*cursor).cloned().ok_or_else(|| VmPanic {
                    message: "E_REPLAY02_TRACE_CORRUPT: unexpected end of capability trace"
                        .to_string(),
                })?;
                *cursor += 1;
                *step += 1;
                *last_event = Some(format!("{ev:?}"));
                if stop_at_step.is_some_and(|lim| *step >= lim) {
                    return Ok(Some(*step));
                }
                Ok(None)
            }
        }
    }

    fn check_replay_pause(&self) -> Option<u64> {
        if let ReplayState::Replay {
            stop_at_step: Some(lim),
            step,
            ..
        } = &self.replay
        {
            if *step >= *lim {
                return Some(*step);
            }
        }
        None
    }

    fn switch_to_next(&mut self, from_task: u64, reason: u8) -> Result<Option<u64>, VmPanic> {
        let Some(next_id) = self.ready.pop_front() else {
            return Err(VmPanic {
                message: "E_CONC03_DEADLOCK: all runnable tasks blocked on channel or join"
                    .to_string(),
            });
        };
        self.current_task = next_id;
        self.quanta_left = SCHED_QUANTA;
        if from_task != next_id {
            return self.record_or_replay_event(|step, _tid| {
                Ok(TraceCapEvent::SchedSwitch {
                    step,
                    from_task,
                    to_task: next_id,
                    reason,
                })
            });
        }
        Ok(None)
    }

    fn advance_scope_exit(&mut self, waiter_id: u64) -> bool {
        let remaining = match self.tasks.get(&waiter_id).map(|t| &t.state) {
            Some(TaskExecState::BlockedScopeExit(rem)) => rem.clone(),
            _ => return false,
        };
        for (idx, &cid) in remaining.iter().enumerate() {
            let done = matches!(
                self.tasks.get(&cid).map(|t| &t.state),
                Some(TaskExecState::Finished(_)) | None
            );
            if !done {
                if let Some(child) = self.tasks.get_mut(&cid) {
                    child.join_waiter = Some(waiter_id);
                }
                if let Some(w) = self.tasks.get_mut(&waiter_id) {
                    w.state = TaskExecState::BlockedScopeExit(remaining[idx..].to_vec());
                }
                return false;
            }
        }
        if let Some(w) = self.tasks.get_mut(&waiter_id) {
            w.state = TaskExecState::Runnable;
        }
        self.ready.push_back(waiter_id);
        true
    }

    fn run_scheduler(&mut self) -> Result<StepCtrl, VmPanic> {
        loop {
            match self.step_current_task()? {
                StepCtrl::NextInstr => {}
                other => return Ok(other),
            }
        }
    }

    fn step_current_task(&mut self) -> Result<StepCtrl, VmPanic> {
        let tid = self.current_task;
        let (fn_idx, ip) = {
            let task = self.tasks.get(&tid).ok_or_else(|| VmPanic {
                message: format!("missing task {tid}"),
            })?;
            let frame = task.frames.last().ok_or_else(|| VmPanic {
                message: "empty task frame stack".to_string(),
            })?;
            (frame.fn_idx, frame.ip)
        };
        let code_len = self.module.functions[fn_idx].code.len();
        if ip >= code_len {
            return self.finish_frame(tid, Value::Unit, false);
        }
        let instr = self.module.functions[fn_idx].code[ip].clone();
        match instr {
            Instr::LoadInt(r, v, ty) => {
                let val = match ty {
                    Ty::I32 => Value::I32(v as i32),
                    Ty::U32 => Value::U32(v as u32),
                    Ty::U64 => Value::U64(v as u64),
                    _ => Value::I64(v),
                };
                let f = self.cur_frame_mut();
                f.regs[r as usize] = val;
                f.ip += 1;
            }
            Instr::LoadFloat(r, v) => {
                let f = self.cur_frame_mut();
                f.regs[r as usize] = Value::F64(v);
                f.ip += 1;
            }
            Instr::LoadBool(r, b) => {
                let f = self.cur_frame_mut();
                f.regs[r as usize] = Value::Bool(b);
                f.ip += 1;
            }
            Instr::LoadStr(r, s) => {
                let f = self.cur_frame_mut();
                f.regs[r as usize] = Value::Str(s);
                f.ip += 1;
            }
            Instr::LoadBytes(r, b) => {
                let f = self.cur_frame_mut();
                f.regs[r as usize] = Value::Bytes(b);
                f.ip += 1;
            }
            Instr::LoadUnit(r) => {
                let f = self.cur_frame_mut();
                f.regs[r as usize] = Value::Unit;
                f.ip += 1;
            }
            Instr::Move(dst, src) => {
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = f.regs[src as usize].clone();
                if f.secret_regs[src as usize] {
                    f.secret_regs[dst as usize] = true;
                }
                f.ip += 1;
            }
            Instr::MakeGana(dst, _, fields) => {
                let f = self.cur_frame_mut();
                let mut map = HashMap::new();
                for (fname, r) in &fields {
                    map.insert(fname.clone(), f.regs[*r as usize].clone());
                }
                f.regs[dst as usize] = Value::Gana(Rc::new(RefCell::new(map)));
                f.ip += 1;
            }
            Instr::MakeVariant(dst, _, vidx, args) => {
                let f = self.cur_frame_mut();
                let vals = args.iter().map(|r| f.regs[*r as usize].clone()).collect();
                f.regs[dst as usize] = Value::Variant(vidx, vals);
                f.ip += 1;
            }
            Instr::VariantTag(dst, src) => {
                let f = self.cur_frame_mut();
                let tag = match &f.regs[src as usize] {
                    Value::Variant(vidx, _) => *vidx as i64,
                    _ => {
                        return Err(VmPanic {
                            message: "variant tag read on non-variant".to_string(),
                        })
                    }
                };
                f.regs[dst as usize] = Value::I64(tag);
                f.ip += 1;
            }
            Instr::VariantField(dst, src, fidx) => {
                let f = self.cur_frame_mut();
                let val = match &f.regs[src as usize] {
                    Value::Variant(_, fields) => {
                        fields.get(fidx).cloned().ok_or_else(|| VmPanic {
                            message: format!("variant field index {fidx} out of bounds"),
                        })?
                    }
                    _ => {
                        return Err(VmPanic {
                            message: "variant field read on non-variant".to_string(),
                        })
                    }
                };
                f.regs[dst as usize] = val;
                f.ip += 1;
            }
            Instr::MakeArray(dst, elems) => {
                let f = self.cur_frame_mut();
                let vals = elems.iter().map(|r| f.regs[*r as usize].clone()).collect();
                f.regs[dst as usize] = Value::Array(Rc::new(RefCell::new(vals)));
                f.ip += 1;
            }
            Instr::MakeClosure(dst, target_fn, captures) => {
                let f = self.cur_frame_mut();
                let mut map = HashMap::new();
                for (cname, r) in &captures {
                    map.insert(cname.clone(), f.regs[*r as usize].clone());
                }
                f.regs[dst as usize] = Value::Closure {
                    fn_idx: target_fn,
                    env: Rc::new(RefCell::new(map)),
                };
                f.ip += 1;
            }
            Instr::GetField(dst, base, field) => {
                let f = self.cur_frame_mut();
                let val = match &f.regs[base as usize] {
                    Value::Gana(map) => {
                        map.borrow().get(&field).cloned().ok_or_else(|| VmPanic {
                            message: format!("missing field `{field}`"),
                        })?
                    }
                    _ => {
                        return Err(VmPanic {
                            message: "field access on non-gana".to_string(),
                        })
                    }
                };
                f.regs[dst as usize] = val;
                f.ip += 1;
            }
            Instr::SetField(base, field, val_r) => {
                let f = self.cur_frame_mut();
                let val = f.regs[val_r as usize].clone();
                match &f.regs[base as usize] {
                    Value::Gana(map) => {
                        map.borrow_mut().insert(field, val);
                    }
                    _ => {
                        return Err(VmPanic {
                            message: "field write on non-gana".to_string(),
                        })
                    }
                }
                f.ip += 1;
            }
            Instr::GetIndex(dst, base, idx_r) => {
                let f = self.cur_frame_mut();
                let idx = as_usize_index(&f.regs[idx_r as usize])?;
                let val = match &f.regs[base as usize] {
                    Value::Array(arr) | Value::Vec(arr) => {
                        let borrow = arr.borrow();
                        borrow.get(idx).cloned().ok_or_else(|| VmPanic {
                            message: format!("index {idx} out of bounds (len {})", borrow.len()),
                        })?
                    }
                    Value::Bytes(b) => {
                        let byte = b.get(idx).copied().ok_or_else(|| VmPanic {
                            message: format!("bytes index {idx} out of bounds"),
                        })?;
                        Value::U32(byte as u32)
                    }
                    _ => {
                        return Err(VmPanic {
                            message: "index on non-indexable value".to_string(),
                        })
                    }
                };
                f.regs[dst as usize] = val;
                f.ip += 1;
            }
            Instr::SetIndex(base, idx_r, val_r) => {
                let f = self.cur_frame_mut();
                let idx = as_usize_index(&f.regs[idx_r as usize])?;
                let val = f.regs[val_r as usize].clone();
                match &f.regs[base as usize] {
                    Value::Array(arr) | Value::Vec(arr) => {
                        let mut borrow = arr.borrow_mut();
                        if idx >= borrow.len() {
                            return Err(VmPanic {
                                message: format!("index {idx} out of bounds"),
                            });
                        }
                        borrow[idx] = val;
                    }
                    _ => {
                        return Err(VmPanic {
                            message: "index write on non-indexable value".to_string(),
                        })
                    }
                }
                f.ip += 1;
            }
            Instr::Unary(dst, op, _ty, src) => {
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = eval_unary(op, &f.regs[src as usize])?;
                if f.secret_regs[src as usize] {
                    f.secret_regs[dst as usize] = true;
                }
                f.ip += 1;
            }
            Instr::Binary(dst, op, _ty, lhs, rhs) => {
                let f = self.cur_frame_mut();
                f.regs[dst as usize] =
                    eval_binary(op, &f.regs[lhs as usize], &f.regs[rhs as usize])?;
                if f.secret_regs[lhs as usize] || f.secret_regs[rhs as usize] {
                    f.secret_regs[dst as usize] = true;
                }
                f.ip += 1;
            }
            Instr::Cast(dst, _src_ty, dst_ty, src) => {
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = eval_cast(&f.regs[src as usize], &dst_ty)?;
                if f.secret_regs[src as usize] {
                    f.secret_regs[dst as usize] = true;
                }
                f.ip += 1;
            }
            Instr::Jump(target) => {
                self.cur_frame_mut().ip = target;
            }
            Instr::JumpIfFalse(cond, target) => {
                let f = self.cur_frame_mut();
                if let Value::Bool(false) = f.regs[cond as usize] {
                    f.ip = target;
                } else {
                    f.ip += 1;
                }
            }
            Instr::JumpIfTrue(cond, target) => {
                let f = self.cur_frame_mut();
                if let Value::Bool(true) = f.regs[cond as usize] {
                    f.ip = target;
                } else {
                    f.ip += 1;
                }
            }
            Instr::CallFn(dst, target_fn, arg_regs) => {
                let (call_args, call_secs) = {
                    let f = self.cur_frame_mut();
                    f.ip += 1;
                    let args = arg_regs
                        .iter()
                        .map(|r| f.regs[*r as usize].clone())
                        .collect();
                    let secs = arg_regs
                        .iter()
                        .map(|r| f.secret_regs[*r as usize])
                        .collect();
                    (args, secs)
                };
                let new_frame = self.make_frame(target_fn, call_args, call_secs, Some(dst));
                let task = self.tasks.get_mut(&tid).expect("task");
                if task.frames.len() >= 1024 {
                    return Err(VmPanic {
                        message: "VM call stack overflow".to_string(),
                    });
                }
                task.frames.push(new_frame);
            }
            Instr::CallExtern(dst, sym, arg_regs) => {
                let call_args: Vec<Value> = {
                    let f = self.cur_frame_mut();
                    arg_regs
                        .iter()
                        .map(|r| f.regs[*r as usize].clone())
                        .collect()
                };
                let ret = call_vm_extern(&sym, &call_args)?;
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = ret;
                f.ip += 1;
            }
            Instr::CallClosure(dst, closure_r, arg_regs) => {
                let (target_fn, env, call_secs) = {
                    let f = self.cur_frame_mut();
                    let (tfn, env) = match &f.regs[closure_r as usize] {
                        Value::Closure { fn_idx, env } => (*fn_idx, Rc::clone(env)),
                        _ => {
                            return Err(VmPanic {
                                message: "call on non-closure value".to_string(),
                            })
                        }
                    };
                    let mut secs = Vec::with_capacity(arg_regs.len() + 1);
                    secs.push(false);
                    for r in &arg_regs {
                        secs.push(f.secret_regs[*r as usize]);
                    }
                    (tfn, env, secs)
                };
                let mut call_args = Vec::with_capacity(arg_regs.len() + 1);
                call_args.push(Value::Gana(env));
                {
                    let f = self.cur_frame_mut();
                    for r in &arg_regs {
                        call_args.push(f.regs[*r as usize].clone());
                    }
                    f.ip += 1;
                }
                let new_frame = self.make_frame(target_fn, call_args, call_secs, Some(dst));
                let task = self.tasks.get_mut(&tid).expect("task");
                if task.frames.len() >= 1024 {
                    return Err(VmPanic {
                        message: "VM call stack overflow".to_string(),
                    });
                }
                task.frames.push(new_frame);
            }
            Instr::CallBuiltin(dst, builtin, arg_regs) => {
                return self.exec_builtin_instr(tid, dst, builtin, &arg_regs);
            }
            Instr::Assert(cond_r, msg) => {
                let f = self.cur_frame_mut();
                if let Value::Bool(false) = f.regs[cond_r as usize] {
                    return Err(VmPanic { message: msg });
                }
                f.ip += 1;
            }
            Instr::Return(r) => {
                let (val, sec) = {
                    let f = self.cur_frame_mut();
                    (f.regs[r as usize].clone(), f.secret_regs[r as usize])
                };
                return self.finish_frame(tid, val, sec);
            }
            Instr::ScopeEnter(dst) => {
                let sid = self.next_scope_id;
                self.next_scope_id += 1;
                self.scopes.insert(
                    sid,
                    VmScope {
                        children: Vec::new(),
                    },
                );
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = Value::I64(sid as i64);
                f.ip += 1;
            }
            Instr::ScopeExit(sreg) => {
                let sid = match &self.cur_frame_mut().regs[sreg as usize] {
                    Value::I64(n) => *n as u64,
                    _ => 0,
                };
                self.cur_frame_mut().ip += 1;
                let children = self
                    .scopes
                    .remove(&sid)
                    .map(|s| s.children)
                    .unwrap_or_default();
                let unfinished: Vec<u64> = children
                    .into_iter()
                    .filter(|&cid| {
                        !matches!(
                            self.tasks.get(&cid).map(|t| &t.state),
                            Some(TaskExecState::Finished(_)) | None
                        )
                    })
                    .collect();
                if !unfinished.is_empty() {
                    let first_child = unfinished[0];
                    if let Some(ch) = self.tasks.get_mut(&first_child) {
                        ch.join_waiter = Some(tid);
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = TaskExecState::BlockedScopeExit(unfinished);
                    }
                    if let Some(p) = self.switch_to_next(tid, SCHED_REASON_JOIN)? {
                        return Ok(StepCtrl::PausedAtStep(p));
                    }
                }
            }
            Instr::Spawn(dst, sreg, target_fn, captures) => {
                let (sid, env_map) = {
                    let f = self.cur_frame_mut();
                    let sid = match &f.regs[sreg as usize] {
                        Value::I64(n) => *n as u64,
                        _ => 0,
                    };
                    let mut map = HashMap::new();
                    for (cname, r) in &captures {
                        map.insert(cname.clone(), f.regs[*r as usize].clone());
                    }
                    f.ip += 1;
                    (sid, map)
                };
                let cid = self.next_task_id;
                self.next_task_id += 1;
                let child_frame = self.make_frame(
                    target_fn,
                    vec![Value::Gana(Rc::new(RefCell::new(env_map)))],
                    vec![false],
                    None,
                );
                self.tasks.insert(
                    cid,
                    VmTask {
                        frames: vec![child_frame],
                        state: TaskExecState::Runnable,
                        join_waiter: None,
                    },
                );
                self.ready.push_back(cid);
                if let Some(sc) = self.scopes.get_mut(&sid) {
                    sc.children.push(cid);
                }
                self.cur_frame_mut().regs[dst as usize] = Value::I64(cid as i64);
            }
            Instr::SchedTick => {
                self.cur_frame_mut().ip += 1;
                if !self.ready.is_empty() {
                    if self.quanta_left > 1 {
                        self.quanta_left -= 1;
                    } else {
                        self.quanta_left = SCHED_QUANTA;
                        self.ready.push_back(tid);
                        if let Some(p) = self.switch_to_next(tid, SCHED_REASON_QUANTUM)? {
                            return Ok(StepCtrl::PausedAtStep(p));
                        }
                    }
                } else {
                    self.quanta_left = SCHED_QUANTA;
                }
            }
        }
        Ok(StepCtrl::NextInstr)
    }

    fn cur_frame_mut(&mut self) -> &mut CallFrame {
        self.tasks
            .get_mut(&self.current_task)
            .expect("current task")
            .frames
            .last_mut()
            .expect("active frame")
    }

    fn finish_frame(&mut self, tid: u64, val: Value, sec: bool) -> Result<StepCtrl, VmPanic> {
        let finished = {
            let task = self.tasks.get_mut(&tid).expect("task");
            task.frames.pop().expect("frame")
        };
        if let Some(caller) = self.tasks.get_mut(&tid).and_then(|t| t.frames.last_mut()) {
            if let Some(d) = finished.dst_reg {
                caller.regs[d as usize] = val;
                caller.secret_regs[d as usize] = sec;
            }
            return Ok(StepCtrl::NextInstr);
        }
        if tid == 0 {
            return Ok(StepCtrl::MainFinished(val));
        }
        let waiter_opt = {
            let task = self.tasks.get_mut(&tid).expect("task");
            task.state = TaskExecState::Finished(val);
            task.join_waiter.take()
        };
        if let Some(w_id) = waiter_opt {
            match self.tasks.get(&w_id).map(|w| w.state.clone()) {
                Some(TaskExecState::BlockedJoin) => {
                    if let Some(w) = self.tasks.get_mut(&w_id) {
                        w.state = TaskExecState::Runnable;
                    }
                    self.ready.push_back(w_id);
                }
                Some(TaskExecState::BlockedScopeExit(_)) => {
                    self.advance_scope_exit(w_id);
                }
                _ => {}
            }
        }
        if let Some(p) = self.switch_to_next(tid, SCHED_REASON_JOIN)? {
            return Ok(StepCtrl::PausedAtStep(p));
        }
        Ok(StepCtrl::NextInstr)
    }

    fn exec_builtin_instr(
        &mut self,
        tid: u64,
        dst: Reg,
        builtin: BuiltinKind,
        arg_regs: &[Reg],
    ) -> Result<StepCtrl, VmPanic> {
        match builtin {
            BuiltinKind::ChanNew => {
                let cap = as_usize_index(&self.cur_frame_mut().regs[arg_regs[0] as usize])?;
                if cap == 0 {
                    return Err(VmPanic {
                        message: "chan capacity must be >= 1".to_string(),
                    });
                }
                let id = self.next_chan_id;
                self.next_chan_id += 1;
                self.channels.insert(
                    id,
                    VmChan {
                        capacity: cap,
                        queue: VecDeque::new(),
                        send_waiters: VecDeque::new(),
                        recv_waiters: VecDeque::new(),
                    },
                );
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = Value::I64(id);
                f.ip += 1;
                Ok(StepCtrl::NextInstr)
            }
            BuiltinKind::ChanSend => {
                let (ch_id, val) = {
                    let f = self.cur_frame_mut();
                    let ch = match f.regs[arg_regs[0] as usize] {
                        Value::I64(n) => n,
                        _ => {
                            return Err(VmPanic {
                                message: "send expects Chan".to_string(),
                            })
                        }
                    };
                    (ch, f.regs[arg_regs[1] as usize].clone())
                };
                let full = self
                    .channels
                    .get(&ch_id)
                    .ok_or_else(|| VmPanic {
                        message: format!("unknown channel {ch_id}"),
                    })?
                    .queue
                    .len()
                    >= self.channels[&ch_id].capacity;
                if !full {
                    let wake_rx = {
                        let ch = self.channels.get_mut(&ch_id).expect("checked");
                        ch.queue.push_back(val);
                        ch.recv_waiters.pop_front()
                    };
                    if let Some(rx_id) = wake_rx {
                        if let Some(rx) = self.tasks.get_mut(&rx_id) {
                            if matches!(rx.state, TaskExecState::BlockedChanRecv) {
                                rx.state = TaskExecState::Runnable;
                                self.ready.push_back(rx_id);
                            }
                        }
                    }
                    let f = self.cur_frame_mut();
                    f.regs[dst as usize] = Value::Unit;
                    f.ip += 1;
                    Ok(StepCtrl::NextInstr)
                } else {
                    if let Some(ch) = self.channels.get_mut(&ch_id) {
                        if !ch.send_waiters.contains(&tid) {
                            ch.send_waiters.push_back(tid);
                        }
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = TaskExecState::BlockedChanSend;
                    }
                    if let Some(p) = self.switch_to_next(tid, SCHED_REASON_CHAN)? {
                        return Ok(StepCtrl::PausedAtStep(p));
                    }
                    Ok(StepCtrl::NextInstr)
                }
            }
            BuiltinKind::ChanRecv => {
                let ch_id = match self.cur_frame_mut().regs[arg_regs[0] as usize] {
                    Value::I64(n) => n,
                    _ => {
                        return Err(VmPanic {
                            message: "recv expects Chan".to_string(),
                        })
                    }
                };
                let popped = {
                    let ch = self.channels.get_mut(&ch_id).ok_or_else(|| VmPanic {
                        message: format!("unknown channel {ch_id}"),
                    })?;
                    ch.queue.pop_front()
                };
                if let Some(val) = popped {
                    let wake_tx = self
                        .channels
                        .get_mut(&ch_id)
                        .and_then(|ch| ch.send_waiters.pop_front());
                    if let Some(tx_id) = wake_tx {
                        if let Some(tx) = self.tasks.get_mut(&tx_id) {
                            if matches!(tx.state, TaskExecState::BlockedChanSend) {
                                tx.state = TaskExecState::Runnable;
                                self.ready.push_back(tx_id);
                            }
                        }
                    }
                    let f = self.cur_frame_mut();
                    f.regs[dst as usize] = val;
                    f.ip += 1;
                    Ok(StepCtrl::NextInstr)
                } else {
                    if let Some(ch) = self.channels.get_mut(&ch_id) {
                        if !ch.recv_waiters.contains(&tid) {
                            ch.recv_waiters.push_back(tid);
                        }
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = TaskExecState::BlockedChanRecv;
                    }
                    if let Some(p) = self.switch_to_next(tid, SCHED_REASON_CHAN)? {
                        return Ok(StepCtrl::PausedAtStep(p));
                    }
                    Ok(StepCtrl::NextInstr)
                }
            }
            BuiltinKind::TaskJoin => {
                let target_id = match self.cur_frame_mut().regs[arg_regs[0] as usize] {
                    Value::I64(n) => n as u64,
                    _ => {
                        return Err(VmPanic {
                            message: "join expects Task".to_string(),
                        })
                    }
                };
                let status = self
                    .tasks
                    .get(&target_id)
                    .map(|t| t.state.clone())
                    .ok_or_else(|| VmPanic {
                        message: format!("unknown task {target_id} in join"),
                    })?;
                if let TaskExecState::Finished(res) = status {
                    let f = self.cur_frame_mut();
                    f.regs[dst as usize] = res;
                    f.ip += 1;
                    Ok(StepCtrl::NextInstr)
                } else {
                    if let Some(target) = self.tasks.get_mut(&target_id) {
                        target.join_waiter = Some(tid);
                    }
                    if let Some(t) = self.tasks.get_mut(&tid) {
                        t.state = TaskExecState::BlockedJoin;
                    }
                    if let Some(p) = self.switch_to_next(tid, SCHED_REASON_JOIN)? {
                        return Ok(StepCtrl::PausedAtStep(p));
                    }
                    Ok(StepCtrl::NextInstr)
                }
            }
            BuiltinKind::YieldTask => {
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = Value::Unit;
                f.ip += 1;
                if !self.ready.is_empty() {
                    self.ready.push_back(tid);
                    if let Some(p) = self.switch_to_next(tid, SCHED_REASON_YIELD)? {
                        return Ok(StepCtrl::PausedAtStep(p));
                    }
                }
                Ok(StepCtrl::NextInstr)
            }
            _ => {
                let (call_args, arg_has_secret) = {
                    let f = self.cur_frame_mut();
                    let args: Vec<Value> = arg_regs
                        .iter()
                        .map(|r| f.regs[*r as usize].clone())
                        .collect();
                    let has_sec = arg_regs.iter().any(|r| f.secret_regs[*r as usize]);
                    (args, has_sec)
                };
                let ret = self.call_builtin(builtin, call_args, arg_has_secret)?;
                if let Some(step) = self.check_replay_pause() {
                    let f = self.cur_frame_mut();
                    f.regs[dst as usize] = ret;
                    f.ip += 1;
                    return Ok(StepCtrl::PausedAtStep(step));
                }
                let f = self.cur_frame_mut();
                f.regs[dst as usize] = ret;
                if matches!(
                    builtin,
                    BuiltinKind::PqcKemSk
                        | BuiltinKind::PqcKemSs
                        | BuiltinKind::PqcKemDecaps
                        | BuiltinKind::PqcSignSk
                ) {
                    f.secret_regs[dst as usize] = true;
                }
                f.ip += 1;
                Ok(StepCtrl::NextInstr)
            }
        }
    }

    fn cap_clock_now_ns(&mut self) -> Result<i64, VmPanic> {
        if let ReplayState::Replay {
            trace,
            cursor,
            stop_at_step,
            step,
            last_event,
        } = &mut self.replay
        {
            while let Some(ev) = trace.events.get(*cursor) {
                *cursor += 1;
                *step += 1;
                if let TraceCapEvent::CapClock { nanos, .. } = ev {
                    *last_event = Some(format!("{ev:?}"));
                    let _ = stop_at_step;
                    return Ok(*nanos as i64);
                }
            }
            return Err(VmPanic {
                message: "E_REPLAY02_TRACE_CORRUPT: missing CapClock event in trace".to_string(),
            });
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let _ = self.record_or_replay_event(|step, tid| {
            Ok(TraceCapEvent::CapClock {
                step,
                task_id: tid,
                nanos,
            })
        })?;
        Ok(nanos as i64)
    }

    fn cap_rng_i64(&mut self) -> Result<i64, VmPanic> {
        if let ReplayState::Replay {
            trace,
            cursor,
            step,
            last_event,
            ..
        } = &mut self.replay
        {
            while let Some(ev) = trace.events.get(*cursor) {
                *cursor += 1;
                *step += 1;
                if let TraceCapEvent::CapRng { bytes, .. } = ev {
                    *last_event = Some(format!("{ev:?}"));
                    if bytes.len() < 8 {
                        return Err(VmPanic {
                            message: "E_REPLAY02_TRACE_CORRUPT: short CapRng payload".to_string(),
                        });
                    }
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(&bytes[..8]);
                    return Ok(i64::from_le_bytes(buf));
                }
            }
            return Err(VmPanic {
                message: "E_REPLAY02_TRACE_CORRUPT: missing CapRng event in trace".to_string(),
            });
        }
        let mut buf = [0u8; 8];
        let val = if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                i64::from_le_bytes(buf)
            } else {
                let h = RandomState::new().build_hasher();
                let n = h.finish();
                buf = n.to_le_bytes();
                n as i64
            }
        } else {
            let h = RandomState::new().build_hasher();
            let n = h.finish();
            buf = n.to_le_bytes();
            n as i64
        };
        let _ = self.record_or_replay_event(|step, tid| {
            Ok(TraceCapEvent::CapRng {
                step,
                task_id: tid,
                bytes: buf.to_vec(),
            })
        })?;
        Ok(val)
    }

    fn call_builtin(
        &mut self,
        builtin: BuiltinKind,
        args: Vec<Value>,
        arg_has_secret: bool,
    ) -> Result<Value, VmPanic> {
        match builtin {
            BuiltinKind::Print => {
                let s = format_value(&args[0]);
                self.stdout.push_str(&s);
                let _ = self.record_or_replay_event(|step, tid| {
                    let (redacted, payload) = redact_secret_bytes(arg_has_secret, s.as_bytes());
                    Ok(TraceCapEvent::CapIo {
                        step,
                        task_id: tid,
                        op: 0,
                        secret_redacted: redacted,
                        payload,
                    })
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::Println => {
                let s = format_value(&args[0]);
                let line = format!("{s}\n");
                self.stdout.push_str(&line);
                let _ = self.record_or_replay_event(|step, tid| {
                    let (redacted, payload) = redact_secret_bytes(arg_has_secret, line.as_bytes());
                    Ok(TraceCapEvent::CapIo {
                        step,
                        task_id: tid,
                        op: 1,
                        secret_redacted: redacted,
                        payload,
                    })
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::ReadFile => {
                let path = match &args[0] {
                    Value::Str(s) => s.clone(),
                    _ => {
                        return Err(VmPanic {
                            message: "read_file expects str".to_string(),
                        })
                    }
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, payload, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            if !*ok {
                                return Err(VmPanic {
                                    message: format!("read_file `{path}` failed (replayed)"),
                                });
                            }
                            return Ok(Value::Str(String::from_utf8_lossy(payload).into_owned()));
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs ReadFile".to_string(),
                    });
                }
                match std::fs::read_to_string(&path) {
                    Ok(content) => {
                        let _ = self.record_or_replay_event(|step, tid| {
                            Ok(TraceCapEvent::CapFs {
                                step,
                                task_id: tid,
                                op: 0,
                                path: path.clone(),
                                ok: true,
                                payload: content.as_bytes().to_vec(),
                            })
                        });
                        Ok(Value::Str(content))
                    }
                    Err(e) => {
                        let _ = self.record_or_replay_event(|step, tid| {
                            Ok(TraceCapEvent::CapFs {
                                step,
                                task_id: tid,
                                op: 0,
                                path: path.clone(),
                                ok: false,
                                payload: Vec::new(),
                            })
                        });
                        Err(VmPanic {
                            message: format!("read_file `{path}` failed: {e}"),
                        })
                    }
                }
            }
            BuiltinKind::WriteFile => {
                let (Value::Str(path), Value::Str(content)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "write_file expects (str, str)".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            if !*ok {
                                return Err(VmPanic {
                                    message: format!("write_file `{path}` failed (replayed)"),
                                });
                            }
                            return Ok(Value::Unit);
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs WriteFile".to_string(),
                    });
                }
                let ok = std::fs::write(path, content);
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapFs {
                        step,
                        task_id: tid,
                        op: 1,
                        path: path.clone(),
                        ok: ok.is_ok(),
                        payload: Vec::new(),
                    })
                });
                ok.map_err(|e| VmPanic {
                    message: format!("write_file `{path}` failed: {e}"),
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::FileExists => {
                let Value::Str(path) = &args[0] else {
                    return Err(VmPanic {
                        message: "file_exists expects str".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            return Ok(Value::Bool(*ok));
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs FileExists".to_string(),
                    });
                }
                let ex = std::path::Path::new(path).exists();
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapFs {
                        step,
                        task_id: tid,
                        op: 2,
                        path: path.clone(),
                        ok: ex,
                        payload: Vec::new(),
                    })
                });
                Ok(Value::Bool(ex))
            }
            BuiltinKind::AppendFile => {
                use std::io::Write;
                let (Value::Str(path), Value::Str(content)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "append_file expects (str, str)".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            if !*ok {
                                return Err(VmPanic {
                                    message: format!("append_file `{path}` failed (replayed)"),
                                });
                            }
                            return Ok(Value::Unit);
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs AppendFile".to_string(),
                    });
                }
                let res = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut f| f.write_all(content.as_bytes()));
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapFs {
                        step,
                        task_id: tid,
                        op: 3,
                        path: path.clone(),
                        ok: res.is_ok(),
                        payload: Vec::new(),
                    })
                });
                res.map_err(|e| VmPanic {
                    message: format!("append_file `{path}` failed: {e}"),
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::DeleteFile => {
                let Value::Str(path) = &args[0] else {
                    return Err(VmPanic {
                        message: "delete_file expects str".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            if !*ok {
                                return Err(VmPanic {
                                    message: format!("delete_file `{path}` failed (replayed)"),
                                });
                            }
                            return Ok(Value::Unit);
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs DeleteFile".to_string(),
                    });
                }
                let res = std::fs::remove_file(path);
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapFs {
                        step,
                        task_id: tid,
                        op: 4,
                        path: path.clone(),
                        ok: res.is_ok(),
                        payload: Vec::new(),
                    })
                });
                res.map_err(|e| VmPanic {
                    message: format!("delete_file `{path}` failed: {e}"),
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::CreateDir => {
                let Value::Str(path) = &args[0] else {
                    return Err(VmPanic {
                        message: "create_dir expects str".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    step,
                    last_event,
                    ..
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapFs { ok, .. } = ev {
                            *last_event = Some(format!("{ev:?}"));
                            if !*ok {
                                return Err(VmPanic {
                                    message: format!("create_dir `{path}` failed (replayed)"),
                                });
                            }
                            return Ok(Value::Unit);
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapFs CreateDir".to_string(),
                    });
                }
                let res = std::fs::create_dir_all(path);
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapFs {
                        step,
                        task_id: tid,
                        op: 5,
                        path: path.clone(),
                        ok: res.is_ok(),
                        payload: Vec::new(),
                    })
                });
                res.map_err(|e| VmPanic {
                    message: format!("create_dir `{path}` failed: {e}"),
                })?;
                Ok(Value::Unit)
            }
            BuiltinKind::JsonValidate => {
                let Value::Str(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "json_validate expects str".to_string(),
                    });
                };
                Ok(Value::Bool(vyak_span::json::validate_json(s)))
            }
            BuiltinKind::JsonHas => {
                let (Value::Str(s), Value::Str(key)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "json_has expects (str, str)".to_string(),
                    });
                };
                let has = vyak_span::json::json_has(s, key).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                Ok(Value::Bool(has))
            }
            BuiltinKind::JsonGet => {
                let (Value::Str(s), Value::Str(key)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "json_get expects (str, str)".to_string(),
                    });
                };
                let val = vyak_span::json::json_get(s, key).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                Ok(Value::Str(val))
            }
            BuiltinKind::JsonSet => {
                let (Value::Str(s), Value::Str(key), Value::Str(val)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "json_set expects (str, str, str)".to_string(),
                    });
                };
                let out = vyak_span::json::json_set(s, key, val).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                Ok(Value::Str(out))
            }
            BuiltinKind::JsonQuote => {
                let Value::Str(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "json_quote expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::json::json_quote(s)))
            }
            BuiltinKind::PqcSha3_256 => {
                let Value::Str(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_sha3_256 expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::sha3_256_hex(s)))
            }
            BuiltinKind::PqcCtEq => {
                let (Value::Str(a), Value::Str(b)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_ct_eq expects (str, str)".to_string(),
                    });
                };
                Ok(Value::Bool(vyak_span::pqc::ct_eq(
                    a.as_bytes(),
                    b.as_bytes(),
                )))
            }
            BuiltinKind::PqcKemPk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_kem_pk expects str".to_string(),
                    });
                };
                let pk = vyak_span::pqc::kem_pk(seed);
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(arg_has_secret, pk.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 0,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(pk))
            }
            BuiltinKind::PqcKemSk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_kem_sk expects str".to_string(),
                    });
                };
                let sk = vyak_span::pqc::kem_sk(seed);
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(true, sk.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 1,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(sk))
            }
            BuiltinKind::PqcKemEncaps => {
                let (Value::Str(pk), Value::Str(seed)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_kem_encaps expects (str, str)".to_string(),
                    });
                };
                let b = vyak_span::pqc::kem_encaps(pk, seed).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(true, b.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 2,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(b))
            }
            BuiltinKind::PqcKemCt => {
                let Value::Str(b) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_kem_ct expects str".to_string(),
                    });
                };
                let ct = vyak_span::pqc::kem_bundle_ct(b).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(false, ct.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 3,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(ct))
            }
            BuiltinKind::PqcKemSs => {
                let Value::Str(b) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_kem_ss expects str".to_string(),
                    });
                };
                let ss = vyak_span::pqc::kem_bundle_ss(b).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(true, ss.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 4,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(ss))
            }
            BuiltinKind::PqcKemDecaps => {
                let (Value::Str(sk), Value::Str(ct)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_kem_decaps expects (str, str)".to_string(),
                    });
                };
                let ss = vyak_span::pqc::kem_decaps(sk, ct).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                let _ = self.record_or_replay_event(|step, tid| {
                    let (red, pl) = redact_secret_bytes(true, ss.as_bytes());
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 5,
                        secret_redacted: red,
                        payload: pl,
                    })
                })?;
                Ok(Value::Str(ss))
            }
            BuiltinKind::PqcSignPk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_sign_pk expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::sign_pk(seed)))
            }
            BuiltinKind::PqcSignSk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_sign_sk expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::sign_sk(seed)))
            }
            BuiltinKind::PqcSign => {
                let (Value::Str(sk), Value::Str(msg)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_sign expects (str, str)".to_string(),
                    });
                };
                let sig = vyak_span::pqc::sign_msg(sk, msg).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                Ok(Value::Str(sig))
            }
            BuiltinKind::PqcSignVerify => {
                let (Value::Str(pk), Value::Str(msg), Value::Str(sig)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "pqc_sign_verify expects (str, str, str)".to_string(),
                    });
                };
                Ok(Value::Bool(vyak_span::pqc::verify_msg(pk, msg, sig)))
            }
            BuiltinKind::PqcKdf => {
                let (Value::Str(ikm), Value::Str(ctx)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_kdf expects (str, str)".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::kdf(ikm, ctx)))
            }
            BuiltinKind::PqcHmacSha3_256 => {
                let (Value::Str(key), Value::Str(msg)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_hmac_sha3_256 expects (str, str)".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::hmac_sha3_256(key, msg)))
            }
            BuiltinKind::PqcAeadSeal => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(pt)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_seal expects (str, str, str)".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::aead_seal(key, nonce, pt)))
            }
            BuiltinKind::PqcAeadVerify => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(sealed)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_verify expects (str, str, str)".to_string(),
                    });
                };
                Ok(Value::Bool(vyak_span::pqc::aead_verify(key, nonce, sealed)))
            }
            BuiltinKind::PqcAeadOpen => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(sealed)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_open expects (str, str, str)".to_string(),
                    });
                };
                let pt = vyak_span::pqc::aead_open(key, nonce, sealed).map_err(|m| VmPanic {
                    message: m.to_string(),
                })?;
                Ok(Value::Str(pt))
            }
            BuiltinKind::PqcAeadSealAd => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(ad), Value::Str(pt)) =
                    (&args[0], &args[1], &args[2], &args[3])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_seal_ad expects (str, str, str, str)".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::aead_seal_ad(key, nonce, ad, pt)))
            }
            BuiltinKind::PqcAeadVerifyAd => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(ad), Value::Str(sealed)) =
                    (&args[0], &args[1], &args[2], &args[3])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_verify_ad expects (str, str, str, str)".to_string(),
                    });
                };
                Ok(Value::Bool(vyak_span::pqc::aead_verify_ad(
                    key, nonce, ad, sealed,
                )))
            }
            BuiltinKind::PqcAeadOpenAd => {
                let (Value::Str(key), Value::Str(nonce), Value::Str(ad), Value::Str(sealed)) =
                    (&args[0], &args[1], &args[2], &args[3])
                else {
                    return Err(VmPanic {
                        message: "pqc_aead_open_ad expects (str, str, str, str)".to_string(),
                    });
                };
                let pt =
                    vyak_span::pqc::aead_open_ad(key, nonce, ad, sealed).map_err(|m| VmPanic {
                        message: m.to_string(),
                    })?;
                Ok(Value::Str(pt))
            }
            BuiltinKind::VecNew => Ok(Value::Vec(Rc::new(RefCell::new(Vec::new())))),
            BuiltinKind::VecWithCapacity => {
                let cap = match args.first() {
                    Some(Value::I64(n)) => *n,
                    Some(Value::I32(n)) => *n as i64,
                    Some(Value::U64(n)) => i64::try_from(*n).map_err(|_| VmPanic {
                        message: "vec capacity overflow or negative".to_string(),
                    })?,
                    Some(Value::U32(n)) => *n as i64,
                    _ => {
                        return Err(VmPanic {
                            message: "vec_with_capacity expects integer capacity".to_string(),
                        })
                    }
                };
                if cap < 0 {
                    return Err(VmPanic {
                        message: "vec capacity overflow or negative".to_string(),
                    });
                }
                let max_elems = (isize::MAX as usize) / std::mem::size_of::<i64>();
                if (cap as usize) > max_elems {
                    return Err(VmPanic {
                        message: "vec capacity overflow or negative".to_string(),
                    });
                }
                Ok(Value::Vec(Rc::new(RefCell::new(Vec::with_capacity(
                    (cap as usize).min(65536),
                )))))
            }
            BuiltinKind::VecPush => {
                match &args[0] {
                    Value::Vec(v) => v.borrow_mut().push(args[1].clone()),
                    _ => {
                        return Err(VmPanic {
                            message: "vec_push expects Vec".to_string(),
                        })
                    }
                }
                Ok(Value::Unit)
            }
            BuiltinKind::VecPop => match &args[0] {
                Value::Vec(v) => v.borrow_mut().pop().ok_or_else(|| VmPanic {
                    message: "vec_pop on empty Vec".to_string(),
                }),
                _ => Err(VmPanic {
                    message: "vec_pop expects Vec".to_string(),
                }),
            },
            BuiltinKind::VecClear => {
                match &args[0] {
                    Value::Vec(v) => v.borrow_mut().clear(),
                    _ => {
                        return Err(VmPanic {
                            message: "vec_clear expects Vec".to_string(),
                        })
                    }
                }
                Ok(Value::Unit)
            }
            BuiltinKind::VecLen => match &args[0] {
                Value::Vec(v) => Ok(Value::I64(v.borrow().len() as i64)),
                _ => Err(VmPanic {
                    message: "vec_len expects Vec".to_string(),
                }),
            },
            BuiltinKind::VecGet => {
                let idx = as_usize_index(&args[1])?;
                match &args[0] {
                    Value::Vec(v) => {
                        let b = v.borrow();
                        b.get(idx).cloned().ok_or_else(|| VmPanic {
                            message: format!("vec_get index {idx} out of bounds (len {})", b.len()),
                        })
                    }
                    _ => Err(VmPanic {
                        message: "vec_get expects Vec".to_string(),
                    }),
                }
            }
            BuiltinKind::StrLen => match &args[0] {
                Value::Str(s) => Ok(Value::I64(s.len() as i64)),
                _ => Err(VmPanic {
                    message: "str_len expects str".to_string(),
                }),
            },
            BuiltinKind::StrConcat => match (&args[0], &args[1]) {
                (Value::Str(a), Value::Str(b)) => Ok(Value::Str(format!("{a}{b}"))),
                _ => Err(VmPanic {
                    message: "str_concat expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::StrContains => match (&args[0], &args[1]) {
                (Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a.contains(b.as_str()))),
                _ => Err(VmPanic {
                    message: "str_contains expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::StrStartsWith => match (&args[0], &args[1]) {
                (Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a.starts_with(b.as_str()))),
                _ => Err(VmPanic {
                    message: "str_starts_with expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::StrEndsWith => match (&args[0], &args[1]) {
                (Value::Str(a), Value::Str(b)) => Ok(Value::Bool(a.ends_with(b.as_str()))),
                _ => Err(VmPanic {
                    message: "str_ends_with expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::StrReplace => match (&args[0], &args[1], &args[2]) {
                (Value::Str(s), Value::Str(from), Value::Str(to)) => {
                    if from.is_empty() {
                        Ok(Value::Str(s.clone()))
                    } else {
                        Ok(Value::Str(s.replace(from.as_str(), to.as_str())))
                    }
                }
                _ => Err(VmPanic {
                    message: "str_replace expects (str, str, str)".to_string(),
                }),
            },
            BuiltinKind::StrTrim => match &args[0] {
                Value::Str(s) => Ok(Value::Str(s.trim().to_string())),
                _ => Err(VmPanic {
                    message: "str_trim expects str".to_string(),
                }),
            },
            BuiltinKind::StrSplit => match (&args[0], &args[1]) {
                (Value::Str(s), Value::Str(sep)) => {
                    let items: Vec<Value> = if sep.is_empty() {
                        s.chars().map(|c| Value::Str(c.to_string())).collect()
                    } else {
                        s.split(sep.as_str())
                            .map(|part| Value::Str(part.to_string()))
                            .collect()
                    };
                    Ok(Value::Vec(Rc::new(RefCell::new(items))))
                }
                _ => Err(VmPanic {
                    message: "str_split expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::ParseI64 => match &args[0] {
                Value::Str(s) => s
                    .trim()
                    .parse::<i64>()
                    .map(Value::I64)
                    .map_err(|_| VmPanic {
                        message: format!("parse_i64 invalid integer `{s}`"),
                    }),
                _ => Err(VmPanic {
                    message: "parse_i64 expects str".to_string(),
                }),
            },
            BuiltinKind::I64ToStr => match &args[0] {
                Value::I64(n) => Ok(Value::Str(n.to_string())),
                Value::I32(n) => Ok(Value::Str(n.to_string())),
                Value::U64(n) => Ok(Value::Str(n.to_string())),
                Value::U32(n) => Ok(Value::Str(n.to_string())),
                _ => Err(VmPanic {
                    message: "i64_to_str expects integer".to_string(),
                }),
            },
            BuiltinKind::F64ToStr => match &args[0] {
                Value::F64(f) => Ok(Value::Str(primitives::format_f64(*f))),
                _ => Err(VmPanic {
                    message: "f64_to_str expects f64".to_string(),
                }),
            },
            BuiltinKind::StrSlice => {
                let s = match &args[0] {
                    Value::Str(v) => v,
                    _ => {
                        return Err(VmPanic {
                            message: "str_slice expects str".to_string(),
                        })
                    }
                };
                let start = as_usize_index(&args[1])?;
                let end = as_usize_index(&args[2])?;
                if start > end || end > s.len() {
                    return Err(VmPanic {
                        message: format!(
                            "str_slice range [{start}..{end}] out of bounds (len {})",
                            s.len()
                        ),
                    });
                }
                let sliced = s.get(start..end).ok_or_else(|| VmPanic {
                    message: format!("str_slice [{start}..{end}] not on UTF-8 boundary"),
                })?;
                Ok(Value::Str(sliced.to_string()))
            }
            BuiltinKind::StrIndexOf => match (&args[0], &args[1]) {
                (Value::Str(h), Value::Str(n)) => Ok(Value::I64(
                    h.find(n.as_str()).map(|i| i as i64).unwrap_or(-1),
                )),
                _ => Err(VmPanic {
                    message: "str_index_of expects (str, str)".to_string(),
                }),
            },
            BuiltinKind::BytesFromStr => match &args[0] {
                Value::Str(s) => Ok(Value::Bytes(s.as_bytes().to_vec())),
                _ => Err(VmPanic {
                    message: "bytes_from_str expects str".to_string(),
                }),
            },
            BuiltinKind::BytesToStr => match &args[0] {
                Value::Bytes(b) => std::str::from_utf8(b)
                    .map(|s| Value::Str(s.to_string()))
                    .map_err(|_| VmPanic {
                        message: "bytes_to_str: invalid UTF-8 bytes".to_string(),
                    }),
                _ => Err(VmPanic {
                    message: "bytes_to_str expects bytes".to_string(),
                }),
            },
            BuiltinKind::BytesToHex => match &args[0] {
                Value::Bytes(b) => Ok(Value::Str(vyak_span::pqc::to_hex(b))),
                _ => Err(VmPanic {
                    message: "bytes_to_hex expects bytes".to_string(),
                }),
            },
            BuiltinKind::BytesFromHex => match &args[0] {
                Value::Str(h) => {
                    vyak_span::pqc::from_hex(h)
                        .map(Value::Bytes)
                        .map_err(|m| VmPanic {
                            message: format!("bytes_from_hex: {m}"),
                        })
                }
                _ => Err(VmPanic {
                    message: "bytes_from_hex expects str".to_string(),
                }),
            },
            BuiltinKind::BytesLen => match &args[0] {
                Value::Bytes(b) => Ok(Value::I64(b.len() as i64)),
                _ => Err(VmPanic {
                    message: "bytes_len expects bytes".to_string(),
                }),
            },
            BuiltinKind::BytesGet => {
                let idx = as_usize_index(&args[1])?;
                match &args[0] {
                    Value::Bytes(b) => {
                        b.get(idx)
                            .map(|&v| Value::I64(i64::from(v)))
                            .ok_or_else(|| VmPanic {
                                message: format!(
                                    "bytes_get index {idx} out of bounds (len {})",
                                    b.len()
                                ),
                            })
                    }
                    _ => Err(VmPanic {
                        message: "bytes_get expects bytes".to_string(),
                    }),
                }
            }
            BuiltinKind::Panic => match &args[0] {
                Value::Str(msg) => Err(VmPanic {
                    message: msg.clone(),
                }),
                _ => Err(VmPanic {
                    message: "explicit panic".to_string(),
                }),
            },
            BuiltinKind::ClockNowNs => Ok(Value::I64(self.cap_clock_now_ns()?)),
            BuiltinKind::RngI64 => Ok(Value::I64(self.cap_rng_i64()?)),
            BuiltinKind::ChanNew
            | BuiltinKind::ChanSend
            | BuiltinKind::ChanRecv
            | BuiltinKind::TaskJoin
            | BuiltinKind::YieldTask => Err(VmPanic {
                message: "concurrency builtin must run in scheduler".to_string(),
            }),
            BuiltinKind::JsonParseRaw => {
                let Value::Str(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "json_parse_raw expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::json::json_parse_result(s)))
            }
            BuiltinKind::JsonFieldRaw => {
                let (Value::Str(s), Value::Str(key)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "json_field_raw expects (str, str)".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::json::json_field_result(s, key)))
            }
            BuiltinKind::JsonSerializeMap => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "json_serialize_map expects Map<str, str>".to_string(),
                    });
                };
                let guard = m.borrow();
                let mut entries = BTreeMap::new();
                for (k, v) in guard.1.values() {
                    entries.insert(format_value(k), format_value(v));
                }
                Ok(Value::Str(vyak_span::json::json_serialize_str_map(
                    &entries,
                )))
            }
            BuiltinKind::HttpRequest => {
                let (Value::Str(method), Value::Str(url), Value::Str(headers), Value::Str(body)) =
                    (&args[0], &args[1], &args[2], &args[3])
                else {
                    return Err(VmPanic {
                        message: "http_request_raw expects (str, str, str, str)".to_string(),
                    });
                };
                if let ReplayState::Replay {
                    trace,
                    cursor,
                    stop_at_step,
                    step,
                    last_event,
                } = &mut self.replay
                {
                    while let Some(ev) = trace.events.get(*cursor) {
                        *cursor += 1;
                        *step += 1;
                        if let TraceCapEvent::CapNet {
                            op: 10, payload, ..
                        } = ev
                        {
                            *last_event = Some(format!("{ev:?}"));
                            let _ = stop_at_step;
                            return Ok(Value::Str(String::from_utf8_lossy(payload).into_owned()));
                        }
                    }
                    return Err(VmPanic {
                        message: "E_REPLAY02_TRACE_CORRUPT: missing CapNet HttpRequest".to_string(),
                    });
                }
                let resp = vyak_span::net::http_request(method, url, headers, body);
                let _ = self.record_or_replay_event(|step, tid| {
                    Ok(TraceCapEvent::CapNet {
                        step,
                        task_id: tid,
                        op: 10,
                        secret_redacted: false,
                        payload: resp.as_bytes().to_vec(),
                    })
                });
                Ok(Value::Str(resp))
            }
            BuiltinKind::PqcSha3_512 => {
                let Value::Str(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_sha3_512 expects str".to_string(),
                    });
                };
                Ok(Value::Str(vyak_span::pqc::sha3_512_hex(s.as_bytes())))
            }
            BuiltinKind::PqcHybridPk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_hybrid_pk expects str".to_string(),
                    });
                };
                let mut kp = vyak_span::pqc::hybrid_keygen(seed);
                let out = format!("{}:{}", kp.pk_ed25519, kp.pk_slh_dsa);
                kp.sk_ed25519.clear();
                kp.sk_slh_dsa.clear();
                Ok(Value::Str(out))
            }
            BuiltinKind::PqcHybridSk => {
                let Value::Str(seed) = &args[0] else {
                    return Err(VmPanic {
                        message: "pqc_hybrid_sk expects str".to_string(),
                    });
                };
                let mut kp = vyak_span::pqc::hybrid_keygen(seed);
                let out = format!("{}:{}", kp.sk_ed25519, kp.sk_slh_dsa);
                kp.sk_ed25519.clear();
                kp.sk_slh_dsa.clear();
                Ok(Value::Str(out))
            }
            BuiltinKind::PqcHybridSign => {
                let (Value::Str(sk_pair), Value::Str(msg)) = (&args[0], &args[1]) else {
                    return Err(VmPanic {
                        message: "pqc_hybrid_sign expects (str, str)".to_string(),
                    });
                };
                let Some((sk_ed, sk_slh)) = sk_pair.split_once(':') else {
                    return Err(VmPanic {
                        message: "pqc_hybrid_sign: invalid secret key pair".to_string(),
                    });
                };
                let sig =
                    vyak_span::pqc::hybrid_sign(sk_ed, sk_slh, msg.as_bytes()).map_err(|m| {
                        VmPanic {
                            message: m.to_string(),
                        }
                    })?;
                Ok(Value::Str(sig))
            }
            BuiltinKind::PqcHybridVerify => {
                let (Value::Str(pk_pair), Value::Str(msg), Value::Str(sig)) =
                    (&args[0], &args[1], &args[2])
                else {
                    return Err(VmPanic {
                        message: "pqc_hybrid_verify expects (str, str, str)".to_string(),
                    });
                };
                let ok = pk_pair.split_once(':').is_some_and(|(pk_ed, pk_slh)| {
                    vyak_span::pqc::hybrid_verify(pk_ed, pk_slh, msg.as_bytes(), sig)
                });
                Ok(Value::Bool(ok))
            }
            BuiltinKind::MapNew => {
                let kind = match args.first() {
                    Some(Value::I64(k)) => *k,
                    _ => 0,
                };
                Ok(Value::Map(Rc::new(RefCell::new((kind, BTreeMap::new())))))
            }
            BuiltinKind::MapInsert => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_insert expects Map".to_string(),
                    });
                };
                let mut g = m.borrow_mut();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                g.1.insert(k, (args[1].clone(), args[2].clone()));
                Ok(Value::Unit)
            }
            BuiltinKind::MapGet => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_get expects Map".to_string(),
                    });
                };
                let g = m.borrow();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                g.1.get(&k).map(|(_, v)| v.clone()).ok_or_else(|| VmPanic {
                    message: "map_get: key not found".to_string(),
                })
            }
            BuiltinKind::MapGetOr => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_get_or expects Map".to_string(),
                    });
                };
                let g = m.borrow();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(g.1
                    .get(&k)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| args[2].clone()))
            }
            BuiltinKind::MapRemove => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_remove expects Map".to_string(),
                    });
                };
                let mut g = m.borrow_mut();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(Value::Bool(g.1.remove(&k).is_some()))
            }
            BuiltinKind::MapContains => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_contains expects Map".to_string(),
                    });
                };
                let g = m.borrow();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(Value::Bool(g.1.contains_key(&k)))
            }
            BuiltinKind::MapLen => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_len expects Map".to_string(),
                    });
                };
                Ok(Value::I64(m.borrow().1.len() as i64))
            }
            BuiltinKind::MapKeys => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_keys expects Map".to_string(),
                    });
                };
                let keys: Vec<Value> = m.borrow().1.values().map(|(k, _)| k.clone()).collect();
                Ok(Value::Vec(Rc::new(RefCell::new(keys))))
            }
            BuiltinKind::MapValues => {
                let Value::Map(m) = &args[0] else {
                    return Err(VmPanic {
                        message: "map_values expects Map".to_string(),
                    });
                };
                let vals: Vec<Value> = m.borrow().1.values().map(|(_, v)| v.clone()).collect();
                Ok(Value::Vec(Rc::new(RefCell::new(vals))))
            }
            BuiltinKind::SetNew => {
                let kind = match args.first() {
                    Some(Value::I64(k)) => *k,
                    _ => 0,
                };
                Ok(Value::Set(Rc::new(RefCell::new((kind, BTreeMap::new())))))
            }
            BuiltinKind::SetInsert => {
                let Value::Set(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "set_insert expects Set".to_string(),
                    });
                };
                let mut g = s.borrow_mut();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(Value::Bool(g.1.insert(k, args[1].clone()).is_none()))
            }
            BuiltinKind::SetRemove => {
                let Value::Set(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "set_remove expects Set".to_string(),
                    });
                };
                let mut g = s.borrow_mut();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(Value::Bool(g.1.remove(&k).is_some()))
            }
            BuiltinKind::SetContains => {
                let Value::Set(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "set_contains expects Set".to_string(),
                    });
                };
                let g = s.borrow();
                let k = VmMapKey::from_value(g.0, &args[1])?;
                Ok(Value::Bool(g.1.contains_key(&k)))
            }
            BuiltinKind::SetLen => {
                let Value::Set(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "set_len expects Set".to_string(),
                    });
                };
                Ok(Value::I64(s.borrow().1.len() as i64))
            }
            BuiltinKind::SetValues => {
                let Value::Set(s) = &args[0] else {
                    return Err(VmPanic {
                        message: "set_values expects Set".to_string(),
                    });
                };
                let vals: Vec<Value> = s.borrow().1.values().cloned().collect();
                Ok(Value::Vec(Rc::new(RefCell::new(vals))))
            }
        }
    }
}

pub fn format_value(v: &Value) -> String {
    match v {
        Value::I32(n) => n.to_string(),
        Value::I64(n) => n.to_string(),
        Value::U32(n) => n.to_string(),
        Value::U64(n) => n.to_string(),
        Value::F64(f) => primitives::format_f64(*f),
        Value::Bool(b) => b.to_string(),
        Value::Str(s) => s.clone(),
        Value::Bytes(b) => format!("{b:?}"),
        Value::Unit => "()".to_string(),
        Value::Gana(_) => "<gana>".to_string(),
        Value::Variant(idx, _) => format!("<variant#{idx}>"),
        Value::Array(a) => format!("<array len={}>", a.borrow().len()),
        Value::Vec(v) => format!("<vec len={}>", v.borrow().len()),
        Value::Map(m) => format!("<map len={}>", m.borrow().1.len()),
        Value::Set(s) => format!("<set len={}>", s.borrow().1.len()),
        Value::Closure { fn_idx, .. } => format!("<closure#{fn_idx}>"),
    }
}

fn unwrap_f64(v: &Value) -> Result<f64, VmPanic> {
    match v {
        Value::F64(f) => Ok(*f),
        _ => Err(VmPanic {
            message: "expected f64 for extern \"C\" call".to_string(),
        }),
    }
}

fn call_vm_extern(sym: &str, args: &[Value]) -> Result<Value, VmPanic> {
    match (sym, args) {
        ("abs", [Value::I32(x)]) => Ok(Value::I32(x.wrapping_abs())),
        ("labs", [Value::I64(x)]) => Ok(Value::I64(x.wrapping_abs())),
        ("sqrt", [v]) => Ok(Value::F64(unwrap_f64(v)?.sqrt())),
        ("floor", [v]) => Ok(Value::F64(unwrap_f64(v)?.floor())),
        ("ceil", [v]) => Ok(Value::F64(unwrap_f64(v)?.ceil())),
        ("round", [v]) => Ok(Value::F64(unwrap_f64(v)?.round())),
        ("fabs", [v]) => Ok(Value::F64(unwrap_f64(v)?.abs())),
        ("sin", [v]) => Ok(Value::F64(unwrap_f64(v)?.sin())),
        ("cos", [v]) => Ok(Value::F64(unwrap_f64(v)?.cos())),
        ("tan", [v]) => Ok(Value::F64(unwrap_f64(v)?.tan())),
        ("exp", [v]) => Ok(Value::F64(unwrap_f64(v)?.exp())),
        ("log", [v]) => Ok(Value::F64(unwrap_f64(v)?.ln())),
        ("log10", [v]) => Ok(Value::F64(unwrap_f64(v)?.log10())),
        ("pow", [a, b]) => Ok(Value::F64(unwrap_f64(a)?.powf(unwrap_f64(b)?))),
        ("fmod", [a, b]) => Ok(Value::F64(unwrap_f64(a)? % unwrap_f64(b)?)),
        ("atan2", [a, b]) => Ok(Value::F64(unwrap_f64(a)?.atan2(unwrap_f64(b)?))),
        _ => Err(VmPanic {
            message: format!("extern \"C\" symbol `{sym}` requires native backend (`--backend native` or `vk build`)"),
        }),
    }
}

fn as_usize_index(v: &Value) -> Result<usize, VmPanic> {
    match v {
        Value::I64(n) if *n >= 0 => Ok(*n as usize),
        Value::I32(n) if *n >= 0 => Ok(*n as usize),
        Value::U64(n) => Ok(*n as usize),
        Value::U32(n) => Ok(*n as usize),
        _ => Err(VmPanic {
            message: "negative or non-integer index".to_string(),
        }),
    }
}

fn eval_unary(op: UnaryOp, v: &Value) -> Result<Value, VmPanic> {
    match (op, v) {
        (UnaryOp::Neg, Value::I64(a)) => {
            primitives::checked_neg_i64(*a)
                .map(Value::I64)
                .map_err(|m| VmPanic {
                    message: m.to_string(),
                })
        }
        (UnaryOp::Neg, Value::I32(a)) => {
            primitives::checked_neg_i32(*a)
                .map(Value::I32)
                .map_err(|m| VmPanic {
                    message: m.to_string(),
                })
        }
        (UnaryOp::Neg, Value::F64(a)) => Ok(Value::F64(-a)),
        (UnaryOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
        _ => Err(VmPanic {
            message: "invalid unary operand".to_string(),
        }),
    }
}

fn eval_binary(op: BinaryOp, l: &Value, r: &Value) -> Result<Value, VmPanic> {
    let map_err = |e: &'static str| VmPanic {
        message: e.to_string(),
    };
    match (l, r) {
        (Value::I64(a), Value::I64(b)) => match op {
            BinaryOp::Add => primitives::checked_add_i64(*a, *b)
                .map(Value::I64)
                .map_err(map_err),
            BinaryOp::Sub => primitives::checked_sub_i64(*a, *b)
                .map(Value::I64)
                .map_err(map_err),
            BinaryOp::Mul => primitives::checked_mul_i64(*a, *b)
                .map(Value::I64)
                .map_err(map_err),
            BinaryOp::Div => primitives::checked_div_i64(*a, *b)
                .map(Value::I64)
                .map_err(map_err),
            BinaryOp::Rem => primitives::checked_rem_i64(*a, *b)
                .map(Value::I64)
                .map_err(map_err),
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::Lt => Ok(Value::Bool(a < b)),
            BinaryOp::Le => Ok(Value::Bool(a <= b)),
            BinaryOp::Gt => Ok(Value::Bool(a > b)),
            BinaryOp::Ge => Ok(Value::Bool(a >= b)),
            _ => Err(VmPanic {
                message: "invalid i64 binary op".to_string(),
            }),
        },
        (Value::I32(a), Value::I32(b)) => match op {
            BinaryOp::Add => primitives::checked_add_i32(*a, *b)
                .map(Value::I32)
                .map_err(map_err),
            BinaryOp::Sub => primitives::checked_sub_i32(*a, *b)
                .map(Value::I32)
                .map_err(map_err),
            BinaryOp::Mul => primitives::checked_mul_i32(*a, *b)
                .map(Value::I32)
                .map_err(map_err),
            BinaryOp::Div => primitives::checked_div_i32(*a, *b)
                .map(Value::I32)
                .map_err(map_err),
            BinaryOp::Rem => primitives::checked_rem_i32(*a, *b)
                .map(Value::I32)
                .map_err(map_err),
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::Lt => Ok(Value::Bool(a < b)),
            BinaryOp::Le => Ok(Value::Bool(a <= b)),
            BinaryOp::Gt => Ok(Value::Bool(a > b)),
            BinaryOp::Ge => Ok(Value::Bool(a >= b)),
            _ => Err(VmPanic {
                message: "invalid i32 binary op".to_string(),
            }),
        },
        (Value::U64(a), Value::U64(b)) => match op {
            BinaryOp::Add => primitives::checked_add_u64(*a, *b)
                .map(Value::U64)
                .map_err(map_err),
            BinaryOp::Sub => primitives::checked_sub_u64(*a, *b)
                .map(Value::U64)
                .map_err(map_err),
            BinaryOp::Mul => primitives::checked_mul_u64(*a, *b)
                .map(Value::U64)
                .map_err(map_err),
            BinaryOp::Div => primitives::checked_div_u64(*a, *b)
                .map(Value::U64)
                .map_err(map_err),
            BinaryOp::Rem => primitives::checked_rem_u64(*a, *b)
                .map(Value::U64)
                .map_err(map_err),
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::Lt => Ok(Value::Bool(a < b)),
            BinaryOp::Le => Ok(Value::Bool(a <= b)),
            BinaryOp::Gt => Ok(Value::Bool(a > b)),
            BinaryOp::Ge => Ok(Value::Bool(a >= b)),
            _ => Err(VmPanic {
                message: "invalid u64 binary op".to_string(),
            }),
        },
        (Value::U32(a), Value::U32(b)) => match op {
            BinaryOp::Add => primitives::checked_add_u32(*a, *b)
                .map(Value::U32)
                .map_err(map_err),
            BinaryOp::Sub => primitives::checked_sub_u32(*a, *b)
                .map(Value::U32)
                .map_err(map_err),
            BinaryOp::Mul => primitives::checked_mul_u32(*a, *b)
                .map(Value::U32)
                .map_err(map_err),
            BinaryOp::Div => primitives::checked_div_u32(*a, *b)
                .map(Value::U32)
                .map_err(map_err),
            BinaryOp::Rem => primitives::checked_rem_u32(*a, *b)
                .map(Value::U32)
                .map_err(map_err),
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::Lt => Ok(Value::Bool(a < b)),
            BinaryOp::Le => Ok(Value::Bool(a <= b)),
            BinaryOp::Gt => Ok(Value::Bool(a > b)),
            BinaryOp::Ge => Ok(Value::Bool(a >= b)),
            _ => Err(VmPanic {
                message: "invalid u32 binary op".to_string(),
            }),
        },
        (Value::F64(a), Value::F64(b)) => match op {
            BinaryOp::Add => Ok(Value::F64(a + b)),
            BinaryOp::Sub => Ok(Value::F64(a - b)),
            BinaryOp::Mul => Ok(Value::F64(a * b)),
            BinaryOp::Div => Ok(Value::F64(a / b)),
            BinaryOp::Rem => Ok(Value::F64(a % b)),
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::Lt => Ok(Value::Bool(a < b)),
            BinaryOp::Le => Ok(Value::Bool(a <= b)),
            BinaryOp::Gt => Ok(Value::Bool(a > b)),
            BinaryOp::Ge => Ok(Value::Bool(a >= b)),
            _ => Err(VmPanic {
                message: "invalid f64 binary op".to_string(),
            }),
        },
        (Value::Bool(a), Value::Bool(b)) => match op {
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            BinaryOp::And => Ok(Value::Bool(*a && *b)),
            BinaryOp::Or => Ok(Value::Bool(*a || *b)),
            _ => Err(VmPanic {
                message: "invalid bool binary op".to_string(),
            }),
        },
        (Value::Str(a), Value::Str(b)) => match op {
            BinaryOp::Eq => Ok(Value::Bool(a == b)),
            BinaryOp::Neq => Ok(Value::Bool(a != b)),
            _ => Err(VmPanic {
                message: "invalid str binary op".to_string(),
            }),
        },
        _ => Err(VmPanic {
            message: "mismatched operand types in VM".to_string(),
        }),
    }
}

fn eval_cast(v: &Value, dst: &Ty) -> Result<Value, VmPanic> {
    match (v, dst) {
        (Value::I32(x), Ty::I32) => Ok(Value::I32(*x)),
        (Value::I32(x), Ty::I64) => Ok(Value::I64(*x as i64)),
        (Value::I32(x), Ty::U32) => Ok(Value::U32(*x as u32)),
        (Value::I32(x), Ty::U64) => Ok(Value::U64(*x as u64)),
        (Value::I32(x), Ty::F64) => Ok(Value::F64(*x as f64)),

        (Value::I64(x), Ty::I32) => Ok(Value::I32(*x as i32)),
        (Value::I64(x), Ty::I64) => Ok(Value::I64(*x)),
        (Value::I64(x), Ty::U32) => Ok(Value::U32(*x as u32)),
        (Value::I64(x), Ty::U64) => Ok(Value::U64(*x as u64)),
        (Value::I64(x), Ty::F64) => Ok(Value::F64(*x as f64)),

        (Value::U32(x), Ty::I32) => Ok(Value::I32(*x as i32)),
        (Value::U32(x), Ty::I64) => Ok(Value::I64(*x as i64)),
        (Value::U32(x), Ty::U32) => Ok(Value::U32(*x)),
        (Value::U32(x), Ty::U64) => Ok(Value::U64(*x as u64)),
        (Value::U32(x), Ty::F64) => Ok(Value::F64(*x as f64)),

        (Value::U64(x), Ty::I32) => Ok(Value::I32(*x as i32)),
        (Value::U64(x), Ty::I64) => Ok(Value::I64(*x as i64)),
        (Value::U64(x), Ty::U32) => Ok(Value::U32(*x as u32)),
        (Value::U64(x), Ty::U64) => Ok(Value::U64(*x)),
        (Value::U64(x), Ty::F64) => Ok(Value::F64(*x as f64)),

        (Value::F64(x), Ty::I32) => Ok(Value::I32(*x as i32)),
        (Value::F64(x), Ty::I64) => Ok(Value::I64(*x as i64)),
        (Value::F64(x), Ty::U32) => Ok(Value::U32(*x as u32)),
        (Value::F64(x), Ty::U64) => Ok(Value::U64(*x as u64)),
        (Value::F64(x), Ty::F64) => Ok(Value::F64(*x)),

        (Value::Bool(b), Ty::I32) => Ok(Value::I32(i32::from(*b))),
        (Value::Bool(b), Ty::I64) => Ok(Value::I64(i64::from(*b))),
        (Value::Bool(b), Ty::U32) => Ok(Value::U32(u32::from(*b))),
        (Value::Bool(b), Ty::U64) => Ok(Value::U64(u64::from(*b))),
        _ => Err(VmPanic {
            message: "unsupported cast in VM".to_string(),
        }),
    }
}
