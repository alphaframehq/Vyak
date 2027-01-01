#![allow(unsafe_code)] // ADR-002: arena allocator, host I/O, runtime C ABI
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod attest;

use std::cell::{Cell, RefCell};
use std::collections::{hash_map::RandomState, BTreeMap, BTreeSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use vyak_span::primitives;

const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// C-ABI string/bytes header allocated in the `:adhikarana` arena (`[RT-01|P5]`).
#[repr(C)]
pub struct VyakStr {
    pub ptr: *const u8,
    pub len: usize,
}

/// C-ABI dynamic array header allocated in the `:adhikarana` arena (`[RT-01|P5]`).
#[repr(C)]
pub struct VyakVec {
    pub ptr: *mut i64,
    pub len: usize,
    pub cap: usize,
}

/// Bump-pointer `:adhikarana` arena with `O(1)` region checkpoint reset (`[RT-01|P5]`).
pub struct BumpArena {
    chunks: Vec<Vec<u8>>,
    cursor: usize,
}

impl Default for BumpArena {
    fn default() -> Self {
        Self::new()
    }
}

impl BumpArena {
    pub fn new() -> Self {
        Self {
            chunks: vec![vec![0u8; DEFAULT_CHUNK_SIZE]],
            cursor: 0,
        }
    }

    pub fn checkpoint(&self) -> (usize, usize) {
        (self.chunks.len(), self.cursor)
    }

    /// Resets the arena back to a prior checkpoint in `O(1)` chunk truncation.
    pub fn reset_to(&mut self, mark: (usize, usize)) {
        let (chunk_len, saved_cursor) = mark;
        if chunk_len > 0 && chunk_len <= self.chunks.len() {
            self.chunks.truncate(chunk_len);
            self.cursor = saved_cursor;
        }
    }

    pub fn alloc_raw(&mut self, size: usize, align: usize) -> *mut u8 {
        let align = align
            .max(1)
            .checked_next_power_of_two()
            .unwrap_or_else(|| panic_str("arena alignment overflow"));
        let align_mask = align - 1;
        let alloc_size = size.max(1);

        let cur_chunk = self.chunks.last().expect("at least one chunk");
        let base_addr = cur_chunk.as_ptr() as usize;
        if let Some(addr_cursor) = base_addr.checked_add(self.cursor) {
            if let Some(padded) = addr_cursor.checked_add(align_mask) {
                let aligned_addr = padded & !align_mask;
                let offset = aligned_addr - base_addr;
                if let Some(end) = offset.checked_add(alloc_size) {
                    if end <= cur_chunk.len() {
                        let chunk_mut = self.chunks.last_mut().expect("at least one chunk");
                        self.cursor = end;
                        // SAFETY: `end <= chunk_mut.len()` was verified immediately above.
                        return unsafe { chunk_mut.as_mut_ptr().add(offset) };
                    }
                }
            }
        }

        let needed = alloc_size
            .checked_add(align)
            .unwrap_or_else(|| panic_str("arena allocation size overflow"));
        if needed > (isize::MAX as usize) {
            panic_str("arena allocation exceeds isize::MAX");
        }
        let new_cap = DEFAULT_CHUNK_SIZE.max(needed);
        self.chunks.push(vec![0u8; new_cap]);
        let chunk_mut = self.chunks.last_mut().expect("just pushed");
        let base = chunk_mut.as_ptr() as usize;
        let aligned = base
            .checked_add(align_mask)
            .map(|a| a & !align_mask)
            .unwrap_or_else(|| panic_str("arena pointer alignment overflow"));
        let off = aligned - base;
        self.cursor = off
            .checked_add(alloc_size)
            .unwrap_or_else(|| panic_str("arena cursor overflow"));
        // SAFETY: `off + alloc_size <= alloc_size + align <= new_cap == chunk_mut.len()`.
        unsafe { chunk_mut.as_mut_ptr().add(off) }
    }
}

struct SyncBumpArena(BumpArena);

// SAFETY: Access to `SyncBumpArena` is serialized via `GLOBAL_ARENA` mutex and the
// deterministic single-baton cooperative scheduler so all arena allocations remain valid
// across task message transfers until the enclosing non-concurrent region exits.
unsafe impl Send for SyncBumpArena {}

static GLOBAL_ARENA: OnceLock<Mutex<SyncBumpArena>> = OnceLock::new();
static GLOBAL_REGION_MARKS: OnceLock<Mutex<Vec<(usize, usize)>>> = OnceLock::new();
static ACTIVE_CONC_SCOPES: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static CURRENT_TASK_ID: Cell<u64> = const { Cell::new(0) };
    static TASK_QUANTA: Cell<u64> = const { Cell::new(SCHED_QUANTA) };
    static _ARENA_UNUSED: RefCell<()> = const { RefCell::new(()) };
}

fn global_arena() -> &'static Mutex<SyncBumpArena> {
    GLOBAL_ARENA.get_or_init(|| Mutex::new(SyncBumpArena(BumpArena::new())))
}

fn global_region_marks() -> &'static Mutex<Vec<(usize, usize)>> {
    GLOBAL_REGION_MARKS.get_or_init(|| Mutex::new(Vec::new()))
}

fn rt_alloc(size: usize, align: usize) -> *mut u8 {
    global_arena()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("runtime arena lock poisoned: {e}")))
        .0
        .alloc_raw(size, align)
}

fn alloc_vyak_str_from_slice(bytes: &[u8]) -> *mut VyakStr {
    let data = rt_alloc(bytes.len().max(1), 1);
    if !bytes.is_empty() {
        // SAFETY: `data` was just allocated with capacity >= `bytes.len()` and does not overlap `bytes`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
        }
    }
    let hdr = rt_alloc(
        std::mem::size_of::<VyakStr>(),
        std::mem::align_of::<VyakStr>(),
    )
    .cast::<VyakStr>();
    // SAFETY: `hdr` is non-null, properly aligned for `VyakStr`, and exclusively owned in the arena.
    unsafe {
        hdr.write(VyakStr {
            ptr: data,
            len: bytes.len(),
        });
    }
    hdr
}

fn read_vyak_bytes<'a>(s: *const VyakStr) -> &'a [u8] {
    if s.is_null() {
        return &[];
    }
    // SAFETY: Caller passes a valid non-null `*const VyakStr` pointing to initialized `VyakStr`.
    let hdr = unsafe { &*s };
    if hdr.len == 0 || hdr.ptr.is_null() {
        return &[];
    }
    // SAFETY: `hdr.ptr` points to `hdr.len` bytes in static rodata or the arena.
    unsafe { std::slice::from_raw_parts(hdr.ptr, hdr.len) }
}

fn read_vyak_str<'a>(s: *const VyakStr) -> &'a str {
    std::str::from_utf8(read_vyak_bytes(s)).unwrap_or("")
}

fn panic_str(msg: &str) -> ! {
    let _ = std::io::stdout().flush();
    let mut err = std::io::stderr();
    let _ = writeln!(err, "panic: {msg}");
    let _ = err.flush();
    std::process::exit(primitives::PANIC_EXIT_CODE);
}

#[no_mangle]
pub extern "C" fn vyak_rt_alloc(size: usize, align: usize) -> *mut u8 {
    rt_alloc(size, align)
}

#[no_mangle]
pub extern "C" fn vyak_rt_region_enter() -> usize {
    let mark = global_arena()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("runtime arena lock poisoned: {e}")))
        .0
        .checkpoint();
    let mut marks = global_region_marks()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("region marks lock poisoned: {e}")));
    let idx = marks.len();
    marks.push(mark);
    idx
}

#[no_mangle]
pub extern "C" fn vyak_rt_region_exit(mark_id: usize) {
    let mark = {
        let mut marks = global_region_marks()
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("region marks lock poisoned: {e}")));
        if mark_id < marks.len() {
            let saved = marks[mark_id];
            marks.truncate(mark_id);
            Some(saved)
        } else {
            None
        }
    };
    if ACTIVE_CONC_SCOPES.load(Ordering::Relaxed) == 0 {
        if let Some(m) = mark {
            global_arena()
                .lock()
                .unwrap_or_else(|e| panic_str(&format!("runtime arena lock poisoned: {e}")))
                .0
                .reset_to(m);
        }
    }
}

const SCHED_QUANTA: u64 = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskStatus {
    Runnable,
    Blocked,
    Finished(i64),
}

struct TaskEntry {
    status: TaskStatus,
    join_waiter: Option<u64>,
    thread_handle: Option<std::thread::JoinHandle<()>>,
}

struct ChanEntry {
    capacity: usize,
    queue: VecDeque<i64>,
    send_waiters: VecDeque<u64>,
    recv_waiters: VecDeque<u64>,
}

struct ScopeEntry {
    children: Vec<u64>,
}

struct SchedState {
    next_task_id: u64,
    next_scope_id: u64,
    next_chan_id: u64,
    running: u64,
    quanta_left: u64,
    ready: VecDeque<u64>,
    tasks: BTreeMap<u64, TaskEntry>,
    scopes: BTreeMap<u64, ScopeEntry>,
    channels: BTreeMap<i64, ChanEntry>,
}

impl SchedState {
    fn new() -> Self {
        let mut tasks = BTreeMap::new();
        tasks.insert(
            0,
            TaskEntry {
                status: TaskStatus::Runnable,
                join_waiter: None,
                thread_handle: None,
            },
        );
        Self {
            next_task_id: 1,
            next_scope_id: 1,
            next_chan_id: 1,
            running: 0,
            quanta_left: SCHED_QUANTA,
            ready: VecDeque::new(),
            tasks,
            scopes: BTreeMap::new(),
            channels: BTreeMap::new(),
        }
    }
}

static SCHED: OnceLock<(Mutex<SchedState>, Condvar)> = OnceLock::new();

fn sched_pair() -> &'static (Mutex<SchedState>, Condvar) {
    SCHED.get_or_init(|| (Mutex::new(SchedState::new()), Condvar::new()))
}

fn sched_schedule_next(st: &mut SchedState, cv: &Condvar) {
    if let Some(next_id) = st.ready.pop_front() {
        st.running = next_id;
        st.quanta_left = SCHED_QUANTA;
        TASK_QUANTA.set(SCHED_QUANTA);
        cv.notify_all();
    } else {
        panic_str("E_CONC03_DEADLOCK: all runnable tasks blocked on channel or join");
    }
}

fn sched_wait_until_running(my_id: u64) {
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    while st.running != my_id {
        st = cv
            .wait(st)
            .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
    }
}

fn sched_finish_task(my_id: u64, result: i64) {
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    while st.running != my_id {
        st = cv
            .wait(st)
            .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
    }
    let waiter = if let Some(entry) = st.tasks.get_mut(&my_id) {
        entry.status = TaskStatus::Finished(result);
        entry.join_waiter.take()
    } else {
        None
    };
    if let Some(w) = waiter {
        if let Some(we) = st.tasks.get_mut(&w) {
            if we.status == TaskStatus::Blocked {
                we.status = TaskStatus::Runnable;
                st.ready.push_back(w);
            }
        }
    }
    sched_schedule_next(&mut st, cv);
}

fn sched_block_on_join(my_id: u64, target_id: u64) -> i64 {
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    loop {
        while st.running != my_id {
            st = cv
                .wait(st)
                .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
        }
        let status = st
            .tasks
            .get(&target_id)
            .map(|t| t.status)
            .unwrap_or_else(|| panic_str(&format!("unknown task id {target_id} in join")));
        if let TaskStatus::Finished(res) = status {
            return res;
        }
        if let Some(target) = st.tasks.get_mut(&target_id) {
            target.join_waiter = Some(my_id);
        }
        if let Some(me) = st.tasks.get_mut(&my_id) {
            me.status = TaskStatus::Blocked;
        }
        sched_schedule_next(&mut st, cv);
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_scope_enter() -> i64 {
    ACTIVE_CONC_SCOPES.fetch_add(1, Ordering::Relaxed);
    let (mtx, _cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    let sid = st.next_scope_id;
    st.next_scope_id += 1;
    st.scopes.insert(
        sid,
        ScopeEntry {
            children: Vec::new(),
        },
    );
    sid as i64
}

#[no_mangle]
pub extern "C" fn vyak_rt_scope_exit(scope_id: i64) {
    let my_id = CURRENT_TASK_ID.get();
    let children = {
        let (mtx, _cv) = sched_pair();
        let st = mtx
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
        st.scopes
            .get(&(scope_id as u64))
            .map(|s| s.children.clone())
            .unwrap_or_default()
    };
    for &cid in &children {
        let _ = sched_block_on_join(my_id, cid);
    }
    let handles = {
        let (mtx, _cv) = sched_pair();
        let mut st = mtx
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
        st.scopes.remove(&(scope_id as u64));
        let mut hs = Vec::new();
        for cid in children {
            if let Some(mut entry) = st.tasks.remove(&cid) {
                if let Some(h) = entry.thread_handle.take() {
                    hs.push(h);
                }
            }
        }
        hs
    };
    for h in handles {
        let _ = h.join();
    }
    ACTIVE_CONC_SCOPES.fetch_sub(1, Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn vyak_rt_spawn(scope_id: i64, fn_ptr: usize, env_ptr: i64) -> i64 {
    if fn_ptr == 0 {
        panic_str("null function pointer in spawn");
    }
    let child_id = {
        let (mtx, _cv) = sched_pair();
        let mut st = mtx
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
        let cid = st.next_task_id;
        st.next_task_id += 1;
        st.tasks.insert(
            cid,
            TaskEntry {
                status: TaskStatus::Runnable,
                join_waiter: None,
                thread_handle: None,
            },
        );
        st.ready.push_back(cid);
        if let Some(sc) = st.scopes.get_mut(&(scope_id as u64)) {
            sc.children.push(cid);
        }
        cid
    };

    if fn_ptr == 0 {
        panic_str("vyak_rt_spawn called with null function pointer");
    }
    let handle = std::thread::spawn(move || {
        CURRENT_TASK_ID.set(child_id);
        sched_wait_until_running(child_id);
        // SAFETY: `fn_ptr` was generated by Vyak codegen with ABI `extern "C" fn(i64) -> i64`.
        let func: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(fn_ptr) };
        let res = func(env_ptr);
        sched_finish_task(child_id, res);
    });

    let (mtx, _cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    if let Some(entry) = st.tasks.get_mut(&child_id) {
        entry.thread_handle = Some(handle);
    }
    child_id as i64
}

#[no_mangle]
pub extern "C" fn vyak_rt_join(task_id: i64) -> i64 {
    let my_id = CURRENT_TASK_ID.get();
    sched_block_on_join(my_id, task_id as u64)
}

#[no_mangle]
pub extern "C" fn vyak_rt_yield() {
    let my_id = CURRENT_TASK_ID.get();
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    if st.ready.is_empty() {
        st.quanta_left = SCHED_QUANTA;
        return;
    }
    st.ready.push_back(my_id);
    sched_schedule_next(&mut st, cv);
    while st.running != my_id {
        st = cv
            .wait(st)
            .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_sched_tick() {
    if ACTIVE_CONC_SCOPES.load(Ordering::Relaxed) == 0 {
        return;
    }
    let rem = TASK_QUANTA.with(|q| {
        let cur = q.get();
        if cur > 1 {
            let next = cur - 1;
            q.set(next);
            next
        } else {
            q.set(SCHED_QUANTA);
            0
        }
    });
    if rem > 0 {
        return;
    }
    let my_id = CURRENT_TASK_ID.get();
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    if st.ready.is_empty() {
        return;
    }
    st.ready.push_back(my_id);
    sched_schedule_next(&mut st, cv);
    while st.running != my_id {
        st = cv
            .wait(st)
            .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_chan_new(capacity: i64) -> i64 {
    if capacity <= 0 {
        panic_str(&format!("chan capacity must be >= 1, found {capacity}"));
    }
    let (mtx, _cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    let id = st.next_chan_id as i64;
    st.next_chan_id += 1;
    st.channels.insert(
        id,
        ChanEntry {
            capacity: capacity as usize,
            queue: VecDeque::new(),
            send_waiters: VecDeque::new(),
            recv_waiters: VecDeque::new(),
        },
    );
    id
}

#[no_mangle]
pub extern "C" fn vyak_rt_chan_send(chan_id: i64, val: i64) {
    let my_id = CURRENT_TASK_ID.get();
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    loop {
        while st.running != my_id {
            st = cv
                .wait(st)
                .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
        }
        let is_full = {
            let ch = st
                .channels
                .get(&chan_id)
                .unwrap_or_else(|| panic_str(&format!("unknown channel id {chan_id}")));
            ch.queue.len() >= ch.capacity
        };
        if !is_full {
            let wake_rx = {
                let ch = st.channels.get_mut(&chan_id).expect("checked");
                ch.queue.push_back(val);
                ch.recv_waiters.pop_front()
            };
            if let Some(rx_id) = wake_rx {
                if let Some(rx_entry) = st.tasks.get_mut(&rx_id) {
                    if rx_entry.status == TaskStatus::Blocked {
                        rx_entry.status = TaskStatus::Runnable;
                        st.ready.push_back(rx_id);
                    }
                }
            }
            return;
        }
        if let Some(ch) = st.channels.get_mut(&chan_id) {
            if !ch.send_waiters.contains(&my_id) {
                ch.send_waiters.push_back(my_id);
            }
        }
        if let Some(me) = st.tasks.get_mut(&my_id) {
            me.status = TaskStatus::Blocked;
        }
        sched_schedule_next(&mut st, cv);
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_chan_recv(chan_id: i64) -> i64 {
    let my_id = CURRENT_TASK_ID.get();
    let (mtx, cv) = sched_pair();
    let mut st = mtx
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("scheduler lock poisoned: {e}")));
    loop {
        while st.running != my_id {
            st = cv
                .wait(st)
                .unwrap_or_else(|e| panic_str(&format!("scheduler condvar poisoned: {e}")));
        }
        let popped = {
            let ch = st
                .channels
                .get_mut(&chan_id)
                .unwrap_or_else(|| panic_str(&format!("unknown channel id {chan_id}")));
            ch.queue.pop_front()
        };
        if let Some(val) = popped {
            let wake_tx = st
                .channels
                .get_mut(&chan_id)
                .and_then(|ch| ch.send_waiters.pop_front());
            if let Some(tx_id) = wake_tx {
                if let Some(tx_entry) = st.tasks.get_mut(&tx_id) {
                    if tx_entry.status == TaskStatus::Blocked {
                        tx_entry.status = TaskStatus::Runnable;
                        st.ready.push_back(tx_id);
                    }
                }
            }
            return val;
        }
        if let Some(ch) = st.channels.get_mut(&chan_id) {
            if !ch.recv_waiters.contains(&my_id) {
                ch.recv_waiters.push_back(my_id);
            }
        }
        if let Some(me) = st.tasks.get_mut(&my_id) {
            me.status = TaskStatus::Blocked;
        }
        sched_schedule_next(&mut st, cv);
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_clock_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn vyak_rt_rng_i64() -> i64 {
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 8];
        if f.read_exact(&mut buf).is_ok() {
            return i64::from_le_bytes(buf);
        }
    }
    let h = RandomState::new().build_hasher();
    let nanos = vyak_rt_clock_now_ns() as u64;
    (h.finish() ^ nanos.rotate_left(13)) as i64
}

/// # Safety
/// `ptr` must be valid for `len` UTF-8 bytes (or null if `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_panic(ptr: *const u8, len: usize) -> ! {
    if ptr.is_null() || len == 0 {
        panic_str("runtime panic");
    }
    // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    let msg = std::str::from_utf8(bytes).unwrap_or("runtime panic");
    panic_str(msg);
}

#[no_mangle]
pub extern "C" fn vyak_rt_print_i64(v: i64, newline: u8) {
    if newline != 0 {
        println!("{v}");
    } else {
        print!("{v}");
        let _ = std::io::stdout().flush();
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_print_u64(v: u64, newline: u8) {
    if newline != 0 {
        println!("{v}");
    } else {
        print!("{v}");
        let _ = std::io::stdout().flush();
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_print_f64(v: f64, newline: u8) {
    let s = primitives::format_f64(v);
    if newline != 0 {
        println!("{s}");
    } else {
        print!("{s}");
        let _ = std::io::stdout().flush();
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_print_bool(v: u8, newline: u8) {
    let s = if v != 0 { "true" } else { "false" };
    if newline != 0 {
        println!("{s}");
    } else {
        print!("{s}");
        let _ = std::io::stdout().flush();
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_print_str(s: *const VyakStr, newline: u8) {
    let text = read_vyak_str(s);
    if newline != 0 {
        println!("{text}");
    } else {
        print!("{text}");
        let _ = std::io::stdout().flush();
    }
}

/// # Safety
/// `ptr` must be valid for `len` UTF-8 bytes (or null if `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_str_from_parts(ptr: *const u8, len: usize) -> *mut VyakStr {
    if ptr.is_null() || len == 0 {
        return alloc_vyak_str_from_slice(&[]);
    }
    // SAFETY: Caller passes valid static or arena byte pointer of length `len`.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    alloc_vyak_str_from_slice(slice)
}

/// # Safety
/// `s` must be null or point to a valid `VyakStr`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_str_len(s: *const VyakStr) -> i64 {
    if s.is_null() {
        return 0;
    }
    // SAFETY: `s` is non-null and points to an initialized `VyakStr`.
    unsafe { (*s).len as i64 }
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_eq(a: *const VyakStr, b: *const VyakStr) -> u8 {
    u8::from(read_vyak_str(a) == read_vyak_str(b))
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_concat(a: *const VyakStr, b: *const VyakStr) -> *mut VyakStr {
    let combined = format!("{}{}", read_vyak_str(a), read_vyak_str(b));
    alloc_vyak_str_from_slice(combined.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_contains(a: *const VyakStr, b: *const VyakStr) -> u8 {
    u8::from(read_vyak_str(a).contains(read_vyak_str(b)))
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_starts_with(hay: *const VyakStr, prefix: *const VyakStr) -> u8 {
    u8::from(read_vyak_str(hay).starts_with(read_vyak_str(prefix)))
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_ends_with(hay: *const VyakStr, suffix: *const VyakStr) -> u8 {
    u8::from(read_vyak_str(hay).ends_with(read_vyak_str(suffix)))
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_replace(
    s: *const VyakStr,
    from: *const VyakStr,
    to: *const VyakStr,
) -> *mut VyakStr {
    let src = read_vyak_str(s);
    let pat = read_vyak_str(from);
    let rep = read_vyak_str(to);
    if pat.is_empty() {
        alloc_vyak_str_from_slice(src.as_bytes())
    } else {
        let out = src.replace(pat, rep);
        alloc_vyak_str_from_slice(out.as_bytes())
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_trim(s: *const VyakStr) -> *mut VyakStr {
    let trimmed = read_vyak_str(s).trim();
    alloc_vyak_str_from_slice(trimmed.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_split(s: *const VyakStr, sep: *const VyakStr) -> *mut VyakVec {
    let src = read_vyak_str(s);
    let d = read_vyak_str(sep);
    let vec_p = vyak_rt_vec_new(4);
    if d.is_empty() {
        for ch in src.chars() {
            let mut buf = [0u8; 4];
            let part = ch.encode_utf8(&mut buf);
            let sp = alloc_vyak_str_from_slice(part.as_bytes());
            // SAFETY: `vec_p` was just returned from `vyak_rt_vec_new`.
            unsafe {
                vyak_rt_vec_push(vec_p, sp as usize as i64);
            }
        }
    } else {
        for part in src.split(d) {
            let sp = alloc_vyak_str_from_slice(part.as_bytes());
            // SAFETY: `vec_p` was just returned from `vyak_rt_vec_new`.
            unsafe {
                vyak_rt_vec_push(vec_p, sp as usize as i64);
            }
        }
    }
    vec_p
}

#[no_mangle]
pub extern "C" fn vyak_rt_parse_i64(s: *const VyakStr) -> i64 {
    let raw = read_vyak_str(s);
    match raw.trim().parse::<i64>() {
        Ok(n) => n,
        Err(_) => panic_str(&format!("parse_i64 invalid integer `{raw}`")),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_i64_to_str(n: i64) -> *mut VyakStr {
    let s = n.to_string();
    alloc_vyak_str_from_slice(s.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_f64_to_str(v: f64) -> *mut VyakStr {
    let s = primitives::format_f64(v);
    alloc_vyak_str_from_slice(s.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_slice(s: *const VyakStr, start: i64, end: i64) -> *mut VyakStr {
    let raw = read_vyak_str(s);
    if start < 0 || end < start || (end as usize) > raw.len() {
        panic_str(&format!(
            "str_slice range [{start}..{end}] out of bounds (len {})",
            raw.len()
        ));
    }
    let Some(sub) = raw.get(start as usize..end as usize) else {
        panic_str(&format!("str_slice [{start}..{end}] not on UTF-8 boundary"));
    };
    alloc_vyak_str_from_slice(sub.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_str_index_of(hay: *const VyakStr, needle: *const VyakStr) -> i64 {
    read_vyak_str(hay)
        .find(read_vyak_str(needle))
        .map(|i| i as i64)
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn vyak_rt_bytes_from_str(s: *const VyakStr) -> *mut VyakStr {
    alloc_vyak_str_from_slice(read_vyak_str(s).as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_bytes_to_str(b: *const VyakStr) -> *mut VyakStr {
    let raw = read_vyak_bytes(b);
    match std::str::from_utf8(raw) {
        Ok(s) => alloc_vyak_str_from_slice(s.as_bytes()),
        Err(_) => panic_str("bytes_to_str: invalid UTF-8 bytes"),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_bytes_to_hex(b: *const VyakStr) -> *mut VyakStr {
    let hex = vyak_span::pqc::to_hex(read_vyak_bytes(b));
    alloc_vyak_str_from_slice(hex.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_bytes_from_hex(h: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::from_hex(read_vyak_str(h)) {
        Ok(raw) => alloc_vyak_str_from_slice(&raw),
        Err(m) => panic_str(&format!("bytes_from_hex: {m}")),
    }
}

/// # Safety
/// `b` must be null or point to a valid `VyakStr` / byte buffer.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_bytes_len(b: *const VyakStr) -> i64 {
    // SAFETY: `VyakStr` shares exact `(ptr, len)` ABI header with `bytes`.
    unsafe { vyak_rt_str_len(b) }
}

/// # Safety
/// `b` must be null or point to a valid `VyakStr` / byte buffer.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_bytes_get(b: *const VyakStr, idx: i64) -> i64 {
    if b.is_null() {
        panic_str("bytes_get on null bytes");
    }
    // SAFETY: `b` points to an initialized `VyakStr` header.
    let slice = unsafe {
        let len = (*b).len;
        if idx < 0 || (idx as usize) >= len {
            panic_str(&format!("bytes_get index {idx} out of bounds (len {len})"));
        }
        std::slice::from_raw_parts((*b).ptr, len)
    };
    i64::from(slice[idx as usize])
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_hmac_sha3_256(
    key: *const VyakStr,
    msg: *const VyakStr,
) -> *mut VyakStr {
    let hex = vyak_span::pqc::hmac_sha3_256(read_vyak_str(key), read_vyak_str(msg));
    alloc_vyak_str_from_slice(hex.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_read_file(path: *const VyakStr) -> *mut VyakStr {
    let p = read_vyak_str(path);
    match std::fs::read_to_string(p) {
        Ok(content) => alloc_vyak_str_from_slice(content.as_bytes()),
        Err(e) => panic_str(&format!("read_file `{p}` failed: {e}")),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_write_file(path: *const VyakStr, content: *const VyakStr) {
    let p = read_vyak_str(path);
    let c = read_vyak_str(content);
    if let Err(e) = std::fs::write(p, c) {
        panic_str(&format!("write_file `{p}` failed: {e}"));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_file_exists(path: *const VyakStr) -> u8 {
    let p = read_vyak_str(path);
    u8::from(std::path::Path::new(p).exists())
}

#[no_mangle]
pub extern "C" fn vyak_rt_append_file(path: *const VyakStr, content: *const VyakStr) {
    let p = read_vyak_str(path);
    let c = read_vyak_str(content);
    let res = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
        .and_then(|mut f| f.write_all(c.as_bytes()));
    if let Err(e) = res {
        panic_str(&format!("append_file `{p}` failed: {e}"));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_delete_file(path: *const VyakStr) {
    let p = read_vyak_str(path);
    if let Err(e) = std::fs::remove_file(p) {
        panic_str(&format!("delete_file `{p}` failed: {e}"));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_create_dir(path: *const VyakStr) {
    let p = read_vyak_str(path);
    if let Err(e) = std::fs::create_dir_all(p) {
        panic_str(&format!("create_dir `{p}` failed: {e}"));
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_validate(s: *const VyakStr) -> u8 {
    u8::from(vyak_span::json::validate_json(read_vyak_str(s)))
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_has(s: *const VyakStr, key: *const VyakStr) -> u8 {
    match vyak_span::json::json_has(read_vyak_str(s), read_vyak_str(key)) {
        Ok(b) => u8::from(b),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_get(s: *const VyakStr, key: *const VyakStr) -> *mut VyakStr {
    match vyak_span::json::json_get(read_vyak_str(s), read_vyak_str(key)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_set(
    s: *const VyakStr,
    key: *const VyakStr,
    raw_val: *const VyakStr,
) -> *mut VyakStr {
    match vyak_span::json::json_set(read_vyak_str(s), read_vyak_str(key), read_vyak_str(raw_val)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_quote(s: *const VyakStr) -> *mut VyakStr {
    let quoted = vyak_span::json::json_quote(read_vyak_str(s));
    alloc_vyak_str_from_slice(quoted.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sha3_256(s: *const VyakStr) -> *mut VyakStr {
    let hex = vyak_span::pqc::sha3_256_hex(read_vyak_str(s));
    alloc_vyak_str_from_slice(hex.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_ct_eq(a: *const VyakStr, b: *const VyakStr) -> u8 {
    u8::from(vyak_span::pqc::ct_eq(
        read_vyak_str(a).as_bytes(),
        read_vyak_str(b).as_bytes(),
    ))
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_pk(seed: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::pqc::kem_pk(read_vyak_str(seed));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_sk(seed: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::pqc::kem_sk(read_vyak_str(seed));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_encaps(pk: *const VyakStr, seed: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::kem_encaps(read_vyak_str(pk), read_vyak_str(seed)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_ct(bundle: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::kem_bundle_ct(read_vyak_str(bundle)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_ss(bundle: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::kem_bundle_ss(read_vyak_str(bundle)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kem_decaps(sk: *const VyakStr, ct: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::kem_decaps(read_vyak_str(sk), read_vyak_str(ct)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sign_pk(seed: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::pqc::sign_pk(read_vyak_str(seed));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sign_sk(seed: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::pqc::sign_sk(read_vyak_str(seed));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sign(sk: *const VyakStr, msg: *const VyakStr) -> *mut VyakStr {
    match vyak_span::pqc::sign_msg(read_vyak_str(sk), read_vyak_str(msg)) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sign_verify(
    pk: *const VyakStr,
    msg: *const VyakStr,
    sig: *const VyakStr,
) -> u8 {
    u8::from(vyak_span::pqc::verify_msg(
        read_vyak_str(pk),
        read_vyak_str(msg),
        read_vyak_str(sig),
    ))
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_kdf(ikm: *const VyakStr, ctx: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::pqc::kdf(read_vyak_str(ikm), read_vyak_str(ctx));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_seal(
    key: *const VyakStr,
    nonce: *const VyakStr,
    pt: *const VyakStr,
) -> *mut VyakStr {
    let out =
        vyak_span::pqc::aead_seal(read_vyak_str(key), read_vyak_str(nonce), read_vyak_str(pt));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_verify(
    key: *const VyakStr,
    nonce: *const VyakStr,
    sealed: *const VyakStr,
) -> u8 {
    u8::from(vyak_span::pqc::aead_verify(
        read_vyak_str(key),
        read_vyak_str(nonce),
        read_vyak_str(sealed),
    ))
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_open(
    key: *const VyakStr,
    nonce: *const VyakStr,
    sealed: *const VyakStr,
) -> *mut VyakStr {
    match vyak_span::pqc::aead_open(
        read_vyak_str(key),
        read_vyak_str(nonce),
        read_vyak_str(sealed),
    ) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_seal_ad(
    key: *const VyakStr,
    nonce: *const VyakStr,
    ad: *const VyakStr,
    pt: *const VyakStr,
) -> *mut VyakStr {
    let out = vyak_span::pqc::aead_seal_ad(
        read_vyak_str(key),
        read_vyak_str(nonce),
        read_vyak_str(ad),
        read_vyak_str(pt),
    );
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_verify_ad(
    key: *const VyakStr,
    nonce: *const VyakStr,
    ad: *const VyakStr,
    sealed: *const VyakStr,
) -> u8 {
    u8::from(vyak_span::pqc::aead_verify_ad(
        read_vyak_str(key),
        read_vyak_str(nonce),
        read_vyak_str(ad),
        read_vyak_str(sealed),
    ))
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_aead_open_ad(
    key: *const VyakStr,
    nonce: *const VyakStr,
    ad: *const VyakStr,
    sealed: *const VyakStr,
) -> *mut VyakStr {
    match vyak_span::pqc::aead_open_ad(
        read_vyak_str(key),
        read_vyak_str(nonce),
        read_vyak_str(ad),
        read_vyak_str(sealed),
    ) {
        Ok(val) => alloc_vyak_str_from_slice(val.as_bytes()),
        Err(m) => panic_str(m),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_vec_new(cap: usize) -> *mut VyakVec {
    let max_elems = (isize::MAX as usize) / std::mem::size_of::<i64>();
    if cap > max_elems {
        panic_str("vec capacity overflow or negative");
    }
    let initial_cap = cap.max(4);
    let byte_len = initial_cap
        .checked_mul(std::mem::size_of::<i64>())
        .unwrap_or_else(|| panic_str("vec capacity overflow"));
    let buf = rt_alloc(byte_len, std::mem::align_of::<i64>()).cast::<i64>();
    let hdr = rt_alloc(
        std::mem::size_of::<VyakVec>(),
        std::mem::align_of::<VyakVec>(),
    )
    .cast::<VyakVec>();
    // SAFETY: `hdr` is non-null, aligned for `VyakVec`, and exclusively owned in the arena.
    unsafe {
        hdr.write(VyakVec {
            ptr: buf,
            len: 0,
            cap: initial_cap,
        });
    }
    hdr
}

/// # Safety
/// `v` must point to a valid mutable `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_push(v: *mut VyakVec, val: i64) {
    if v.is_null() {
        panic_str("null Vec in vec_push");
    }
    // SAFETY: `v` is non-null and points to a valid arena-allocated `VyakVec`.
    let vec = unsafe { &mut *v };
    if vec.len >= vec.cap {
        let new_cap = vec
            .cap
            .checked_mul(2)
            .map(|c| c.max(4))
            .unwrap_or_else(|| panic_str("vec capacity overflow"));
        let byte_len = new_cap
            .checked_mul(std::mem::size_of::<i64>())
            .unwrap_or_else(|| panic_str("vec capacity overflow"));
        let new_buf = rt_alloc(byte_len, std::mem::align_of::<i64>()).cast::<i64>();
        if vec.len > 0 && !vec.ptr.is_null() {
            // SAFETY: `new_buf` is newly allocated with `new_cap > vec.len` non-overlapping elements.
            unsafe {
                std::ptr::copy_nonoverlapping(vec.ptr, new_buf, vec.len);
            }
        }
        vec.ptr = new_buf;
        vec.cap = new_cap;
    }
    // SAFETY: `vec.len < vec.cap` and `vec.ptr` points to `vec.cap` allocated `i64` slots.
    unsafe {
        vec.ptr.add(vec.len).write(val);
    }
    vec.len += 1;
}

/// # Safety
/// `v` must be null or point to a valid `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_len(v: *const VyakVec) -> i64 {
    if v.is_null() {
        return 0;
    }
    // SAFETY: `v` is non-null and points to a valid `VyakVec`.
    unsafe { (*v).len as i64 }
}

/// # Safety
/// `v` must point to a valid `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_get(v: *const VyakVec, idx: i64) -> i64 {
    if v.is_null() {
        panic_str("null Vec in vec_get");
    }
    // SAFETY: `v` is non-null and points to a valid `VyakVec`.
    let vec = unsafe { &*v };
    if idx < 0 || (idx as usize) >= vec.len {
        panic_str(&format!(
            "vec_get index {idx} out of bounds (len {})",
            vec.len
        ));
    }
    // SAFETY: `0 <= idx < vec.len` and elements `0..vec.len` are initialized.
    unsafe { *vec.ptr.add(idx as usize) }
}

/// # Safety
/// `v` must point to a valid mutable `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_pop(v: *mut VyakVec) -> i64 {
    if v.is_null() {
        panic_str("null Vec in vec_pop");
    }
    // SAFETY: `v` is non-null and points to a valid `VyakVec`.
    let vec = unsafe { &mut *v };
    if vec.len == 0 {
        panic_str("vec_pop on empty Vec");
    }
    vec.len -= 1;
    // SAFETY: `vec.len` was > 0 so `vec.ptr.add(vec.len)` holds an initialized element.
    unsafe { *vec.ptr.add(vec.len) }
}

/// # Safety
/// `v` must be null or point to a valid mutable `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_clear(v: *mut VyakVec) {
    if v.is_null() {
        return;
    }
    // SAFETY: `v` is non-null and points to a valid `VyakVec`.
    let vec = unsafe { &mut *v };
    vec.len = 0;
}

/// # Safety
/// `v` must point to a valid mutable `VyakVec`.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_vec_set(v: *mut VyakVec, idx: i64, val: i64) {
    if v.is_null() {
        panic_str("null Vec in vec_set");
    }
    // SAFETY: `v` is non-null and points to a valid `VyakVec`.
    let vec = unsafe { &mut *v };
    if idx < 0 || (idx as usize) >= vec.len {
        panic_str(&format!(
            "vec_set index {idx} out of bounds (len {})",
            vec.len
        ));
    }
    // SAFETY: `0 <= idx < vec.len` and `vec.ptr` has `vec.cap >= vec.len` slots.
    unsafe {
        vec.ptr.add(idx as usize).write(val);
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_bounds_check(idx: i64, len: i64) {
    if idx < 0 || idx >= len {
        panic_str(&format!("array index {idx} out of bounds (len {len})"));
    }
}

fn unwrap_or_panic<T>(res: Result<T, &'static str>) -> T {
    match res {
        Ok(v) => v,
        Err(msg) => panic_str(msg),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_checked_add_i64(a: i64, b: i64) -> i64 {
    unwrap_or_panic(primitives::checked_add_i64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_sub_i64(a: i64, b: i64) -> i64 {
    unwrap_or_panic(primitives::checked_sub_i64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_mul_i64(a: i64, b: i64) -> i64 {
    unwrap_or_panic(primitives::checked_mul_i64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_div_i64(a: i64, b: i64) -> i64 {
    unwrap_or_panic(primitives::checked_div_i64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_rem_i64(a: i64, b: i64) -> i64 {
    unwrap_or_panic(primitives::checked_rem_i64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_neg_i64(a: i64) -> i64 {
    unwrap_or_panic(primitives::checked_neg_i64(a))
}

#[no_mangle]
pub extern "C" fn vyak_rt_checked_add_i32(a: i32, b: i32) -> i32 {
    unwrap_or_panic(primitives::checked_add_i32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_sub_i32(a: i32, b: i32) -> i32 {
    unwrap_or_panic(primitives::checked_sub_i32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_mul_i32(a: i32, b: i32) -> i32 {
    unwrap_or_panic(primitives::checked_mul_i32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_div_i32(a: i32, b: i32) -> i32 {
    unwrap_or_panic(primitives::checked_div_i32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_rem_i32(a: i32, b: i32) -> i32 {
    unwrap_or_panic(primitives::checked_rem_i32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_neg_i32(a: i32) -> i32 {
    unwrap_or_panic(primitives::checked_neg_i32(a))
}

#[no_mangle]
pub extern "C" fn vyak_rt_checked_add_u64(a: u64, b: u64) -> u64 {
    unwrap_or_panic(primitives::checked_add_u64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_sub_u64(a: u64, b: u64) -> u64 {
    unwrap_or_panic(primitives::checked_sub_u64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_mul_u64(a: u64, b: u64) -> u64 {
    unwrap_or_panic(primitives::checked_mul_u64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_div_u64(a: u64, b: u64) -> u64 {
    unwrap_or_panic(primitives::checked_div_u64(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_rem_u64(a: u64, b: u64) -> u64 {
    unwrap_or_panic(primitives::checked_rem_u64(a, b))
}

#[no_mangle]
pub extern "C" fn vyak_rt_checked_add_u32(a: u32, b: u32) -> u32 {
    unwrap_or_panic(primitives::checked_add_u32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_sub_u32(a: u32, b: u32) -> u32 {
    unwrap_or_panic(primitives::checked_sub_u32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_mul_u32(a: u32, b: u32) -> u32 {
    unwrap_or_panic(primitives::checked_mul_u32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_div_u32(a: u32, b: u32) -> u32 {
    unwrap_or_panic(primitives::checked_div_u32(a, b))
}
#[no_mangle]
pub extern "C" fn vyak_rt_checked_rem_u32(a: u32, b: u32) -> u32 {
    unwrap_or_panic(primitives::checked_rem_u32(a, b))
}

/// Cryptographically wipes `len` bytes starting at `ptr` using volatile writes
/// and a full compiler fence so optimizing backends cannot eliminate the wipe.
///
/// # Safety
/// `ptr` must be null or point to a writable region of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_zeroize_buf(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        // SAFETY: Caller guarantees `ptr` points to a writable buffer of at least `len` bytes.
        unsafe {
            for i in 0..len {
                std::ptr::write_volatile(ptr.add(i), 0u8);
            }
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Cryptographically wipes `count` `i64` words starting at `ptr` using volatile
/// writes and a compiler fence (Anti-DSE barrier for heap structs/arrays/slots).
///
/// # Safety
/// `ptr` must be null or point to writable memory covering at least `count` `i64` words.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_zeroize_words(ptr: *mut i64, count: usize) {
    if !ptr.is_null() && count > 0 {
        // SAFETY: Caller guarantees `ptr` points to writable `count` `i64` words.
        unsafe {
            for i in 0..count {
                std::ptr::write_volatile(ptr.add(i), 0i64);
            }
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Cryptographically wipes a heap `VyakStr`/`Bytes` header and its backing bytes
/// using volatile writes and a compiler fence.
///
/// # Safety
/// `s` must be null or point to a valid mutable `VyakStr` in the runtime arena.
#[no_mangle]
pub unsafe extern "C" fn vyak_rt_zeroize_str(s: *mut VyakStr) {
    if !s.is_null() {
        // SAFETY: `s` points to an initialized mutable `VyakStr` in `BumpArena`, and its
        // backing slice (`ptr`, `len`) was allocated by runtime constructors in `BumpArena`.
        unsafe {
            let ptr = (*s).ptr as *mut u8;
            let len = (*s).len;
            if !ptr.is_null() && len > 0 {
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0u8);
                }
            }
            let ptr_slot = (&mut (*s).ptr) as *mut _ as *mut usize;
            std::ptr::write_volatile(ptr_slot, 0usize);
            std::ptr::write_volatile(&mut (*s).len, 0usize);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Anti-DSE scalar sink that forces registers/values derived from `@secret`
/// locals to remain observable across an opaque C-ABI boundary before exit.
#[no_mangle]
pub extern "C" fn vyak_rt_zeroize_scalar(val: i64) {
    let mut slot = val;
    // SAFETY: `&mut slot` is a valid stack slot whose volatile overwrite scrubs the temporary copy.
    unsafe {
        std::ptr::write_volatile(&mut slot, 0i64);
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_parse_raw(s: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::json::json_parse_result(read_vyak_str(s));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_field_raw(s: *const VyakStr, key: *const VyakStr) -> *mut VyakStr {
    let out = vyak_span::json::json_field_result(read_vyak_str(s), read_vyak_str(key));
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_http_request(
    method: *const VyakStr,
    url: *const VyakStr,
    headers: *const VyakStr,
    body: *const VyakStr,
) -> *mut VyakStr {
    let out = vyak_span::net::http_request(
        read_vyak_str(method),
        read_vyak_str(url),
        read_vyak_str(headers),
        read_vyak_str(body),
    );
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_sha3_512(s: *const VyakStr) -> *mut VyakStr {
    let hex = vyak_span::pqc::sha3_512_hex(read_vyak_bytes(s));
    alloc_vyak_str_from_slice(hex.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_hybrid_pk(seed: *const VyakStr) -> *mut VyakStr {
    let mut kp = vyak_span::pqc::hybrid_keygen(read_vyak_str(seed));
    let out = format!("{}:{}", kp.pk_ed25519, kp.pk_slh_dsa);
    kp.sk_ed25519.clear();
    kp.sk_slh_dsa.clear();
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_hybrid_sk(seed: *const VyakStr) -> *mut VyakStr {
    let mut kp = vyak_span::pqc::hybrid_keygen(read_vyak_str(seed));
    let out = format!("{}:{}", kp.sk_ed25519, kp.sk_slh_dsa);
    kp.sk_ed25519.clear();
    kp.sk_slh_dsa.clear();
    alloc_vyak_str_from_slice(out.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_hybrid_sign(
    sk_pair: *const VyakStr,
    msg: *const VyakStr,
) -> *mut VyakStr {
    let pair = read_vyak_str(sk_pair);
    let Some((sk_ed, sk_slh)) = pair.split_once(':') else {
        panic_str("vyak_rt_pqc_hybrid_sign: invalid secret key pair");
    };
    match vyak_span::pqc::hybrid_sign(sk_ed, sk_slh, read_vyak_bytes(msg)) {
        Ok(sig) => alloc_vyak_str_from_slice(sig.as_bytes()),
        Err(e) => panic_str(e),
    }
}

#[no_mangle]
pub extern "C" fn vyak_rt_pqc_hybrid_verify(
    pk_pair: *const VyakStr,
    msg: *const VyakStr,
    sig: *const VyakStr,
) -> u8 {
    let pair = read_vyak_str(pk_pair);
    let Some((pk_ed, pk_slh)) = pair.split_once(':') else {
        return 0;
    };
    if vyak_span::pqc::hybrid_verify(pk_ed, pk_slh, read_vyak_bytes(msg), read_vyak_str(sig)) {
        1
    } else {
        0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum VyakRtKey {
    Signed(i64),
    Unsigned(u64),
    Bytes(Vec<u8>),
}

impl VyakRtKey {
    fn from_raw(key_kind: i64, raw: i64) -> Self {
        match key_kind {
            2 => {
                let ptr = raw as usize as *const VyakStr;
                Self::Bytes(read_vyak_bytes(ptr).to_vec())
            }
            1 => Self::Unsigned(raw as u64),
            _ => Self::Signed(raw),
        }
    }

    fn to_raw_i64(&self) -> i64 {
        match self {
            Self::Signed(v) => *v,
            Self::Unsigned(v) => *v as i64,
            Self::Bytes(b) => alloc_vyak_str_from_slice(b) as usize as i64,
        }
    }
}

struct VyMapEntry {
    key_kind: i64,
    entries: BTreeMap<VyakRtKey, i64>,
}

struct VyMapStore {
    next_id: i64,
    maps: BTreeMap<i64, VyMapEntry>,
}

struct VySetEntry {
    key_kind: i64,
    items: BTreeSet<VyakRtKey>,
}

struct VySetStore {
    next_id: i64,
    sets: BTreeMap<i64, VySetEntry>,
}

fn map_store() -> &'static Mutex<VyMapStore> {
    static STORE: OnceLock<Mutex<VyMapStore>> = OnceLock::new();
    STORE.get_or_init(|| {
        Mutex::new(VyMapStore {
            next_id: 1,
            maps: BTreeMap::new(),
        })
    })
}

fn set_store() -> &'static Mutex<VySetStore> {
    static STORE: OnceLock<Mutex<VySetStore>> = OnceLock::new();
    STORE.get_or_init(|| {
        Mutex::new(VySetStore {
            next_id: 1,
            sets: BTreeMap::new(),
        })
    })
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_new(key_kind: i64) -> i64 {
    let mut store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let id = store.next_id;
    store.next_id += 1;
    store.maps.insert(
        id,
        VyMapEntry {
            key_kind,
            entries: BTreeMap::new(),
        },
    );
    id
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_insert(handle: i64, key_raw: i64, val_raw: i64) {
    let mut store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get_mut(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, key_raw);
    entry.entries.insert(key, val_raw);
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_get(handle: i64, key_raw: i64) -> i64 {
    let store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, key_raw);
    *entry
        .entries
        .get(&key)
        .unwrap_or_else(|| panic_str("map_get: key not found"))
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_get_or(handle: i64, key_raw: i64, fallback_raw: i64) -> i64 {
    let store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, key_raw);
    entry.entries.get(&key).copied().unwrap_or(fallback_raw)
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_remove(handle: i64, key_raw: i64) -> u8 {
    let mut store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get_mut(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, key_raw);
    u8::from(entry.entries.remove(&key).is_some())
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_contains(handle: i64, key_raw: i64) -> u8 {
    let store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, key_raw);
    u8::from(entry.entries.contains_key(&key))
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_len(handle: i64) -> i64 {
    let store = map_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
    let entry = store
        .maps
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
    entry.entries.len() as i64
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_keys(handle: i64) -> *mut VyakVec {
    let keys: Vec<VyakRtKey> = {
        let store = map_store()
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
        let entry = store
            .maps
            .get(&handle)
            .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
        entry.entries.keys().cloned().collect()
    };
    let vec_ptr = vyak_rt_vec_new(keys.len());
    for k in keys {
        let raw = k.to_raw_i64();
        // SAFETY: `vec_ptr` was allocated by `vyak_rt_vec_new` immediately above.
        unsafe { vyak_rt_vec_push(vec_ptr, raw) };
    }
    vec_ptr
}

#[no_mangle]
pub extern "C" fn vyak_rt_map_values(handle: i64) -> *mut VyakVec {
    let vals: Vec<i64> = {
        let store = map_store()
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
        let entry = store
            .maps
            .get(&handle)
            .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
        entry.entries.values().copied().collect()
    };
    let vec_ptr = vyak_rt_vec_new(vals.len());
    for v in vals {
        // SAFETY: `vec_ptr` was allocated by `vyak_rt_vec_new` immediately above.
        unsafe { vyak_rt_vec_push(vec_ptr, v) };
    }
    vec_ptr
}

#[no_mangle]
pub extern "C" fn vyak_rt_json_serialize_map(handle: i64) -> *mut VyakStr {
    let pairs: Vec<(VyakRtKey, i64)> = {
        let store = map_store()
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("map store poisoned: {e}")));
        let entry = store
            .maps
            .get(&handle)
            .unwrap_or_else(|| panic_str(&format!("unknown Map handle {handle}")));
        entry.entries.iter().map(|(k, v)| (k.clone(), *v)).collect()
    };
    let mut btree = BTreeMap::new();
    for (k, v_raw) in pairs {
        let k_str = match k {
            VyakRtKey::Bytes(b) => String::from_utf8_lossy(&b).into_owned(),
            VyakRtKey::Signed(n) => n.to_string(),
            VyakRtKey::Unsigned(u) => u.to_string(),
        };
        let v_str = read_vyak_str(v_raw as usize as *const VyakStr).to_string();
        btree.insert(k_str, v_str);
    }
    let serialized = vyak_span::json::json_serialize_str_map(&btree);
    alloc_vyak_str_from_slice(serialized.as_bytes())
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_new(key_kind: i64) -> i64 {
    let mut store = set_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
    let id = store.next_id;
    store.next_id += 1;
    store.sets.insert(
        id,
        VySetEntry {
            key_kind,
            items: BTreeSet::new(),
        },
    );
    id
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_insert(handle: i64, item_raw: i64) -> u8 {
    let mut store = set_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
    let entry = store
        .sets
        .get_mut(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Set handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, item_raw);
    u8::from(entry.items.insert(key))
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_remove(handle: i64, item_raw: i64) -> u8 {
    let mut store = set_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
    let entry = store
        .sets
        .get_mut(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Set handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, item_raw);
    u8::from(entry.items.remove(&key))
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_contains(handle: i64, item_raw: i64) -> u8 {
    let store = set_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
    let entry = store
        .sets
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Set handle {handle}")));
    let key = VyakRtKey::from_raw(entry.key_kind, item_raw);
    u8::from(entry.items.contains(&key))
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_len(handle: i64) -> i64 {
    let store = set_store()
        .lock()
        .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
    let entry = store
        .sets
        .get(&handle)
        .unwrap_or_else(|| panic_str(&format!("unknown Set handle {handle}")));
    entry.items.len() as i64
}

#[no_mangle]
pub extern "C" fn vyak_rt_set_values(handle: i64) -> *mut VyakVec {
    let items: Vec<VyakRtKey> = {
        let store = set_store()
            .lock()
            .unwrap_or_else(|e| panic_str(&format!("set store poisoned: {e}")));
        let entry = store
            .sets
            .get(&handle)
            .unwrap_or_else(|| panic_str(&format!("unknown Set handle {handle}")));
        entry.items.iter().cloned().collect()
    };
    let vec_ptr = vyak_rt_vec_new(items.len());
    for item in items {
        let raw = item.to_raw_i64();
        // SAFETY: `vec_ptr` was allocated by `vyak_rt_vec_new` immediately above.
        unsafe { vyak_rt_vec_push(vec_ptr, raw) };
    }
    vec_ptr
}

#[cfg(test)]
mod tests {
    #[test]
    fn zeroize_functions_scrub_memory_and_survive_barriers() {
        let mut raw_buf = [0xAAu8; 32];
        // SAFETY: `raw_buf` is a live 32-byte mutable buffer.
        unsafe {
            super::vyak_rt_zeroize_buf(raw_buf.as_mut_ptr(), raw_buf.len());
        }
        assert!(raw_buf.iter().all(|&b| b == 0));

        let mut words = [0x1122_3344_5566_7788i64; 4];
        // SAFETY: `words` is a live 4-word mutable buffer.
        unsafe {
            super::vyak_rt_zeroize_words(words.as_mut_ptr(), words.len());
        }
        assert!(words.iter().all(|&w| w == 0));

        let s_ptr = super::alloc_vyak_str_from_slice(b"top_secret_key_material");
        assert!(!s_ptr.is_null());
        // SAFETY: `s_ptr` was just allocated by `alloc_vyak_str_from_slice` with valid heap slice.
        let (buf_ptr, buf_len) = unsafe { ((*s_ptr).ptr, (*s_ptr).len) };
        assert_eq!(buf_len, b"top_secret_key_material".len());
        // SAFETY: `s_ptr` is a mutable `VyakStr` allocated in `BumpArena`.
        unsafe {
            super::vyak_rt_zeroize_str(s_ptr);
        }
        // SAFETY: `buf_ptr` points into BumpArena which remains allocated for the test process.
        unsafe {
            assert_eq!((*s_ptr).len, 0);
            assert!((*s_ptr).ptr.is_null());
            let wiped = std::slice::from_raw_parts(buf_ptr, buf_len);
            assert!(wiped.iter().all(|&b| b == 0));
        }

        super::vyak_rt_zeroize_scalar(0x7FFF_DEAD_BEEFi64);
    }
    use super::*;

    #[test]
    fn rt01_arena_region_alloc_and_o1_reset() {
        let mut arena = BumpArena::new();
        let m0 = arena.checkpoint();
        let p1 = arena.alloc_raw(64, 8);
        let p2 = arena.alloc_raw(128, 16);
        assert!(!p1.is_null() && !p2.is_null());
        assert_eq!((p2 as usize) % 16, 0);
        arena.reset_to(m0);
        assert_eq!(arena.checkpoint(), m0);
    }

    #[test]
    fn rt01_vec_str_and_file_io_c_abi() {
        let mark = vyak_rt_region_enter();
        let v = vyak_rt_vec_new(2);
        // SAFETY: `v` was returned by `vyak_rt_vec_new` and is valid in the active arena region.
        unsafe {
            vyak_rt_vec_push(v, 10);
            vyak_rt_vec_push(v, 20);
            vyak_rt_vec_push(v, 30);
            assert_eq!(vyak_rt_vec_len(v), 3);
            assert_eq!(vyak_rt_vec_get(v, 2), 30);
            assert_eq!(vyak_rt_vec_pop(v), 30);
            assert_eq!(vyak_rt_vec_len(v), 2);
            vyak_rt_vec_clear(v);
            assert_eq!(vyak_rt_vec_len(v), 0);
        }

        // SAFETY: Static byte slices remain valid for the duration of the copy.
        let (a, b, c) = unsafe {
            let a = vyak_rt_str_from_parts(b"hello ".as_ptr(), 6);
            let b = vyak_rt_str_from_parts(b"vyak".as_ptr(), 4);
            let c = vyak_rt_str_concat(a, b);
            assert_eq!(vyak_rt_str_len(c), 10);
            assert_eq!(read_vyak_str(c), "hello vyak");
            (a, b, c)
        };
        let _ = (a, b);

        let tmp = std::env::temp_dir().join("vyak_rt_io_test.txt");
        let tmp_str = tmp.to_string_lossy();
        // SAFETY: `tmp_str` bytes are valid for `tmp_str.len()`.
        let p_hdr = unsafe { vyak_rt_str_from_parts(tmp_str.as_ptr(), tmp_str.len()) };
        vyak_rt_write_file(p_hdr, c);
        let read_back = vyak_rt_read_file(p_hdr);
        assert_eq!(vyak_rt_str_eq(read_back, c), 1);
        let _ = std::fs::remove_file(&tmp);

        let b = vyak_rt_bytes_from_str(c);
        let h = vyak_rt_bytes_to_hex(b);
        let b2 = vyak_rt_bytes_from_hex(h);
        let s2 = vyak_rt_bytes_to_str(b2);
        assert_eq!(read_vyak_str(h), "68656c6c6f207679616b");
        assert_eq!(vyak_rt_str_eq(s2, c), 1);

        vyak_rt_region_exit(mark);
    }

    #[test]
    fn rt03_checked_ops_and_ryu_primitives() {
        assert_eq!(vyak_rt_checked_add_i64(40, 2), 42);
        assert_eq!(vyak_rt_checked_mul_i32(6, 7), 42);
        assert_eq!(primitives::format_f64(-0.0), "0.0");
    }

    extern "C" fn test_pingpong_worker(env_ptr: i64) -> i64 {
        let words = env_ptr as *const i64;
        // SAFETY: Test passes pointer to 2-word `[ch_in, ch_out]` stack array valid for scope duration.
        let (ch_in, ch_out) = unsafe { (*words, *words.add(1)) };
        let v = vyak_rt_chan_recv(ch_in);
        vyak_rt_yield();
        vyak_rt_chan_send(ch_out, v * 2);
        v + 10
    }

    #[test]
    fn deterministic_baton_scheduler_and_clock_rng() {
        let mark = vyak_rt_region_enter();
        let sid = vyak_rt_scope_enter();
        let ch_in = vyak_rt_chan_new(1);
        let ch_out = vyak_rt_chan_new(1);
        let env = [ch_in, ch_out];
        let t = vyak_rt_spawn(sid, test_pingpong_worker as usize, env.as_ptr() as i64);
        vyak_rt_chan_send(ch_in, 21);
        let echoed = vyak_rt_chan_recv(ch_out);
        let joined = vyak_rt_join(t);
        vyak_rt_scope_exit(sid);
        assert_eq!(echoed, 42);
        assert_eq!(joined, 31);

        let t0 = vyak_rt_clock_now_ns();
        let t1 = vyak_rt_clock_now_ns();
        assert!(t0 > 0 && t1 >= t0);
        let _r1 = vyak_rt_rng_i64();
        let _r2 = vyak_rt_rng_i64();
        vyak_rt_region_exit(mark);
    }
}
