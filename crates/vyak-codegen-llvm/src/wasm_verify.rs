//! Pure-Rust structural and bytecode validator for emitted `wasm32-wasip1` modules (`#![forbid(unsafe_code)]`).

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
            .ok_or_else(|| format!("unexpected EOF at offset {}", self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "length overflow".to_string())?;
        if end > self.bytes.len() {
            return Err(format!(
                "truncated slice at offset {} (need {}, have {})",
                self.pos,
                len,
                self.remaining()
            ));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_uleb(&mut self) -> Result<u32, String> {
        let mut val = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.read_byte()?;
            if shift >= 35 {
                return Err(format!("overlong LEB128 u32 at offset {}", self.pos));
            }
            val |= u32::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    }

    fn skip_sleb(&mut self, max_bits: u32) -> Result<(), String> {
        let mut shift = 0u32;
        loop {
            let b = self.read_byte()?;
            if shift >= max_bits + 7 {
                return Err(format!("overlong SLEB128 at offset {}", self.pos));
            }
            shift += 7;
            if (b & 0x80) == 0 {
                return Ok(());
            }
        }
    }

    fn read_str(&mut self) -> Result<&'a str, String> {
        let len = self.read_uleb()? as usize;
        let raw = self.read_bytes(len)?;
        std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8 string: {e}"))
    }
}

fn check_valtype(b: u8) -> Result<(), String> {
    match b {
        0x7c..=0x7f => Ok(()),
        _ => Err(format!("invalid WASM valtype 0x{b:02x}")),
    }
}

fn skip_init_expr(r: &mut Reader<'_>, num_globals: u32) -> Result<(), String> {
    loop {
        let op = r.read_byte()?;
        match op {
            0x0b => return Ok(()),
            0x41 => {
                r.skip_sleb(32)?;
            }
            0x42 => {
                r.skip_sleb(64)?;
            }
            0x43 => {
                r.read_bytes(4)?;
            }
            0x44 => {
                r.read_bytes(8)?;
            }
            0x23 => {
                let g = r.read_uleb()?;
                if g >= num_globals {
                    return Err(format!("init expr global.get {g} out of range"));
                }
            }
            other => {
                return Err(format!(
                    "unsupported opcode 0x{other:02x} in constant init expr"
                ));
            }
        }
    }
}

/// Validates structural framing, type/function/import/global/element/data indices,
/// and bytecode instruction/block-nesting integrity of a `wasm32-wasip1` binary.
pub fn validate_wasm32_module(wasm: &[u8]) -> Result<(), String> {
    if wasm.len() < 8 || &wasm[0..8] != b"\0asm\x01\x00\x00\x00" {
        return Err("invalid WASM magic or version".to_string());
    }
    let mut r = Reader::new(&wasm[8..]);
    let mut last_sec = 0u8;

    let mut type_params: Vec<u32> = Vec::new();
    let mut imported_funcs = 0u32;
    let mut func_type_indices: Vec<u32> = Vec::new();
    let mut num_tables = 0u32;
    let mut num_memories = 0u32;
    let mut num_globals = 0u32;

    while r.remaining() > 0 {
        let sec_id = r.read_byte()?;
        let sec_len = r.read_uleb()? as usize;
        let payload = r.read_bytes(sec_len)?;
        if sec_id != 0 {
            if sec_id <= last_sec || sec_id > 12 {
                return Err(format!(
                    "invalid or out-of-order section {sec_id} after {last_sec}"
                ));
            }
            last_sec = sec_id;
        }
        let mut s = Reader::new(payload);
        match sec_id {
            0 => continue,
            1 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let form = s.read_byte()?;
                    if form != 0x60 {
                        return Err(format!("invalid functype form 0x{form:02x}"));
                    }
                    let pcount = s.read_uleb()?;
                    for _ in 0..pcount {
                        check_valtype(s.read_byte()?)?;
                    }
                    let rcount = s.read_uleb()?;
                    for _ in 0..rcount {
                        check_valtype(s.read_byte()?)?;
                    }
                    type_params.push(pcount);
                }
            }
            2 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let _module = s.read_str()?;
                    let _name = s.read_str()?;
                    let kind = s.read_byte()?;
                    match kind {
                        0x00 => {
                            let tidx = s.read_uleb()?;
                            if (tidx as usize) >= type_params.len() {
                                return Err(format!("import func type {tidx} out of range"));
                            }
                            imported_funcs += 1;
                        }
                        0x01 => {
                            let _elem = s.read_byte()?;
                            let flags = s.read_byte()?;
                            s.read_uleb()?;
                            if flags == 0x01 {
                                s.read_uleb()?;
                            }
                            num_tables += 1;
                        }
                        0x02 => {
                            let flags = s.read_byte()?;
                            s.read_uleb()?;
                            if flags == 0x01 {
                                s.read_uleb()?;
                            }
                            num_memories += 1;
                        }
                        0x03 => {
                            check_valtype(s.read_byte()?)?;
                            let _mutability = s.read_byte()?;
                            num_globals += 1;
                        }
                        _ => return Err(format!("unknown import kind 0x{kind:02x}")),
                    }
                }
            }
            3 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let tidx = s.read_uleb()?;
                    if (tidx as usize) >= type_params.len() {
                        return Err(format!("function type {tidx} out of range"));
                    }
                    func_type_indices.push(tidx);
                }
            }
            4 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let elem = s.read_byte()?;
                    if elem != 0x70 {
                        return Err(format!("unsupported table elemtype 0x{elem:02x}"));
                    }
                    let flags = s.read_byte()?;
                    s.read_uleb()?;
                    if flags == 0x01 {
                        s.read_uleb()?;
                    }
                    num_tables += 1;
                }
            }
            5 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let flags = s.read_byte()?;
                    s.read_uleb()?;
                    if flags == 0x01 {
                        s.read_uleb()?;
                    }
                    num_memories += 1;
                }
            }
            6 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    check_valtype(s.read_byte()?)?;
                    let mutability = s.read_byte()?;
                    if mutability > 1 {
                        return Err(format!("invalid global mutability {mutability}"));
                    }
                    skip_init_expr(&mut s, num_globals)?;
                    num_globals += 1;
                }
            }
            7 => {
                let total_funcs = imported_funcs + func_type_indices.len() as u32;
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let _name = s.read_str()?;
                    let kind = s.read_byte()?;
                    let idx = s.read_uleb()?;
                    match kind {
                        0x00 if idx >= total_funcs => {
                            return Err(format!("export func {idx} >= {total_funcs}"))
                        }
                        0x01 if idx >= num_tables => {
                            return Err(format!("export table {idx} >= {num_tables}"))
                        }
                        0x02 if idx >= num_memories => {
                            return Err(format!("export memory {idx} >= {num_memories}"))
                        }
                        0x03 if idx >= num_globals => {
                            return Err(format!("export global {idx} >= {num_globals}"))
                        }
                        0x00..=0x03 => {}
                        _ => return Err(format!("invalid export kind 0x{kind:02x}")),
                    }
                }
            }
            9 => {
                let total_funcs = imported_funcs + func_type_indices.len() as u32;
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let tbl_idx = s.read_uleb()?;
                    if tbl_idx >= num_tables {
                        return Err(format!("element table {tbl_idx} >= {num_tables}"));
                    }
                    skip_init_expr(&mut s, num_globals)?;
                    let fn_cnt = s.read_uleb()?;
                    for _ in 0..fn_cnt {
                        let fidx = s.read_uleb()?;
                        if fidx >= total_funcs {
                            return Err(format!("element func {fidx} >= {total_funcs}"));
                        }
                    }
                }
            }
            10 => {
                let total_funcs = imported_funcs + func_type_indices.len() as u32;
                let count = s.read_uleb()? as usize;
                if count != func_type_indices.len() {
                    return Err(format!(
                        "code section count {} != function section count {}",
                        count,
                        func_type_indices.len()
                    ));
                }
                for (fn_offset, &tidx) in func_type_indices.iter().enumerate() {
                    let body_len = s.read_uleb()? as usize;
                    let body = s.read_bytes(body_len)?;
                    let param_cnt = type_params[tidx as usize];
                    validate_fn_body(
                        fn_offset,
                        body,
                        param_cnt,
                        total_funcs,
                        type_params.len() as u32,
                        num_globals,
                        num_memories,
                    )?;
                }
            }
            11 => {
                let count = s.read_uleb()?;
                for _ in 0..count {
                    let mem_idx = s.read_uleb()?;
                    if mem_idx >= num_memories {
                        return Err(format!("data segment memory {mem_idx} >= {num_memories}"));
                    }
                    skip_init_expr(&mut s, num_globals)?;
                    let data_len = s.read_uleb()? as usize;
                    s.read_bytes(data_len)?;
                }
            }
            other => {
                return Err(format!("unexpected WASM section id {other}"));
            }
        }
        if s.remaining() != 0 {
            return Err(format!(
                "section {sec_id} has {} trailing unparsed bytes",
                s.remaining()
            ));
        }
    }

    Ok(())
}

fn validate_fn_body(
    fn_offset: usize,
    body: &[u8],
    param_cnt: u32,
    total_funcs: u32,
    total_types: u32,
    total_globals: u32,
    total_memories: u32,
) -> Result<(), String> {
    let mut b = Reader::new(body);
    let local_groups = b.read_uleb()?;
    let mut local_cnt = 0u32;
    for _ in 0..local_groups {
        let n = b.read_uleb()?;
        check_valtype(b.read_byte()?)?;
        local_cnt = local_cnt
            .checked_add(n)
            .ok_or_else(|| format!("local count overflow in fn {fn_offset}"))?;
    }
    let total_locals = param_cnt
        .checked_add(local_cnt)
        .ok_or_else(|| format!("total locals overflow in fn {fn_offset}"))?;

    // Function body itself opens depth 1 (`end` at bottom brings depth to 0).
    let mut block_stack: Vec<u8> = vec![0x02];
    while !block_stack.is_empty() {
        let op = b
            .read_byte()
            .map_err(|e| format!("in fn {fn_offset} bytecode: {e}"))?;
        let depth = block_stack.len() as u32 - 1;
        match op {
            0x00 | 0x01 | 0x0f | 0x1a | 0x1b => {}
            0x02..=0x04 => {
                let bt = b.read_byte()?;
                if bt != 0x40 {
                    check_valtype(bt)?;
                }
                block_stack.push(op);
            }
            0x05 => {
                if block_stack.last().copied() != Some(0x04) {
                    return Err(format!("in fn {fn_offset}: `else` without matching `if`"));
                }
                if let Some(top) = block_stack.last_mut() {
                    *top = 0x02;
                }
            }
            0x0b => {
                block_stack.pop();
            }
            0x0c | 0x0d => {
                let lbl = b.read_uleb()?;
                if lbl > depth {
                    return Err(format!(
                        "in fn {fn_offset}: branch label {lbl} > block depth {depth}"
                    ));
                }
            }
            0x0e => {
                let cnt = b.read_uleb()?;
                for _ in 0..=cnt {
                    let lbl = b.read_uleb()?;
                    if lbl > depth {
                        return Err(format!(
                            "in fn {fn_offset}: br_table label {lbl} > block depth {depth}"
                        ));
                    }
                }
            }
            0x10 => {
                let fidx = b.read_uleb()?;
                if fidx >= total_funcs {
                    return Err(format!(
                        "in fn {fn_offset}: call target {fidx} >= {total_funcs}"
                    ));
                }
            }
            0x11 => {
                let tidx = b.read_uleb()?;
                let tbl = b.read_byte()?;
                if tidx >= total_types || tbl != 0x00 {
                    return Err(format!(
                        "in fn {fn_offset}: invalid call_indirect ({tidx}, {tbl})"
                    ));
                }
            }
            0x20..=0x22 => {
                let lidx = b.read_uleb()?;
                if lidx >= total_locals {
                    return Err(format!(
                        "in fn {fn_offset}: local index {lidx} >= {total_locals}"
                    ));
                }
            }
            0x23 | 0x24 => {
                let gidx = b.read_uleb()?;
                if gidx >= total_globals {
                    return Err(format!(
                        "in fn {fn_offset}: global index {gidx} >= {total_globals}"
                    ));
                }
            }
            0x28..=0x3e => {
                let _align = b.read_uleb()?;
                let _offset = b.read_uleb()?;
            }
            0x3f | 0x40 => {
                let mem = b.read_byte()?;
                if mem != 0x00 || total_memories == 0 {
                    return Err(format!("in fn {fn_offset}: invalid memory op index {mem}"));
                }
            }
            0x41 => {
                b.skip_sleb(32)?;
            }
            0x42 => {
                b.skip_sleb(64)?;
            }
            0x43 => {
                b.read_bytes(4)?;
            }
            0x44 => {
                b.read_bytes(8)?;
            }
            0x45..=0xc4 => {}
            0xfc => {
                let sub = b.read_uleb()?;
                if sub != 0x0b {
                    return Err(format!(
                        "in fn {fn_offset}: unsupported 0xfc sub-opcode 0x{sub:02x}"
                    ));
                }
                let mem = b.read_byte()?;
                if mem != 0x00 || total_memories == 0 {
                    return Err(format!(
                        "in fn {fn_offset}: invalid memory.fill index {mem}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "in fn {fn_offset}: unsupported/unknown opcode 0x{other:02x}"
                ));
            }
        }
    }
    if b.remaining() != 0 {
        return Err(format!(
            "in fn {fn_offset}: {} trailing bytes after final `end`",
            b.remaining()
        ));
    }
    Ok(())
}
