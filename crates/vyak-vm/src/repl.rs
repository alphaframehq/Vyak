use crate::run_source;
use vyak_span::Diagnostic;

/// Stateful library REPL session accumulating declarations and statements across inputs.
#[derive(Debug, Default, Clone)]
pub struct ReplSession {
    top_items: Vec<String>,
    stmts: Vec<String>,
    counter: usize,
}

impl ReplSession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates one REPL line or block, persisting valid declarations/statements and returning stdout.
    pub fn eval(&mut self, input: &str) -> Result<String, Diagnostic> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(String::new());
        }

        let is_top = trimmed.starts_with("sutra ")
            || trimmed.starts_with("gana ")
            || trimmed.starts_with("pratyahara ")
            || trimmed.starts_with("const ")
            || trimmed.starts_with('@')
            || trimmed.starts_with("apavada ")
            || trimmed.starts_with("pratishedha(");

        let mut cand_top = self.top_items.clone();
        let mut cand_stmts = self.stmts.clone();
        let mut print_stmt = String::new();

        if is_top {
            cand_top.push(trimmed.to_string());
        } else if trimmed.ends_with(';') || trimmed.ends_with('}') {
            cand_stmts.push(trimmed.to_string());
        } else {
            // Bare expression: bind to a fresh temporary and print if non-unit
            self.counter += 1;
            let tmp = format!("__repl_{}", self.counter);
            let bind = format!("let {tmp} = {trimmed};");
            cand_stmts.push(bind);
            print_stmt = format!("println({tmp}:karana);");
        }

        let mut src = cand_top.join("\n");
        src.push_str("\nsutra main() -> unit {\n");
        for st in &cand_stmts {
            src.push_str("    ");
            src.push_str(st);
            src.push('\n');
        }
        if !print_stmt.is_empty() {
            src.push_str("    ");
            src.push_str(&print_stmt);
            src.push('\n');
        }
        src.push_str("}\n");

        let out = run_source("<repl>", &src)?;
        // Persist state only if compilation succeeded
        self.top_items = cand_top;
        self.stmts = cand_stmts;
        let mut combined = out.stdout;
        if !out.stderr.is_empty() {
            combined.push_str(&out.stderr);
        }
        Ok(combined)
    }
}
