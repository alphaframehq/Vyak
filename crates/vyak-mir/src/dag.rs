use crate::ir::{AccessRole, MirDag, MirDagNode};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use vyak_span::{Diagnostic, Span};

/// Computes deterministic topological order using ascending `decl_idx` tie-breaking (`[DG-01|P3a]`, `[DG-04|P3a]`).
/// Detects dependency cycles and fails with `E_DG01_CYCLE`.
pub fn topological_order(
    node_count: usize,
    edges: &[(usize, usize)],
    span: Span,
) -> Result<Vec<usize>, Diagnostic> {
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
    let mut indegree: Vec<usize> = vec![0; node_count];
    let mut seen: HashSet<(usize, usize)> = HashSet::new();

    for &(from, to) in edges {
        if from >= node_count || to >= node_count {
            continue;
        }
        if from == to {
            return Err(Diagnostic::error(
                "E_DG01_CYCLE",
                "self-referential cycle detected in basic-block Karaka DAG",
                Some(span),
            ));
        }
        if seen.insert((from, to)) {
            adj[from].push(to);
            indegree[to] += 1;
        }
    }

    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }

    let mut order = Vec::with_capacity(node_count);
    while let Some(Reverse(u)) = ready.pop() {
        order.push(u);
        for &v in &adj[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                ready.push(Reverse(v));
            }
        }
    }

    if order.len() != node_count {
        return Err(Diagnostic::error(
            "E_DG01_CYCLE",
            "dependency cycle detected in basic-block Karaka DAG",
            Some(span),
        ));
    }

    Ok(order)
}

/// Builds the canonical intra-block Karaka DAG (`[DG-01|P3a]`, `[DG-03|P3a]`, `[DG-04|P3a]`).
pub fn build_block_dag(nodes: &[MirDagNode], span: Span) -> Result<MirDag, Diagnostic> {
    #[derive(Default)]
    struct VarSync {
        last_write: Option<usize>,
        reads_since_write: Vec<usize>,
        last_consume: Option<usize>,
    }

    let mut edges: Vec<(usize, usize)> = Vec::new();
    let mut vars: HashMap<String, VarSync> = HashMap::new();
    let mut last_effect: Option<usize> = None;

    for (idx, node) in nodes.iter().enumerate() {
        // [DG-04|P3a] Sequential barrier across all Effectful statements ordered by decl_idx
        if node.is_effectful {
            if let Some(prev_eff) = last_effect {
                edges.push((prev_eff, idx));
            }
            last_effect = Some(idx);
        }

        // Group accesses within the same statement: if a statement both reads and writes/consumes
        // a variable (like `let x = x + 1;` or `y = x + y;`), intra-statement uses do not form
        // self-edges; only cross-statement edges (`from < idx`) are added.
        let mut stmt_updates: Vec<(&str, AccessRole)> = Vec::new();
        for acc in &node.accesses {
            let sync = vars.entry(acc.name.clone()).or_default();
            match acc.role {
                AccessRole::Def | AccessRole::KartaWrite => {
                    if let Some(w) = sync.last_write.filter(|&w| w != idx) {
                        edges.push((w, idx));
                    }
                    for &r in &sync.reads_since_write {
                        if r != idx {
                            edges.push((r, idx));
                        }
                    }
                    if let Some(c) = sync.last_consume.filter(|&c| c != idx) {
                        edges.push((c, idx));
                    }
                }
                AccessRole::KaranaRead | AccessRole::ApadanaSubView => {
                    if let Some(w) = sync.last_write.filter(|&w| w != idx) {
                        edges.push((w, idx));
                    }
                    if let Some(c) = sync.last_consume.filter(|&c| c != idx) {
                        edges.push((c, idx));
                    }
                }
                AccessRole::KarmaMove | AccessRole::SampradanaMove => {
                    if let Some(w) = sync.last_write.filter(|&w| w != idx) {
                        edges.push((w, idx));
                    }
                    for &r in &sync.reads_since_write {
                        if r != idx {
                            edges.push((r, idx));
                        }
                    }
                    if let Some(c) = sync.last_consume.filter(|&c| c != idx) {
                        edges.push((c, idx));
                    }
                }
            }
            stmt_updates.push((acc.name.as_str(), acc.role));
        }

        for (name, role) in stmt_updates {
            let sync = vars.entry(name.to_string()).or_default();
            match role {
                AccessRole::Def | AccessRole::KartaWrite => {
                    sync.reads_since_write.clear();
                    sync.last_write = Some(idx);
                    sync.last_consume = None;
                }
                AccessRole::KaranaRead | AccessRole::ApadanaSubView => {
                    if !sync.reads_since_write.contains(&idx) {
                        sync.reads_since_write.push(idx);
                    }
                }
                AccessRole::KarmaMove | AccessRole::SampradanaMove => {
                    sync.reads_since_write.clear();
                    sync.last_consume = Some(idx);
                }
            }
        }
    }

    let topo_order = topological_order(nodes.len(), &edges, span)?;
    Ok(MirDag {
        node_count: nodes.len(),
        edges,
        topo_order,
    })
}

impl MirDag {
    /// Partitions the DAG into parallel execution waves where nodes within the same wave
    /// have no mutual data or effect dependencies and are sorted by ascending `decl_idx`.
    pub fn parallel_waves(&self) -> Vec<Vec<usize>> {
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); self.node_count];
        let mut indegree: Vec<usize> = vec![0; self.node_count];
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        for &(from, to) in &self.edges {
            if from < self.node_count
                && to < self.node_count
                && from != to
                && seen.insert((from, to))
            {
                adj[from].push(to);
                indegree[to] += 1;
            }
        }

        let mut waves = Vec::new();
        let mut current: Vec<usize> = (0..self.node_count).filter(|&i| indegree[i] == 0).collect();
        current.sort_unstable();

        while !current.is_empty() {
            let mut next = Vec::new();
            for &u in &current {
                for &v in &adj[u] {
                    indegree[v] -= 1;
                    if indegree[v] == 0 {
                        next.push(v);
                    }
                }
            }
            next.sort_unstable();
            waves.push(current);
            current = next;
        }
        waves
    }
}
