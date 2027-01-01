# RC1 blockers

**Hold release pending current evidence.** This register tracks the [7fb3596 audit](https://github.com/alphaframehq/Vyak/commit/7fb3596cc8043dc7e1dd72453b9a51317ef1f5b0). Source differences are observed. Their runtime effects require a reproduction. A narrower performance or packaging blocker limits the corresponding claim.

| ID and owner | Risk at the audited revision | Evidence required to close |
|---|---|---|
| P0-1 · Verification | The workflow is absent. The existing sign-off names another commit. Its backend record includes 9 of 19 fixtures. The CLI group `all` omits LLVM. | Current SHA, complete engine and optimization matrix, CI-01/02 negative controls, PANIC-01 first cause and independent Gate 7 evidence. |
| P0-2 · Compiler | LLVM and Wasm can evaluate the right operand of a boolean expression eagerly. Skipped work may trap or run an effect. | Clarify the rule and pass BOOL-01–04 for taken and skipped paths on all four engines. |
| P0-3 · Compiler | Integer casts and operations can disagree about the intended width, signedness and overflow. | Document casts and pass INT-01–04 plus PANIC-01 for folded and runtime-fed inputs. |
| P0-4 · Runtime | Native uses 2,048 ticks. VM, Wasm and ADR-012 use 16. Reset behavior also differs. | Pass SCHED-01–04 with normalized event order, progress, expected deadlock and replay checks. Review arena lifetimes before parallel execution. |
| P1-1 · Benchmarks | A later mismatch can escape the CLI check. Unequal JSON work, biased summaries and the missing C++ track weaken comparisons. | Pass BENCH-01/02 and JSON-01/02. Attach independently validated inputs and repeated same-host measurements before making a speed claim. |
| P1-2 · Release | Version labels and editor paths disagree. Channel handles need explicit ownership wording. | Verify a clean bundle, document component versions, resolve the editor link and test handle sharing versus payload moves. |

Use the [decision record](docs/engineering/RC1_DECISIONS.md) and [regression plan](docs/engineering/regression-plan.csv). For each closure, record the tested revision, supported configurations, result link and remaining exclusions. Retain the original finding. Mark a missing runner or unsupported combination explicitly.
