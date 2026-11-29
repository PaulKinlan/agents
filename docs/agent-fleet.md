# Agent Fleet & Agent Anatomy

The Software Factory includes **22 implemented agents** across 7 SDLC lanes, adhering to a uniform directory contract under `agents/<name>/`.

## 1. Security & Vulnerability Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`threat-model`** | Observer (A) | Local | Mines git history, commit diffs, and issue records to generate `THREAT_MODEL.md` (trust boundaries, attack surfaces, bug-shape hints, and explicit non-threats). |
| **`secret-scan`** | Observer (A) | Both | Deterministic regex/`gitleaks` scan + model triage for high-entropy tokens, API keys, private keys, and cloud credentials. |
| **`vuln-discovery`** | Observer (A) | Local | Semantic attack-surface scanner guided by `THREAT_MODEL.md`. Identifies candidate vulnerabilities and models multi-hop exploit chains with high recall. |
| **`vuln-verify`** | Observer (A) | Local | **Adversarial verifier with zero shared context**. Prompted strictly to disprove findings by hunting for upstream sanitizers, auth gates, and framework protections. |
| **`vuln-triage`** | Observer (A) | Both | Deduplicates findings by root cause rather than symptom, evaluates reachability against `THREAT_MODEL.md`, and prepares findings for tracker promotion. |

## 2. Modern Web, UI/UX, Accessibility & Resilience Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`modern-web`** | Proposer (B) | Both | Audits HTML, CSS, and JS against `modern-web-guidance` to replace legacy JS/CSS workarounds with native Baseline Web APIs (`<dialog>`, Popover, Anchor Positioning, Container Queries, `:has()`, `:user-valid`, View Transitions, Scroll-Driven Animations). |
| **`ui-ux-audit`** | Proposer (B) | Both | Holistic UI & UX analyzer checking design token consistency, interactive states (`:focus-visible`, `:active`, `:disabled`), async loading/empty/error states, tap targets, dark mode (`light-dark()`), and typography. |
| **`accessibility`** | Observer (A) | Local | Scans HTML files and templates for 6 core WCAG 2.1 AA violation types (missing alt text, unlabelled buttons, missing `lang` attributes, `tabindex > 0`). |
| **`resilience`** | Proposer (B) | Both | Wraps `web-resilience-audit` and `web-resilience-fix` against 46 failure states (offline, `AbortSignal.timeout()`, storage quota errors, FOIT fonts, 3P script SPOFs, tab discard). |

## 3. Performance & Memory Optimizers Lane (Class B & C)

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`perf-review`** | Proposer (B) | Both | Inspects recent git commits and diffs for performance regressions (layout thrashing, sequential `await` waterfalls, render-blocking head assets, LCP/CLS media hazards) and outputs ready-to-apply fix diffs. |
| **`perf-hillclimb`** | Optimizer (C) | Local | Goal-directed optimizer paired with `lib/bench/runner.py`. Iteratively measures metrics, proposes single-step optimizations, verifies improvements, and records reverted dead ends in an append-only ledger. |
| **`memory-profile`** | Optimizer (C) | Local | Wraps `memory-leak-debugging` + DevTools MCP. Detects unbounded `Map`/`Set` caches, uncleaned event listeners, `setInterval` leaks, and undisconnected DOM observers. |
| **`bundle-size`** | Optimizer (C) | CI/Local | Measures countable raw/gzipped asset bytes against an append-only baseline. Recommends dynamic `import()` opportunities and budget caps. |

## 4. Inner-Loop Testing & Automated Patching Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`test-gap`** | Proposer (B) | Local | Measures test coverage deficit across source modules and synthesizes executable unit test skeletons using standard runners (`node:test`, `pytest`). |
| **`pr-fixer`** | Proposer (B) | Both | Synthesizes minimal, verified unified diff patches (`proposed_patches`) and branch proposals for active findings or failing CI checks without pushing to default branches. |

## 5. CI, Supply Chain & Repo Triage Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`issue-triage`** | Proposer (B) | CI/Local | Interfaces with GitHub Issues (`gh`) or Beads (`.beads/`). Verifies reproduction steps, flags duplicates, calculates severity, and proposes labels and maintainer triage comments. |
| **`deps-supply-chain`** | Observer (A) | Both | Combines `npm audit` with static import analysis to verify if reported CVEs are actually reachable in runtime code, filtering out dormant `devDependencies`. |

## 6. Ops, Documentation & Release Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`log-check`** | Observer (A) | Both | Inspects application, test, and server error logs, extracts stack traces, correlates them to source files, identifies root causes, and proposes defensive fixes. |
| **`docs-drift`** | Observer (A) | Both | Parses markdown documentation and cross-references actual code symbols, directory layouts, and CLI flags to detect stale docs. |
| **`docs-write`** | Proposer (B) | Both | Companion to `docs-drift` that generates exact markdown replacement patches (`proposed_markdown_patch`) to synchronize documentation. |
| **`release-notes`** | Proposer (B) | CI/Local | Mines commit history and merged PRs since the last release, synthesizing customer-facing release notes grouped into Features, Fixes, and Breaking Changes. |

## 7. Factory Meta-Assurance Lane

| Agent | Class | Plane | Description |
|---|---|---|---|
| **`qa-station`** | Observer (A) | Both | Meta-agent auditing precision (`1 - wontfix_rate`), duplicate clusters, remediation completeness, and anatomy contract compliance of all other agents in the fleet. |

---

## Anatomy of an Agent

Every station directory (`agents/<name>/`) contains four standard files:

- **`agent.yaml`** — Metadata declaring `class` (`observer`, `proposer`, `optimizer`), `plane` (`local`, `ci`, `both`), `containment`, `capabilities`, `short_circuit_empty` (`true` to skip the model when the pre-pass emits zero candidates), and `budget`.
- **`SKILL.md`** — Portable engine-agnostic prompt instructions (runs on `pi`, `claude`, and `antigravity`). Engine-specific flags live strictly in `lib/adapters/`.
- **`scripts/`** — Deterministic pre-pass scripts (`scan.py`, `mine_history.py`, etc.). Stdout is the redacted human/CI channel emitting only reader keys (`rule_id`, `path`, `line_number`, `severity`), `candidates`, and summary counts (or counts only if the payload is not a `candidates` list). `--output <file>` writes the raw local record.
- **`report.schema.json`** — JSON Schema validating the model's triage output.

### Containment Tiers & Sandboxing

`containment` acts as a hard ceiling on declared `capabilities` (`t0-readonly`, `t1-fetch` for outbound network, `t2-local` for file modifications, or `t3-sandbox` which is refused until a gVisor-class runner exists):

- Model sessions run `read-only`, except an agent declaring `write` under `t2-local` receives a disposable per-session git worktree (`worktree-write`) **only when OS-sandboxed** (`pi` under a working `bubblewrap`; `claude` is not kernel-confined so `write` always downgrades to `read-only`). The target checkout remains read-only and the collected session diff is the proposal.
- On Linux hosts with `bubblewrap` (`lib/sandbox.py`), runs execute inside a filesystem sandbox confining read access to the target and—when every model key in play is brokerable—inside an isolated network namespace (`--unshare-net`) where the only egress goes through the per-run allowlist proxy ([`lib/egress_proxy.py`](../lib/egress_proxy.py), [`lib/net_forward.py`](../lib/net_forward.py)) and API keys stay in the host credential broker ([`lib/credential_broker.py`](../lib/credential_broker.py)). Unisolatable network namespaces re-withhold declared `network` (`network-egress` reported not enforced).
- Where `bubblewrap` cannot run, a sandbox-confined engine **refuses** rather than degrading silently. `FACTORY_ALLOW_UNSANDBOXED=1` opts out only for a target manifest declaring both `trusted: true` and `visibility: private`, and the banner/`policy.json` record the opt-in. See [`THREAT_MODEL.md`](../THREAT_MODEL.md) §6.1 and §7.
