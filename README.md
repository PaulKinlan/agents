# The Software Factory

A schedulable fleet of 22 software-development-lifecycle (SDLC) agents that run **locally** under your developer session auth (`pi`, `claude`, `antigravity`) and **in CI** via GitHub Actions. Deterministic pre-pass scanners enumerate candidates; isolated model sessions triage, verify, and propose changes to `file`, `beads`, or `command` sinks.

Project site: [paulkinlan.github.io/agents](https://paulkinlan.github.io/agents/) (published from `docs/*.html` via [`.github/workflows/pages.yml`](.github/workflows/pages.yml)).

> [!IMPORTANT]
> **Highest-Privilege Component & Disclosure Policy:** This repository orchestrates API keys, tokens, and automated writes. Never use a model prompt as a containment boundary—sandbox isolation (`bubblewrap`, `--unshare-net`, host credential broker) and `agent.yaml` containment tiers enforce scope (`FACTORY_ALLOW_UNSANDBOXED=1` requires `trusted: true` and `visibility: private`). Findings file to `beads` automatically when configured; `--sink github-issues` is rejected for findings, and missing/invalid target `visibility` withholds high/critical findings fail-closed. See [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`AGENTS.md`](AGENTS.md).

## Quick Start

Requires **Python 3.9+** (CI runs 3.11+) and an authenticated AI CLI (`pi`, `claude`, or `antigravity`; plus `bd` or `gh` if using Beads or GitHub issue promotion).

```bash
# Inspect fleet & machine-actionable integration recipes
./factory list
./factory --agent
./factory integrate --section github-actions

# Run a single agent, a Factory Line (Andon Cord), or Class C hill-climber
./factory run secret-scan --target /path/to/repo
./factory line project-audit --target fauxmium
./factory hillclimb --target fauxmium --metric perf_hazard_score --goal 0

# Wire pre-commit secret scan (<150ms), skill symlinks, launchd schedules, or install globally
./factory hook install --all
./factory skills install
./factory schedule generate && ./factory schedule install --all
curl -fsSL https://raw.githubusercontent.com/PaulKinlan/agents/main/install.sh | bash
```

### Run in CI (GitHub Actions Composite Action)

```yaml
# .github/workflows/security.yml in a consumer repository (pin the action commit SHA)
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: paulkinlan/agents/.github/actions/factory@35ae9c5a428fbcab2c5bf3e1c2ced586db844f6c
        with:
          agent: secret-scan
          target: .
          model_api_key: ${{ secrets.GEMINI_API_KEY }}
```

### Targets & Sinks Overview

Targets live in `targets/<name>.yaml` (or pass `--target /path/to/repo` ad hoc with `file` default, or `--sink beads --visibility public|private`):
- **`file` (default):** Writes delta reports (`findings/<target>-latest.md`) and history (`findings/<target>-history.jsonl`).
- **`beads`:** Files medium+ findings directly into `beads_path`, deduped by `sha256` fingerprint excluding line numbers.
- **GitHub issues (`issue-triage` + `promote`):** Public issues are input-only; after applying `factory-approved`, `./factory promote` creates one linked bead.
- **`command`:** Streams redacted JSON Lines (`factory-sink/2`) to a custom tracker script.

## How It Works

```mermaid
flowchart TD
  subgraph Triggers["Triggers"]
    CLI["CLI (manual)"]
    SCHED["launchd (schedule)"]
    GHA["GitHub Actions (CI)"]
  end

  subgraph Factory["The Software Factory"]
    DISP["factory dispatcher"]
    PRE["Deterministic Pre-pass (scan.py, mine_history.py)"]
    ENG["Engine Adapter (pi, claude, antigravity)"]
    STORE["Findings Store (fingerprint, dedupe, lifecycle)"]
  end

  subgraph Targets["Target Codebase"]
    TGT["Target Repo (/path/to/project)"]
    TM["THREAT_MODEL.md"]
  end

  subgraph Sinks["Pluggable Sinks"]
    BD["Beads (.beads)"]
    GH["GitHub Issues (input triage and promote)"]
    FILE["Local Delta Reports"]
  end

  CLI --> DISP
  SCHED --> DISP
  GHA --> DISP
  DISP -->|"1. Enumerate"| PRE
  PRE -->|"Inspect"| TGT
  PRE -->|"Read scope"| TM
  PRE -->|"Candidates JSON"| DISP
  DISP -->|"2. Triage and Judge"| ENG
  ENG -->|"Execute SKILL.md"| TGT
  ENG -->|"Structured Findings"| DISP
  DISP -->|"3. Dedupe and Transition"| STORE
  STORE -->|"Active Beads"| BD
  STORE -->|"Approved promotion"| GH
  STORE -->|"Markdown Delta"| FILE
```

## Core Principles & 7-Lane Fleet

1. **Deterministic-first:** Static scanners (`gitleaks`, `npm audit`, `HTMLParser`, `check_docs.py`) enumerate; models triage and synthesize.
2. **Two-plane & isolated verification:** Portable `SKILL.md` definitions run locally or in CI; discovery (`vuln-discovery`) and adversarial verification (`vuln-verify`) run in separate sessions with zero shared context.
3. **Propose, don't apply & stable fingerprints:** Proposals land via PRs/patches/beads (`sha256` excluding line numbers) so humans keep merge control.

The fleet spans **22 agents** across 7 lanes: **Security & Vulnerability** (`threat-model`, `secret-scan`, `vuln-discovery`, `vuln-verify`, `vuln-triage`), **Modern Web & Resilience** (`modern-web`, `ui-ux-audit`, `accessibility`, `resilience`), **Performance & Memory** (`perf-review`, `perf-hillclimb`, `memory-profile`, `bundle-size`), **Testing & Patching** (`test-gap`, `pr-fixer`), **CI & Supply Chain** (`issue-triage`, `deps-supply-chain`), **Ops & Docs** (`log-check`, `docs-drift`, `docs-write`, `release-notes`), and **Meta-Assurance** (`qa-station`).

## Documentation Index

| Document | Contents |
|---|---|
| [Agent Fleet & Anatomy](docs/agent-fleet.md) | All 22 agents across 7 lanes, `agent.yaml` contract, containment tiers (`t0`–`t3`), bubblewrap/`--unshare-net`, and credential broker |
| [Targets, Sinks & Scheduling](docs/targets-sinks-and-scheduling.md) | `targets/<name>.yaml` fields, ad-hoc `--visibility`, `file`/`beads`/`command` sinks, `promote`, `qa-station`, `hillclimb`, `install.sh`, and `launchd` |
| [Retention, Lines & Layout](docs/retention-and-architecture.md) | `ENV_FAILURE` & Andon Cord behavior, `FACTORY_RUN_RETENTION` / `.active` bounds, tombstone semantics, and repository layout |
| [CI & Integration Guide](docs/INTEGRATION.md) | GitHub Actions composite action (`paulkinlan/agents/.github/actions/factory`), secrets, tool pinning, and workflow recipes |
| [Architecture Plan](docs/PLAN.md) & [Site Design](docs/DESIGN.md) | Master architectural design, Mythos analysis, build plan, and `docs/*.html` static site spec |
| [Gate Speed & Budgets](docs/speed.md) & [ADRs](docs/adr/0001-fast-gate-coverage-tiers.md) | Fast/full gate timing measurements, cost sharding, and coverage-tier architecture decisions |
| [Conventions](AGENTS.md), [Threat Model](THREAT_MODEL.md) & [Targets](targets/README.md) | Non-negotiable rules, security boundaries, and target visibility declarations |

## Run Artifact Retention & Ledger Contract

[`lib/retention.py`](lib/retention.py) bounds `runs/` (`FACTORY_RUN_RETENTION=20`, `FACTORY_RUN_RETENTION_AGE_DAYS=30`, `FACTORY_RUN_ACTIVE_GRACE_SECONDS=3600`) and logs removals via `remove_recorded` to `retention-ledger.jsonl` at the factory root (see [docs/retention-and-architecture.md](docs/retention-and-architecture.md)):

- The ledger records **only removals made through it** and names no machine: an absent tombstone means it was not removed by a prune writing to this ledger, not that the run never existed, leaving three readings the record cannot distinguish (never pruned at all, pruned through another local ledger, or pruned before this ledger existed).
- Tombstones are **best-effort**: `files` is a pre-removal snapshot (`record_scope`), so a file created *during* the removal window may be destroyed unrecorded, and a listed file may have been destroyed or moved or renamed out of the snapshot by a concurrent writer (so a listed file must never be read as destroyed).
- On `symlinks`, `outside_tree` is **three-valued**: `true` (resolved outside removed tree; contents not covered), `false` (resolved inside; covered by `files`), or `null` (unresolved loop/permission/depth limit; claims neither survival nor destruction and must never be read as surviving).

## Repository Structure

```text
agents/                            # Fleet of 22 SDLC agents (see docs/agent-fleet.md)
├── secret-scan/
├── threat-model/
├── vuln-discovery/
├── vuln-verify/
└── qa-station/
lines/                             # Composed Factory Lines (project-audit.yaml, web-excellence.yaml)
.github/
├── actions/factory/               # Reusable Composite Action for CI
└── workflows/                     # Factory self-audit and GitHub Pages workflows
lib/
├── adapters/                      # Engine bridges: pi.sh, claude.sh, antigravity.sh
├── bench/                         # Class C benchmark harness & hill-climb ledger
├── findings.py                    # Fingerprinting, dedupe, state machine, sink dispatch
├── retention.py                   # Bounded runs/ retention & tombstone ledger
└── scheduler.py                   # macOS launchd plist generation and lifecycle
targets/                           # Target project YAML manifests
docs/                              # Guides, architecture plans, speed budgets & static site
AGENTS.md                          # Non-negotiable factory rules & conventions
THREAT_MODEL.md                    # Self-hosting threat model
factory                            # Central CLI dispatcher
```
