# Targets, Sinks, Workflows & Scheduling

## Installation & Daily Workflow Layers

### Installing Skills Elsewhere (`install.sh` / `pi` / `skills.sh`)

```bash
# Option 1: Zero-dependency universal installer (installs into pi, Claude, Antigravity & ~/.local/bin/factory)
curl -fsSL https://raw.githubusercontent.com/PaulKinlan/agents/main/install.sh | bash
curl -fsSL https://raw.githubusercontent.com/PaulKinlan/agents/main/install.sh | bash -s -- --skill modern-web

# Option 2: Native pi package manager (auto-registers in ~/.pi/agent/settings.json)
pi install git:github.com/PaulKinlan/agents

# Option 3: skills.sh CLI (pass -a to target pi/claude-code)
npx skills add PaulKinlan/agents -g -a pi claude-code -y
npx skills add PaulKinlan/agents@modern-web -g -a pi -y
```

### Wiring Your Daily Workflow (3 Layers)

```bash
# Layer 1: Sub-second (<150ms) deterministic secret-scan git pre-commit hook (Rule 8 compliant)
./factory hook install --all

# Layer 2: Symlink all 22 agent SKILL.md manifests into ~/.pi/agent/skills, ~/.claude/skills, and ~/.gemini
./factory skills install

# Layer 3: Install macOS launchd daily morning briefing schedules
./factory schedule generate && ./factory schedule install --all
```

### Agent Integration Guidance & Hill-Climber

```bash
./factory --agent                              # Print full machine-actionable guide for AI agents
./factory integrate --section github-actions   # GitHub Actions workflows & composite action
./factory integrate --section pre-commit       # Sub-150ms deterministic pre-commit gate
./factory integrate --section target           # targets/<name>.yaml configuration

# Class C iterative performance hill-climber (lib/bench/runner.py)
./factory hillclimb --target fauxmium --metric perf_hazard_score --goal 0
./factory hillclimb --target fauxmium --metric total_gzip_bytes --iterations 3 --apply
```

See [Integration & Automation Guide](INTEGRATION.md) for complete GitHub Actions workflow recipes (PR gates, nightly deep audits, issue triage, matrix runners, and tool pinning).

---

## Setting Up Targets

Registered targets live in `targets/<name>.yaml`:

```yaml
# targets/my-service.yaml
name: my-service
path: /Users/username/Code/my-service
sink: file                 # Sink: file | beads | command
visibility: public         # Visibility: public | private (guards disclosure)
trusted: false             # true (+ visibility: private) is required when FACTORY_ALLOW_UNSANDBOXED=1
agents:
  - secret-scan
  - threat-model
  - vuln-discovery
  - vuln-verify
  - modern-web
  - ui-ux-audit
  - resilience
  - perf-review
  - perf-hillclimb
  - memory-profile
  - bundle-size
schedule:
  secret-scan:
    interval: 86400        # Run daily (seconds) or hour/minute
  deps-supply-chain:
    interval: 604800       # Run weekly
```

### Target Fields

| Field | Description | Values |
|---|---|---|
| `name` | Unique project identifier used in findings and logs | String (e.g. `my-service`) |
| `path` | Absolute path to the repository on your machine | Local repo path |
| `sink` | Findings destination | `file` (default) · `beads` · `command`; `--sink github-issues` is rejected |
| `visibility` | Explicit publication policy; missing/invalid withholds high/critical from beads | `public` · `private` |
| `repo` | Explicit public GitHub issue destination (never inferred from `origin`) | GitHub owner/repo slug |
| `beads_path` | Explicit initialized project Beads DB for approved promotion | Project directory containing `.beads/` |
| `agents` | List of agents enabled for this target | Array of agent names |
| `schedule` | Optional schedule overrides per agent | `interval: 86400` or `hour: 3, minute: 0` |

> [!TIP]
> **Ad-hoc targets:** Passing `./factory run <agent> --target /path/to/repo` derives the target name automatically and defaults to `file`. Because a raw path carries no manifest, an ad-hoc run targeting `beads` must also pass `--visibility public|private`; without it, the fail-closed embargo holds high/critical findings locally. A registered target's `visibility` is never overridden by `--visibility`. See [targets/README.md](../targets/README.md#declaring-visibility).

---

## Sinks & Public Disclosure Policy

> [!IMPORTANT]
> Findings file to the target's Beads DB automatically without a public issue or human gate. Public GitHub issues are exclusively for public-input triage (`issue-triage`); `--sink github-issues` is rejected for findings. Missing or invalid target `visibility` withholds high/critical findings from the synced beads tracker (`embargo_reason`). `.gitignore` keeps raw findings and run directories out of Git and tracker prose is redacted, but reviewers must still verify disclosure policy before enrolling a target.

Supported sinks (registered in `lib/sinks/`):

- **`file` (Default):** Writes markdown delta reports (`findings/<target>-latest.md`, and per-station `<target>-<agent>-delta.md` plus `<target>-delta.md` and `<target>-line.json` in `factory line` runs) and appends metrics to `findings/<target>-history.jsonl`. Stations producing no verdict emit `ERROR` and mark the line `INCOMPLETE` (exit non-zero, never "Clean Delta").
- **`beads`:** Dispatches directly to the target's `beads_path` without a public issue or human gate. Files medium and above severities (low/info skipped; missing/invalid visibility withholds high/critical). Deduplicates by `external_ref: factory:<fingerprint>` and opens a new bead on `regressed` findings whose prior bead closed.
- **Public GitHub issues & Promotion:** `issue-triage` reads public issues. After human triage applies `factory-approved`, run `./factory promote --target NAME --issue https://github.com/OWNER/REPO/issues/NUMBER` from the same factory checkout whose store produced the issue to create one linked bead (`factory:github.com/OWNER/REPO:<fingerprint>`) and comment the bead ID back. Refuses if the Beads DB is missing/unreadable.
- **`command`:** Set `sink: command` and `sink_command: "<argv>"` (plus optional `sink_timeout` and `sink_env`) to stream redacted, embargo-filtered JSON Lines (`factory-sink/2`) to custom trackers. See [`lib/sinks/command.py`](../lib/sinks/command.py).

**Severity accounting:** Reports, the store, and the Andon cord count *triaged* severity (`unclassified` if omitted; triaged false positives stay evidence, not public work), while `routing_severity` remains fail-closed when visibility is undeclared.

### Noise Control & State Machine

Findings transition deterministically:

`new` → `accepted | wontfix` → `fixed` → `regressed`

- **Fingerprint:** `sha256(agent:rule_id:normalized_path:normalized_snippet)` (line numbers excluded so refactors do not re-alert).
- **Delta reports:** Highlight `X new, Y regressed, Z fixed` with zero noise on clean runs.
- **Suppressions:** Written rationales in [`findings/suppressions.yaml`](../findings/suppressions.yaml) transition findings to `wontfix`.

### Measuring QA Precision (`qa-station`)

`qa-station` aggregates valid lifecycle records across all readable `findings/*.json` stores in the *same factory checkout* (`--target` labels the audit target rather than picking a single store). Empty or absent stores report `qa-no-findings-store` (a measurement gap, not proof of clean precision). After running `project-audit`, inspect `wontfix_rate` and `estimated_precision` without a model call:

```bash
python3 agents/qa-station/scripts/audit_factory_quality.py --target . --output /tmp/qa-audit.json
```

Do not commit private findings stores to Git to fabricate a scorecard.

---

## Local Scheduling (macOS `launchd`)

```bash
./factory schedule list                                           # List schedulable agents & launchd status
./factory schedule generate --target fauxmium --agent secret-scan # Generate launchd plist
./factory schedule install --target fauxmium --agent secret-scan  # Load into ~/Library/LaunchAgents/
./factory schedule trigger --target fauxmium --agent secret-scan  # Run immediately via launchctl
./factory schedule uninstall --target fauxmium --agent secret-scan
```

Scheduled jobs log to `runs/schedule-<target>-<agent>.stdout.log` and update the target's delta report automatically.
