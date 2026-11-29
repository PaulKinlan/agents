# Retention, Line Execution & Repository Layout

## Factory Lines, Andon Cord & `ENV_FAILURE`

A Factory Line (`./factory line <name> --target <target>`) sequences multiple stations across an SDLC pipeline:

- **Andon Cord:** Immediately halts the line—skipping downstream stations—when a station hits a *genuine* failure (engine or pre-pass could not run) or a critical defect (such as an exposed secret).
- **Plumbing / Unusable Verdict:** When an engine runs but produces unparseable or schema-violating output, it receives one bounded repair-retry, then degrades to `ERROR` while the line continues as `INCOMPLETE` rather than halting.
- **Adapter Auth & Environment Failures (`ENV_FAILURE`):** Missing/invalid credentials (e.g., `pi` exit 1 `"No API key found"`, `claude` exit 1 `"no Claude credentials"`, or missing `DEEPSEEK_API_KEY`) classify as `ENV_FAILURE`, never as clean or `PASS`. Findings counts render as `UNKNOWN` (`—`):
  - Single-station `factory run` logs `[environment failure]` to stderr, writes an `ENVIRONMENT FAILURE` delta report trio, and exits `2`.
  - Lines with `andon_halt_on_failure: true` (e.g. `project-audit`) halt in state `HALTED` (exit `1`).
  - Lines with `andon_halt_on_failure: false` (e.g. `web-excellence`) record `ENV_FAILURE` (`-` findings, `-` criticals), continue downstream stations, and finish as `INCOMPLETE` (exit `1`) with an `ENVIRONMENT FAILURE` callout.

---

## Run Artifact Retention & Tombstone Ledger

Every `factory run` writes a directory under `runs/<agent>-<target>-<timestamp>/` containing policy records, raw scanner matches, prompts, and model output. Because artifacts can embed secrets and raw model prose, [`lib/retention.py`](../lib/retention.py) bounds storage whenever a new run directory is created:

- **Count bound:** Retains the `FACTORY_RUN_RETENTION` most recent run directories (default `20`).
- **Age bound (TTL):** Prunes run directories older than `FACTORY_RUN_RETENTION_AGE_DAYS` whole days (default `30`), even within the count bound.

```bash
FACTORY_RUN_RETENTION=50 FACTORY_RUN_RETENTION_AGE_DAYS=7 ./factory run secret-scan --target voicebox
```

Pruning skips the active run directory, leaves symlinks untouched, and preserves `schedule-*.stdout.log` and `runs/hillclimb-<target>-<run_id>/` proposal directories (crashed partial runs remain newest until aged/counted out).

### File-Granularity Tombstone Ledger (`retention-ledger.jsonl`)

All removals of citation-bearing directories—pruning and failed `--apply` cleanup of `runs/hillclimb-<target>-<run_id>/`—route through `lib/retention.py::remove_recorded`, appending one JSON tombstone line to `retention-ledger.jsonl` at the factory root (outside `runs/`, surviving prunes and manual deletion of `runs/`):

- **Fields:** Directory name, absolute path, `reason` (`age` / `count` / `apply-worktree-failure`), UTC timestamp, `outcome` (`removed`, `moved`, or `partial`), `symlinks` (`null` for `moved`), and `files` (`null` for `moved`, where `moved_files` captures the pre-removal snapshot).
- **Local scope & absent-tombstone ambiguity:** `runs/README.md` points dead citations to the ledger, with the root `README.md` as fallback if `runs/` is cleared. The ledger records **only removals made through it** and names no machine (container hostnames are ephemeral). No tombstone in this ledger means it was not removed by a prune writing to it—**not that the run never existed**—and admits three readings the record cannot distinguish: never pruned at all, pruned through another ledger (ledgers are local and do not sync), or pruned before this ledger existed.
- **Best-effort scope (`record_scope`):** For `removed` and `partial`, `files` reflects the pre-removal snapshot; a file created inside the directory *during* the removal window may be destroyed without being listed, and a listed file may have been destroyed or moved or renamed out of the snapshot by a concurrent writer, so a listed file must never be read as a destroyed file.
- **Three-valued `outside_tree` on `symlinks`:** `true` means target resolved outside the removed tree (contents not removed/covered); `false` means target resolved inside (covered under real paths in `files`); `null` means unresolved (loop, permission boundary, or depth limit), so the record claims neither survival nor destruction and must never be read as "it survived".
- **Deletion-inventory boundary:** [`tests/test_retention.py`](../tests/test_retention.py) (`TestRunRootDeletionInventory`) audits known deletion primitives (`shutil.rmtree(`, `os.unlink(`, `os.remove(`, `.unlink(`, `rm -rf`/`rm -fr`); unlisted primitives (e.g., `Path.rmdir()` or subprocesses) are not recorded. Tombstones cannot retroactively explain deletions made before the ledger existed.

### Active-Run Guard

Running processes write a `.active` marker recording PID and start time so concurrent prunes ask the kernel if the owner is alive: **a live run is never swept, however long it runs.** `FACTORY_RUN_ACTIVE_GRACE_SECONDS` (default `3600`s) bounds how long a crashed run's stale marker (or legacy ownerless marker) protects its directory. When splitting candidates into N batches, the station deadline is `N × budget.max_minutes` capped at `STATION_DEADLINE_CEILING_MINUTES` (default `45` minutes in [`lib/budget.py`](../lib/budget.py)).

---

## Complete Repository Layout

- `agents/` — Fleet of 22 SDLC agents (`agent.yaml`, `SKILL.md`, `scripts/`, `report.schema.json`)
- `lines/` — Composed Factory Lines (`project-audit.yaml`, `web-excellence.yaml`)
- `.github/actions/factory/` & `.github/workflows/` — Reusable CI Composite Action & factory self-audit/Pages workflows
- `lib/` — Core runtime: `lib/adapters/` (`pi.sh`, `claude.sh`, `antigravity.sh`), `lib/bench/runner.py`, `lib/findings.py`, `lib/retention.py`, `lib/scheduler.py`, `lib/sandbox.py`, `lib/credential_broker.py`, `lib/egress_proxy.py`, `lib/sinks/`
- `targets/` — Target project YAML manifests (see [`targets/README.md`](../targets/README.md))
- `findings/` — Gitignored local findings store, delta reports, history, plus committed `suppressions.yaml`
- `docs/` — Site pages (`index.html`..`help.html`), architecture/ops docs (`PLAN.md`, `DESIGN.md`, `INTEGRATION.md`, `speed.md`, `adr/`, `audits/`, `proposals/`), and these reference guides
- `factory` — Central CLI dispatcher
- `AGENTS.md` & `THREAT_MODEL.md` — Factory conventions, containment rules, and self-hosting threat model
