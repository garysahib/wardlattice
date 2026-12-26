# Unified application-oriented security orchestration (experimental)

A single advisory cycle now recomputes the [application coverage](asset-coverage.md),
[change-triggered threat review](threat-model.md) and [continuous risk review](continuous-risk.md)
stages from independently collected, bounded original inputs. It checks the
shared graph, tenant, explicit time, application-context view, threat-model
digest and threat-coverage digest across stages before emitting a report.
An optional older raw risk case enables the existing before/after risk
comparison without accepting an asserted closure or previous risk score.

The independently controlled config pins the exact tenant, catalog digest,
discovery/context/telemetry/monitor/control policies, detection/exposure
mapping, application identity policy and change policy by digest.
A policy change needs a separately administered config and ledger migration;
an event or agent cannot replace pinned policy implicitly. The cycle
carries all original evidence and repeats the pinned policy objects for
recomputation. Digests bind content but are not source authentication;
a trusted publisher must independently collect and validate identity,
telemetry, exposure and change evidence. This is not an authorization
service or an execution engine.

## Synthetic example

From the repository root:
```bash
python scripts/build_synthetic_orchestration.py --part config > /tmp/orchestration-config.json
python scripts/build_synthetic_orchestration.py --part cycle > /tmp/orchestration-cycle.json
python scripts/run_security_orchestration.py \
  --config /tmp/orchestration-config.json --database /tmp/orchestration.db \
  --cycle /tmp/orchestration-cycle.json --clock 2026-12-25T12:00:30Z
python scripts/run_security_orchestration.py \
  --config /tmp/orchestration-config.json --database /tmp/orchestration.db \
  --report synthetic-cycle-01
```

The fictional cycle processes one application, three change records and
51 modeled risk review rows. Repeating the same cycle ID/content returns
already_processed, not a second evaluation or action. Report retrieval
checks the stored content digest and config/tenant binding. The fixture
clock is for offline replay only; omit it for real intake.

## Bounded local intake and retention

For repeated collection, publish atomic sanitized JSON cycle files into
a protected inbox and invoke the command with `--inbox /path/to/inbox`
instead of `--cycle`. This reuses the existing
[collection runtime](collection-runtime.md) bounded file reader, no-follow
symlink protection, ordering and inbox poller. Maintain independent
collector and observer identities. A cycle report is either fully committed
along with its consumed change IDs in one SQLite transaction, or rejected
without advancing state. The database pins one tenant/config. Future or stale
cycles, regressing evaluation times, changed content under reused cycle IDs,
duplicate change IDs across accepted cycles, scope/graph/policy mismatch and
capacity exhaustion fail closed. The caller advances feed offsets only
after committed processing. A later recalculation can supply fresh independent
evidence and an empty trigger list rather than replaying consumed records.
Do not include a previously consumed event in a new cycle.

The existing file and report limits apply (8 MiB and 32 MiB). Configured
retention caps at 1,000 cycles and 100,000 consumed change IDs; archive and
migrate under an independently reviewed retention policy before reaching
the limit. SQLite and digests detect inconsistent records but do not defend
against a malicious database administrator. Protect inbox, config,
database, output and originals independently. No source-side mutation,
file deletion, automatic repair, SIEM deployment, agent invocation,
provider action or security authorization is implemented. Real scheduler,
authenticated evidence producers, distributed resiliency, performance
testing and end-to-end cloud/SIEM validation remain future work.
