# Step 6 design note: contracts v2, coverage partitions, evidence selection and matching

**Status:** owner answered §14 on 2026-12-01: Q1, Q2, Q3, Q5 and Q6 agreed as proposed; **Q4 (what counts as critical for R-15) is open** until the owner has consulted colleagues. Q4 blocks only PR 6b's R-15 part. PR 6a is being implemented on `feature/contracts-v2`.
**Implements:** ARCHITECTURE.md v0.3 §5.1 (inventory contract, coverage per capability), §7.1 (provenance-aware applicability), §7.2 (fix availability as its own dimension), §7.3 (conservative use of partial evidence). Review 02 items: R-06, R-07, R-14, R-15.
**Base:** `main` @ `b1c1612` (steps 0–5 merged). Branch: `feature/contracts-v2`.

## 1. Problems

| ID | Problem today | Effect |
|---|---|---|
| Coverage | An inventory snapshot has one `complete` boolean. | Partial package collection, missing provenance and missing runtime data all look the same. Architecture §5.1 requires completeness per capability. |
| R-06 | An incomplete snapshot is recorded (`incomplete`) but its components are never staged or assessed. | A vulnerable component that a partial collection **did** see is ignored until a complete snapshot arrives. Positive evidence is thrown away. |
| Provenance | A component has only `origin`. The matcher treats `origin == "ubuntu"` as an official Ubuntu build. | A PPA or upstream build on an Ubuntu host could be judged against Canonical's fixed versions (forbidden by §7.1). Nothing records *why* a build was trusted. |
| R-07 | Every head revision for the package is evidence. An advisory for 22.04 next to one for 24.04 counts as a **conflict**, so the result is `unknown`. | Multi-release advisory sets, the normal case for USN/OSV data, turn real answers into noise. Out-of-scope and unresolvable evidence are not distinguished. |
| Fix availability | Only `fixed_version` exists, and `status` is overloaded. | No way to say "no fix yet", "fix deferred" or "will not be fixed". Architecture §7.2 makes this a separate dimension from applicability. |
| R-14 | Each version comparison is a `dpkg` subprocess (2 s timeout), several per candidate, and a batch of 100 is evaluated without any time check. | One slow batch can use the whole 50 s run budget and delay urgent work. |
| R-15 | Generation jobs are always `normal` (owner decision 2026-11-30). | A newly deployed vulnerable crown-jewel instance, a rollback or a newly exposed service waits behind normal work, even when emergency intelligence for it is already known. |
| Trust | `ubuntu-fixture` is hard-coded as trusted in both the matcher and the policy. | Source authority is not configuration, and the policy cannot be tested against another source. |

## 2. Decisions already in force

- **Contract versioning (decision 2, 2026-11-26):** v1 contracts may be broken freely; no external producers exist. Bump `schema_version`.
- **Generation jobs stay `normal` by default (2026-11-30).** R-15 adds *targeted* urgent work; it does not reverse this.
- **Unknown is never treated as safe; partial inventory never proves removal or safety** (architecture §3, §7.3).

## 3. Proposed delivery: one design note, three PRs

The scope is larger than steps 3–5. To keep each review small, I propose three PRs from this note, each green on its own (open question Q1):

| PR | Scope | Main risk it removes |
|---|---|---|
| **6a** | Trusted source config; `apt_pkg` comparator with `dpkg` fallback and a differential test; evaluation time bound (R-14) | Slow or hard-coded matching |
| **6b** | Inventory contract v2: coverage per capability, provenance; partial generations as positive evidence (R-06); urgent assessment of new critical exposure (R-15) | Lost positive evidence; slow reaction to new deployments |
| **6c** | Advisory contract v2: distribution scope, source status, fix status; evidence selection (R-07); fix availability on findings, reports and envelopes | Spurious `unknown`; missing fix dimension |

## 4. Inventory contract v2 (PR 6b)

```json
{
  "schema_version": 2,
  "producer": "reference-ubuntu",
  "scope": "web-tier",
  "snapshot_id": "2026-12-01T08:00Z-web",
  "revision": 42,
  "observed_at": "2026-12-01T08:00:00Z",
  "coverage": {
    "installed_packages": {"state": "complete"},
    "package_provenance": {"state": "partial", "errors": ["apt-cache policy timed out on 2 hosts"]},
    "running_processes": {"state": "not_collected"},
    "runtime_configuration": {"state": "not_collected"},
    "application_dependencies": {"state": "not_collected"}
  },
  "components": [{
    "asset_id": "web-1", "component_id": "php8.3-fpm",
    "ecosystem": "deb", "name": "php8.3-fpm", "source_package": "php8.3",
    "version": "8.3.6-0ubuntu0.24.04.2", "architecture": "amd64",
    "distribution": {"vendor": "ubuntu", "release": "24.04"},
    "provenance": {"method": "distro_archive", "repository": "ubuntu:noble-security",
                   "confidence": "high"},
    "exposure": "edge"
  }]
}
```

- **`coverage`** replaces `complete`. Capabilities are a fixed list (the five above). Each has `state` ∈ `complete | partial | failed | not_collected`, plus optional `errors` (at most 16 strings). An unknown capability name is a contract error, so a typo cannot pass silently.
- **`distribution`** replaces `origin` and `os_release`. It describes the host OS, not the build.
- **`provenance`** describes the build. `method` ∈ `distro_archive | third_party_apt | upstream_build | container_image | unknown`. `repository` is a string or null. `confidence` ∈ `high | medium | low`. The producer must say `unknown` when it does not know. A missing value is not the same as an official build.
- **Not in v2:** runtime data (SAPI, running version, restart evidence) and Composer components. Their capabilities exist so a producer can declare them `not_collected`. Their component fields come with the reference producer and adapters in architecture stage 3.

## 5. Coverage partitions and partial evidence (R-06)

The authoritative partition is **(producer, scope, `installed_packages`)**, the only capability that drives observations today.

| `installed_packages` state | New status | Effect |
|---|---|---|
| `complete` | `staging` → `active` (as today) | Replaces the previous complete generation of that scope. Retires the previous **supplementary** generation if its revision is lower. |
| `partial` or `failed` with components | `supplementary` (new) | Staged like a complete one, then correlated. **Never retires anything and never removes an observation.** At most one current supplementary generation per scope: a newer one retires the older; one whose revision is not above the active complete generation is recorded and ignored (`superseded`). |
| `failed` or `not_collected` with no components | `incomplete` (as today) | Recorded, alerted as a coverage gap, nothing staged. |

**Combining partial and complete observations of the same component instance.** Finding identity does not change: (producer, scope, asset, component, vulnerability). When both the active complete generation and the current supplementary generation observe the instance, each observation is assessed. The finding takes the **more severe** applicability: `affected` > `unknown` > `fixed` > `not_affected`. The decision records both observations and which one governed.

So partial evidence can raise concern, for example by showing a downgrade or a newly installed vulnerable package, but it can never resolve a finding. A component that the partial collection did not report keeps its complete-generation observation. Absence in partial data proves nothing (open question Q2).

**Staleness.** Fingerprints include the supplementary generation ID. Retiring or replacing a supplementary generation makes its decisions stale and queues re-assessment, as activation does today.

**Not in scope:** using a *complete* generation's observations while it is still staging. Staging is bounded and resumable, and activation follows; this is noted as a remaining gap.

## 6. Urgent assessment of new critical exposure (R-15)

When a generation activates (complete or supplementary), the same transaction compares it with the previous generation of the scope and selects **changed critical observations**:

- **Change:** a new component instance, a changed `version` (upgrade or rollback), or a changed `exposure`.
- **Critical:** the package is a configured crown jewel, or the instance's exposure is `edge`.
- **Emergency intelligence exists:** at least one current advisory head for the package comes from an `urgent_sources` source or has `known_exploited: true`.

If any observations match, one **urgent** job of the new kind `exposure` is queued, targeting exactly those observation IDs (at most 500; any beyond that stay with the normal generation job, and an alert says so). The normal generation job is unchanged and also covers them. A routine refresh where nothing critical changed creates no urgent work. Duplicate assessment is harmless, because decisions are unique per (finding, job, observation). The receipt detail records the job and the trigger reasons (open question Q4).

## 7. Advisory contract v2 (PR 6c)

One revision still describes **one package in one distribution scope**. A USN covering three releases becomes three advisory IDs (for example `USN-7000-1/24.04`). This keeps one package per revision, so job targets, fingerprints and the `advisory_heads` model stay as they are. Splitting a multi-release document is the source adapter's job (stage 3).

```json
{
  "schema_version": 2,
  "source": "ubuntu-usn", "advisory_id": "USN-7000-1/24.04", "vulnerability_id": "CVE-2026-0001",
  "revision": 1, "observed_at": "2026-12-01T08:05:00Z",
  "ecosystem": "deb", "package": "php8.3",
  "distribution": {"vendor": "ubuntu", "release": "24.04"}, "architecture": "all",
  "status": "affected",
  "source_status": "released",
  "fix": {"state": "available", "version": "8.3.6-0ubuntu0.24.04.3"},
  "affected_from": null,
  "impact": "remote_code_execution", "authentication_required": false, "known_exploited": false
}
```

- **`distribution`** may be null for upstream (vendor) ranges, which are never authoritative for a distro build (§8).
- **`status`** ∈ `affected | not_affected | unknown`, the source's claim about applicability.
- **`source_status`** is the source's own word, kept verbatim (≤ 64 printable characters), for example `needed`, `deferred`, `ignored`, `released`, `DNE`.
- **`fix.state`** ∈ `available | unavailable | not_planned | unknown`. `fix.version` is required only when the state is `available`. This replaces `fixed_version`.

## 8. Evidence selection, then applicability (R-07)

Before matching, every head revision for the package is classified against the component. **This is not a fifth applicability state.** It is a record of which evidence was used.

| Selection | When | Use |
|---|---|---|
| `relevant` | Source is authoritative for the component's provenance (trusted config, §9), same distribution vendor and release, architecture `all` or equal | Determines applicability and fix availability |
| `out_of_scope` | Same authority, but a **different, known** distribution release or architecture, for example a 22.04 entry for a 24.04 build | Excluded with a recorded reason; never a conflict |
| `unresolved` | Provenance `unknown`, or a source that is not authoritative for the build's provenance (a Canonical fix for a PPA build, an upstream range for a distro build), or a missing scope | Kept; it makes the result `unknown` unless relevant evidence decides it |

Then:

- **Relevant evidence exists:** applicability comes from the relevant entries only. A disagreement **between relevant entries** is still a real conflict, giving `unknown`. Unresolved entries are listed in the decision but do not override relevant ones.
- **No relevant evidence, some unresolved:** `unknown` ("no authoritative evidence for this build").
- **Only out-of-scope evidence:**
  - for a new pair, **no finding is created**; the exclusion is recorded and shown in the report's exclusion appendix;
  - for an existing finding, a decision with `unknown` and reason "evidence now out of scope; review" is recorded. It never silently becomes `not_affected` (open question Q3).

The decision's evidence becomes `{"relevant": [...], "out_of_scope": [{"id", "reason"}], "unresolved": [{"id", "reason"}], "method": "apt_pkg", "provenance": {...}}`.

**Fix availability** is a new finding column, `available | unavailable | not_planned | unknown`, derived from relevant evidence only:
- `available` if any relevant entry has an available fix for this build;
- otherwise `not_planned` if one says so;
- otherwise `unavailable` if one says so;
- otherwise `unknown`.

It is independent of applicability: an `affected` finding with an `available` fix is the normal "patch it" case. It appears in reports and in the delivery envelope's `subject` (contract change, `fix_availability`).

## 9. Trusted sources (PR 6a)

`core.toml` gets `[sources]`, replacing the hard-coded `ubuntu-fixture` in the matcher and policy:

```toml
[sources.ubuntu-fixture]
authority = { vendor = "ubuntu", provenance = ["distro_archive"] }   # authoritative for these builds
trust = "fixture"        # "fixture" = synthetic local input only; never for remote content
```

A source not listed here is never authoritative: its entries are `unresolved` at best. The policy's P0 rule stops checking for `source == "ubuntu-fixture"` and instead uses the configured `trust`, recorded in the decision.

## 10. Version comparison and evaluation time (R-14, PR 6a)

- **Comparator:** `apt_pkg.version_compare` from `python3-apt` (in-process, microseconds). If `apt_pkg` cannot be imported, fall back to `dpkg --compare-versions`; if neither is available, return `unknown` ("comparator unavailable"). The decision records which comparator was used.
- **Validation:** a strict Debian-version syntax check in Python (epoch, upstream, revision; allowed characters per Debian policy) replaces `dpkg --validate-version`.
- **Differential test:** a corpus of about 300 version pairs (epochs, tildes, `+`, `.`, `-` and `ubuntu`/backport suffixes, plus invalid strings) must give identical results from `apt_pkg`, `dpkg --compare-versions` and the validator compared with `dpkg --validate-version`. It runs in the Ubuntu container and CI, and is skipped where `dpkg` is missing.
- **Time bound:** `correlate_step` checks elapsed time while evaluating. After `evaluation_budget_seconds` (default 2 s) it stops and commits the evaluated **prefix**. The cursor stops after the last evaluated item, and the job is never marked done on a truncated batch. Commit semantics are unchanged (step 3 §5.3). The run summary reports evaluation time per batch (maximum and total). Persistent latency metrics belong to the watchdog work in stage 3.

## 11. Migration 0005 and stored v1 data

- **Rebuild mode:**
  - `generations.status` gains `supplementary`; `generations` gains a `coverage` JSON column;
  - `correlation_jobs.kind` gains `exposure`;
  - `findings` gains `fix_availability` (default `unknown`).
- **New table** `current_supplementary(producer, scope, generation_id)`, next to `active_generations`.
- **New table** `evidence_exclusions(observation_id, vulnerability_id, revision_id, reason, decided_at)` for the exclusion appendix.
- **Stored v1 payloads are not rewritten.** Advisory revisions and observations are immutable evidence. A read-time upgrade (`contracts.upgrade_inventory_v1`, `upgrade_advisory_v1`) maps them as follows:
  - inventory: `origin` → `distribution.vendor`; `provenance.method` becomes `unknown`, **except** `origin == "ubuntu"` from the fixture producer, which becomes `distro_archive` with `confidence: low`;
  - advisory: `fixed_version` → `fix: {available, version}`; `source_status` becomes null.

  New v1 *input* is rejected after this step (open question Q5).

## 12. Tests (acceptance)

- **Contracts:** v2 inventory and advisory validators and JSON schemas; unknown capability or provenance values rejected; v1 input rejected; stored v1 rows read through the upgrade.
- **R-06:**
  - a partial generation's affected component creates a finding while a complete generation is active;
  - a partial generation showing a *fixed* version does not lower a finding the complete generation rates `affected`;
  - a component missing from partial data keeps its finding;
  - a newer complete generation retires the supplementary one and re-assesses;
  - an out-of-order supplementary is ignored.
- **R-15:**
  - a new edge instance, a rollback or an exposure change, with KEV or urgent-source intelligence, creates an urgent `exposure` job that is served before queued normal work;
  - an unchanged crown-jewel refresh creates none;
  - the cap of 500 observation IDs is enforced, with an alert.
- **R-07:**
  - a 22.04 + 24.04 advisory set gives a definite answer for a 24.04 build (no conflict);
  - a PPA build against a Canonical entry gives `unknown` with an unresolved reason;
  - two relevant entries that disagree give `unknown` (real conflict);
  - out-of-scope-only evidence creates no finding, but an exclusion row;
  - an existing finding whose evidence becomes out of scope gets `unknown` with a review reason.
- **Fix availability:** each state derived correctly; shown in the report and the envelope; independent of applicability.
- **R-14:**
  - the differential corpus (Ubuntu container and CI);
  - a deliberately slow comparator: the job commits prefixes, the scheduler serves urgent work between them, no candidate is skipped and the job is never marked done early;
  - restart mid-job.
- **Trust:** an unlisted source is never authoritative; `trust = "fixture"` is recorded in decisions.

## 13. Non-goals

- Composer matching, runtime and SAPI verification, restart evidence, verified remediation.
- Finding lifecycle (removal, mitigation, risk acceptance, two-person approvals) and alias merging.
- Delta inventories; using staging observations of a complete generation before activation.
- Real source adapters (USN/OSV/KEV), fetch and parse identities: architecture stage 3.
- Scheduler fairness items R-12 and R-13 (before live feeds) and spool accounting R-16 (before deployment).

## 14. Owner answers (2026-12-01)

| # | Answer |
|---|---|
| Q1 | Three PRs: 6a, 6b, 6c. |
| Q2 | Agreed: partial evidence only raises severity, never resolves; absence in partial data proves nothing. |
| Q3 | Agreed: out-of-scope-only evidence creates no finding (exclusion record); an existing finding becomes `unknown` "review", never `not_affected`. |
| Q4 | **Open.** The owner will consult colleagues about the critical set (crown jewel **or** `edge`, or crown jewels only) and the 500 cap. |
| Q5 | Agreed: v1 input rejected; stored v1 evidence read through an upgrade function, never rewritten. |
| Q6 | Agreed: 2 s evaluation budget, at most 16 errors per capability, the five capabilities of §4. |

### Original questions

1. **Three PRs (6a, 6b, 6c) from this one note**, each green on its own, instead of one large PR? The proposal is three.
2. **Partial evidence rule (R-06):** a partial generation can only raise severity (`affected` > `unknown` > `fixed` > `not_affected`), never resolve a finding, and absence in partial data proves nothing. Agree?
3. **Out-of-scope only (R-07):** no new finding, an exclusion record instead; an existing finding becomes `unknown` "review", never `not_affected`. Agree?
4. **Critical exposure trigger (R-15):**
   - change: new instance, version change or exposure change;
   - critical: crown-jewel package or `edge` exposure;
   - emergency intelligence: urgent source or `known_exploited`;
   - cap: 500 observations per urgent job.

   Right definition, or should crown jewels alone (without `edge`) be the critical set?
5. **v1 input rejected after migration**, with stored v1 evidence read through an upgrade function and never rewritten. Agree?
6. **Defaults:** evaluation budget 2 s per batch; errors per capability at most 16; the five capability names in §4.

## 15. Implementation notes: PR 6a (2026-12-01)

- **`[sources]` in `core.toml`:** `authority = { vendor, provenance }` and `trust` ∈ `fixture | authenticated`. Until inventory v2 (PR 6b), the matcher checks the vendor against the v1 component `origin`; the provenance list is validated now and enforced in 6b. Policy version is now `fixture-policy-v2`: P0 requires a configured source instead of the name `ubuntu-fixture`.
- **Decision evidence** is now an object, `{"revisions": [...], "comparator": "apt_pkg"|"dpkg"|null, "trust": {source: level}}`, instead of a bare list of revision IDs. Older decisions keep their list form; reports show both. PR 6c extends this object with the evidence selection.
- **Validator stricter than dpkg in one case:** the differential test found that `apt_pkg` and `dpkg` order a *signed* epoch (`+1:1.0`, which dpkg's `strtol` accepts) differently. Such versions are never legitimate, so `versions.valid` rejects them and the result is `unknown`. The test asserts these are the only differences (`versions.STRICTER_THAN_DPKG`). Otherwise the validator equals `dpkg --validate-version` on the corpus.
- **Tests:**
  - `tests/test_versions.py`: about 300 generated and hand-picked versions; the validator and `apt_pkg` compared with `dpkg`; the `dpkg` fallback; an unavailable comparator is explicit;
  - `tests/test_evaluation_budget.py`: a slow comparator clock, restart after every step, prefix commits, no skipped candidate, no early completion;
  - trust tests in `tests/test_core.py`.
- **Run summary** gains `evaluation_seconds_total`, `evaluation_seconds_max` and `truncated_batches`.
