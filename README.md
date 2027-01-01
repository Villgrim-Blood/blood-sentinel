# Blood Sentinel

**Review declared authority before it expands.** An independent, unofficial pre-alpha developer tool for Blood packages. Blood Sentinel turns supported literal manifests and lockfiles into deterministic, evidence-linked facts, requires an explicitly reviewed baseline, and returns a failing exit status when an unreviewed authority or provenance change is detected.

It does not execute the project being reviewed, fetch its dependencies, or claim to calculate the effective runtime capabilities of a program. The manifest adapter and review-file I/O are written in dependency-free JavaScript (Node); the mandatory set-difference and enforcement engine is written in Blood, compiled from `core/diff.blood`. The host validates the native response and fails closed if the engine cannot run.

## Why

A dependency can gain a declared capability, callback or FFI grant, or change its locked commit. A printed diff alone is not necessarily a release gate. Sentinel provides **per-fact review, exact snapshot and policy hashes, and an explicit exit code**. It complements upstream Blood tooling and tools such as [tahlil](https://github.com/AhmetSIRIM/tahlil), which reports permission changes. It is not a replacement for those tools, a vulnerability scanner, a sandbox, a certificate or an independent security audit.

## Quickstart (Linux x86-64)

Requirements: Node 22+ (tested 24.24.0), Bash, clang 19 and lld 19, curl, tar, sha256sum, Git (for the synthetic compiler fixture). Tested on Debian 13 Linux x86-64 with Blood 0.0.29 and 0.0.30. Windows and macOS are not verified. CI workflow is included, not a claim that hosted CI has already run.

```sh
bash scripts/bootstrap-linux.sh 0.0.30
bash scripts/build.sh
npm test
bash scripts/compiler-fixture.sh
node src/cli.mjs --help
node src/cli.mjs inspect examples/before --profile 0.0.30 --json
node src/cli.mjs diff examples/before examples/after --profile 0.0.30
# exit 3: sample gained .Net
```

The bootstrap downloads official pinned compiler archives, verifies pinned archive hashes recorded in the script, and refuses to overwrite an existing installation. For an existing verified toolchain use `BLOOD_BIN=/absolute/path/to/blood` when building and running the fixture; set `BLOOD_CC=/absolute/path/to/clang` if needed. Select the profile matching the target project's pinned compiler. The static profile is **not** auto-discovery or proof of compiler compatibility.

### Create and approve a reviewed baseline

Create the review draft from a trusted base checkout. Review each fact and its evidence with `inspect`. Explicitly set each `approved` to true and write a nonempty `reason` for each fact in the draft. Do not mechanically approve every item in a real project.

```sh
node src/cli.mjs draft examples/before --profile 0.0.30 --out baseline.draft.json
# Edit baseline.draft.json using your editor. Review each fact.
node src/cli.mjs seal examples/before --profile 0.0.30 --draft baseline.draft.json --reviewer "Security reviewer" --out baseline.review.json
# Capture the SHA-256 printed by seal, through a trusted channel.
node src/cli.mjs gate examples/before examples/after --profile 0.0.30 --baseline baseline.review.json --baseline-sha256 TRUSTED_HASH
# exit 3: the .Net expansion was not approved
```

For a deliberate expansion, repeat draft and seal using the exact candidate checkout and a separate file. Supply the candidate reviewed file and **separately trusted hash** with `--approved-after candidate.review.json --approved-after-sha256 TRUSTED_CANDIDATE_HASH`. Candidate approval only works for that exact snapshot, not a broader future permission budget. A stale base, candidate, wrong hash, omitted flag, duplicate JSON key or unsupported syntax fails with code 2. Whitespace-only changes preserve fact identity but alter the exact evidence snapshot and consequently require a matching reviewed baseline when used as the base.

No review file is cryptographically signed by Sentinel. A reviewer string is an assertion, not proof of identity. SHA-256 pins integrity, not authorization. Protect the source checkout, executable, Node runtime, approval files **and** expected hashes outside the candidate PR's control. See [SECURITY.md](SECURITY.md).

### CI integration (trusted runner pattern)

Build Sentinel from a trusted, pinned release, outside the candidate checkout. Obtain two immutable snapshots using trusted CI checkout steps. Pass the base policy file and expected hash from a protected branch/reviewer-controlled storage; do not obtain the expected hash from the candidate. If a candidate policy is required, obtain its hash and file through an independent protected review workflow. Run:

```sh
node /trusted/sentinel/src/cli.mjs gate /trusted/base /isolated/candidate \
  --profile 0.0.30 --baseline /trusted/policy.json \
  --baseline-sha256 "$REVIEWED_BASE_SHA256" --json
```

Use a restricted runner, no production credentials, network disabled for analysis if available, and a read-only immutable candidate tree. A passing Sentinel gate is one prerequisite, not the entire security review. Never use `pull_request_target` to execute candidate code with secrets. The included GitHub workflow tests **Sentinel itself**; it is not an automatic privileged review workflow for another project.

## Scope and limits

- Supported literal roots: standalone `Package`, or `Workspace` with explicit member directories; direct workspace/path dependency bindings within those members, root-only grants with explicit via paths.
- Supported capabilities: Fs, Net, Process, Env, Stdio, Tty, Clock, Random, Db, Scheduler. Local package omitted caps and test_caps are conservatively represented as unbounded-review markers and all listed capability facts; omitted dependency/grant/lock caps are recorded as omitted mode, with no individual capability declarations. Explicit empty is distinct. This is a conservative review representation, not compiler effective authority.
- `.Blood`, `.Workspace`, `.Path` and supported literal `.Git` metadata; fetched dependencies must have matching declared lock entries. Lock source, commit, content-hash string, path, version/ref, test-only and dependency edges are recorded; lock provenance is **not** re-fetched or cryptographically validated against source content. No arbitrary source execution.
- `allow_ffi`, string callback names and `Ffi` presence/symbol declarations are recorded. Nonempty FFI archive/link configurations, workspace globs, dynamic/interpolated strings, unsupported metadata such as windows/batches/unloaded/trust, other unknown forms, external path dependencies, invalid or ambiguous records **fail closed**. More configuration forms will require explicit versioned adapter work.
- Evidence is the source record's relative file and starting line/column, plus SHA-256 of exact inspected manifest/lock bytes. The snapshot is deterministic for identical contents/profile and excludes timestamps/absolute checkout paths (literal absolute dependency URL values remain facts). The gate treats additions conservatively; provenance replacements, membership or build metadata changes can require review even if they do not necessarily broaden effective authority. Source implementation changes, compiler bugs, runtime dispatch, environment, OS security, malicious code under unchanged permissions, and transitive effective grant calculations remain outside scope.
- Bounds: 1 MiB per manifest/lock, 8 MiB total, 128 explicit workspace members, 4,096 atomic facts, bounded parser depth, 15-second native core timeout. Paths must be real local directories, no symlink manifest/member path. As with any local scanner, use an immutable candidate tree to avoid concurrent replacement races. The program never traverses arbitrary source files.
- Exit 0: valid snapshot or no unreviewed fact addition (or exact approved candidate). Exit 2: invalid, missing, unsupported, stale, unavailable, or other error. Exit 3: unreviewed expansion.

## Upstream references

- [Blood 0.0.29 package guide](https://github.com/anomalyco/blood/blob/v0.0.29/docs/guide/packages.md)
- [Blood 0.0.30 package guide](https://github.com/anomalyco/blood/blob/v0.0.30/docs/guide/packages.md)
- [Blood manifest parser](https://github.com/anomalyco/blood/blob/v0.0.30/compiler/drive_core/workspace/manifest/parse.blood)
- [Upstream capability certificate discussion](https://github.com/anomalyco/blood/issues/10726) and [CBOM discussion](https://github.com/anomalyco/blood/issues/10727)

Sentinel's declared-fact adapter may eventually consume a compiler-native capability report, if available. No upstream affiliation or endorsement is implied.

## Release status

0.1.0-rc.1, experimental release candidate; intentionally narrow scope. Released under the [MIT License](LICENSE).
