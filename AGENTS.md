# CyberGuard AI — Agent Instructions

Kotlin/Jetpack Compose Android cybersecurity application for portable, offline-first monitoring on unrooted Android phones. Primary test device: Huawei FIG-LX1, Android 9 (API 28), ARM64, ~2.8 GB RAM.

## Source of truth

The repository files are the source of truth — not prior chat reports. `docs/DEVELOPMENT_STATUS.md` is a living status report: keep it current after each sprint; do not treat it as proof of completeness.

## Architecture (preserve)

- Room/SQLite (`data/SecurityDatabase.kt`, schema v10, exported to `app/schemas/`)
- Authorised bounded TCP discovery (`security/NetworkDiscovery.kt`, ports 22/80/443/445, 4-host concurrency, 254-host enumeration cap)
- Asset inventory + audited trust labels, findings, incident correlation
- Append-only audit ledger with hash chain (`SecurityAuditEventEntity`, `addChainedAuditEvent`, `@Transaction` wrappers with `requireAuditInserted`)
- Smart Alert Rules, posture scorecard, WorkManager monitoring (`monitoring/`)
- Single-activity Compose navigation (`ui/navigation/CyberGuardApp.kt`), `CyberGuardViewModel`

## Critical constraints

- **CyberGuard does not include LLM inference.** Do not reintroduce local/cloud LLMs, GGUF model handling, llama.cpp, Antares inference or JNI inference dependencies without explicit owner approval. Preserve deterministic cybersecurity analysis and historical investigation records. The `AnalystResponseOrigin` enum (incl. legacy `ANTARES_LOCAL`/`FALLBACK` values) is retained only so historical `analyst_*` rows remain readable — do not delete it without an explicit migration plan.
- Do not rebuild the project from scratch. No destructive Room migrations; preserve historical audit records and existing app data.
- Never scan without explicit operator authorisation; never exceed the approved scope; preserve bounded concurrency and cancellation.
- An unrooted phone cannot passively inspect LAN traffic — never claim complete visibility, never fabricate MAC addresses, topology, OS, manufacturer or identity evidence.
- Keep device ownership (trust) separate from security risk. A new endpoint requires review; it is never auto-malicious. Absence of findings is not proof of safety.
- minSdk 26; Android 9 behaviour must keep working. No unnecessary cloud dependencies. Performance must suit limited RAM/battery.

## Workflow

Before editing: inspect current files, `git status`, preserve uncommitted work, pick the sprint from verified remaining work in `docs/DEVELOPMENT_STATUS.md`.
After editing: run unit tests, debug build, lint, focused instrumentation tests when a device is attached; record exact counts; report incomplete work honestly. Small reviewable changes; tests must exercise production behaviour; transactional persistence for auditable changes; no fake or disconnected UI.

## Build & test

Gradle 9.6.0 wrapper, **AGP 8.9.2** (8.13.2 is incompatible with Gradle 9.6 — do not let the IDE upgrade assistant change it), Kotlin 2.1.20. JDK: Android Studio JBR (not on PATH).

```bash
export JAVA_HOME=~/Downloads/android-studio-rabbit2-patch1-linux/android-studio/jbr
./gradlew :app:assembleDebug
./gradlew :app:testDebugUnitTest
./gradlew :app:lintDebug
./gradlew :app:connectedDebugAndroidTest   # needs FIG-LX1 (or emulator) attached
```

Run tasks separately and report real exit codes; don't hide failures behind pipelines.

## Housekeeping

- Git is initialised. Commit after each verified sprint. The llama.cpp submodule was removed on 2026-11-24 (see `docs/LLM_REMOVAL_AUDIT.md`); there is no native build anymore — no NDK/CMake required.
- The IDE's AGP Upgrade Assistant previously broke the build silently (8.9.2→8.13.2). Reject or revert it; upgrades require a deliberate toolchain decision.
- Missing AGENTS.md files in subdirectories are not errors — this root file is the only one.
