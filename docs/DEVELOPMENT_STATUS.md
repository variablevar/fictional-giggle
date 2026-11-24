# CyberGuard AI — Development Status

Last verified: 2026-11-23, against source and executed test runs (device: Huawei FIG-LX1, Android 9/API 28).

## 1. Repository and Git status

- Repository: `/home/gt/Desktop/CyberGuard-Mobile`, single module `:app`, package `ai.cyberguard.mobile`, versionCode 2 / `0.2.0`.
- **Git initialised 2026-11-23** with a baseline commit and hardened `.gitignore` (secrets, keystores, databases, logs, model files, build outputs excluded). `third_party/llama.cpp` is a registered submodule pinned at `e574a17b062be51b98e239ccd3d3743e3d902333`. Standing rules for agents live in the root `AGENTS.md`.

## 2. Build toolchain

- Gradle 9.6.0 (wrapper), AGP **8.9.2**, Kotlin 2.1.20, Compose BOM 2025.01.00, Room 2.8.5 (kapt), WorkManager 2.9.1, Java 17 target, NDK 30 / CMake 4.1.2.
- JDK is supplied by the Android Studio JBR; the IDE added `foojay-resolver-convention` to `settings.gradle.kts` and configured Daemon JVM criteria.
- **Incident (2026-11-20):** the IDE's AGP Upgrade Assistant silently bumped AGP to 8.13.2, which is incompatible with Gradle 9.6.0 (`InternalProblems` API removed) and broke all builds. Reverted to the proven 8.9.2. An AGP upgrade requires a deliberate Gradle downgrade to 9.5 or an AGP 9 migration; it has not been done.

## 3. Android SDK configuration

- compileSdk 35, targetSdk 35, minSdk 26 (covers FIG-LX1 API 28). ABI: arm64-v8a only.
- Manifest permissions: `INTERNET`, `ACCESS_NETWORK_STATE`, `POST_NOTIFICATIONS`. No services or receivers registered; no foreground-service permissions yet.
- `allowBackup=false`, cleartext traffic disabled. Telemetry pairing token (when that feature is wired) uses EncryptedSharedPreferences.

## 4. Room database and migration state

- **Schema version 10**, 15 entities, sequential non-destructive migrations 1→10, no destructive fallback.
- `room.schemaLocation` is configured; the v10 schema is exported at `app/schemas/ai.cyberguard.mobile.data.SecurityDatabase/10.json`. Historical v1–v9 schemas predate export and are unrecoverable from this repo, so full 1→10 `MigrationTestHelper` coverage is not possible; migration 4→5 has a JVM-level SQL test, and upgrade-from-old-schema testing remains a gap.
- Audit ledger: `security_audit_events` with unique `eventId` + `idempotencyKey`; `@Transaction` wrappers with a `requireAuditInserted` guard ensure state transitions (device trust, smart-alert ack, incident status, accepted IDS events) cannot commit without their audit record — a conflict throws and rolls back. Hash-chain fields (`previousHash`/`eventHash`) are populated transactionally by `addChainedAuditEvent`; discovery lifecycle events (started/completed/failed/cancelled) are chained. `SCOPE_APPROVED` is declared but still never emitted.

## 5. Test baseline (executed on 2026-11-21/23, not historical)

- `:app:assembleDebug` — PASSED, exit 0 (includes llama.cpp native build)
- `:app:testDebugUnitTest` — **87 passed, 0 failed**, exit 0 (14 suites)
- `:app:lintDebug` — PASSED, exit 0
- `:app:connectedDebugAndroidTest` (FIG-LX1) — **16 tests: 15 passed, 1 failed**, 0 skipped
  - Sole failure: `AntaresAnalystEndToEndTest.importedAntaresLoadsAndReceivesAnalystQuestion` — pre-existing Compose 20s condition timeout, LLM area, frozen per project rule. Confirmed from the XML report; untouched.
  - Includes 5 Compose UI tests for the Discovery Results screen and 8 real-SQLite audit-integrity tests; `NativeLlmSmokeTest` passes.

## 6. Feature implementation matrix

| Feature | Status | Evidence |
|---|---|---|
| Authorised bounded TCP discovery (RFC1918 /16–/30, ports 22/80/443/445, 4-way concurrency, batch persistence, cancel/fail audit) | VERIFIED_WORKING | `security/NetworkDiscovery.kt`, `DiscoveryExecutionPolicy.kt`; device test `completedDiscoveryAuditsStartedAndCompletedInChainOrder` |
| 254-host enumeration cap | VERIFIED LIMITATION | `SecurityAnalysis.kt:21` — larger approved scopes are silently truncated; coverage stats record only what was checked |
| Scope approval audit event | NOT_IMPLEMENTED | `AuditEventCategory.SCOPE_APPROVED` never emitted |
| Asset inventory + audited trust labelling | VERIFIED_WORKING | `SecurityDatabase.kt:256`, device tests |
| Asset change detection (strict comparability, baseline) | VERIFIED_WORKING | `AssetChangeDetector.kt`, 13 JVM tests |
| Findings (new/service-change/missing, honest wording) | VERIFIED_WORKING | `NetworkDiscovery.kt` |
| Suricata EVE import, dedupe, incident correlation, audited atomic insert | VERIFIED_WORKING | `SecurityAnalysis.kt`, `SecurityDatabase.kt:283`, device tests |
| Smart alerts (rule engine, dedupe, audited ack) | PARTIALLY_IMPLEMENTED | `SmartAlertRuleEngine.kt`; evaluated only after manual scans from the ViewModel, not from `MonitoringWorker` |
| Posture scorecard (16 controls, attestations, snapshots) | VERIFIED_WORKING | `SecurityPostureEvaluator.kt`, 8 JVM tests |
| Audit timeline screen | PARTIALLY_IMPLEMENTED | `CyberGuardApp.kt` AuditScreen — list only; no search/filter/pagination |
| Audit hash chain | VERIFIED_WORKING (2026-11-20) | `addChainedAuditEvent`; device tests verify linkage/recomputation |
| Scheduled monitoring (WorkManager, 15 min best-effort, retry cap 3, cancellation-safe, legacy self-termination, enabled flag, last-success/failure status, Settings toggle) | VERIFIED_WORKING (2026-11-21) | `monitoring/MonitoringWorker.kt`, `MonitoringAttemptPolicyTest` |
| Notifications | PARTIALLY_IMPLEMENTED | `FindingNotifier.kt` — one channel, random IDs, no tap-to-evidence, no cooldown/quiet hours/sound options; permission requested at cold start without rationale |
| Connectivity events (disconnect/restore, transport change incl. mobile fallback, internet validation loss/restore; flap hysteresis 10 s; handset-only wording; chained audit persistence) | VERIFIED_WORKING (2026-11-24) | `monitoring/ConnectivityEventMonitor.kt`, `ConnectivityTransitionPolicy.kt` + 8 JVM tests, device test `connectivityTransitionsPersistAsChainedAuditEvents`; process-lifetime only (records while the app process is alive) |
| Foreground monitoring service (Mode B) | NOT_IMPLEMENTED | — |
| Connectivity events in background (no app process) | NOT_IMPLEMENTED | `registerDefaultNetworkCallback` is process-bound; documented limitation |
| Post-scan results screen | VERIFIED_WORKING (2026-11-23) | Auto-navigates after successful manual scan only; coverage stats incl. 254-cap truncation warning; ownership vs security flags separated; historic-vs-current labels; 5 device-verified Compose tests |
| Network map | NOT_IMPLEMENTED | — |
| mDNS/SSDP enrichment | INTERFACE_ONLY | `NetworkDiscoveryProvider.kt`, `NetworkInventoryAdapter` — no implementations or call sites |
| Router inventory adapters | INTERFACE_ONLY | same |
| `SuricataHttpsConnector` | INTERFACE_ONLY (dead code) | no call site; no pairing UI |
| CSV/JSONL export | INTERFACE_ONLY | `DiscoveryCoverageReport.exportCsv` has no UI call site; no audit export |
| RoboShadow comparison tool | VERIFIED_WORKING | `DiscoveryCoverageDiagnostics.kt`, JVM tests |
| Analyst (deterministic) + LLM/JNI | FROZEN — working, do not touch | `security/analyst/*`; known E2E timeout failure is pre-existing |
| Settings text "this build does not include a native inference engine" | DEFECT (stale) | native lib builds and smoke test passes; text is outdated but in frozen LLM UI area — flagged, not changed |

## 7. P0 defects

All P0 audit-integrity defects from Sprint 1 are **closed and device-verified** (2026-11-20/21): schema export, hash-chain population, discovery-start auditing, atomicity rollback tests. Remaining P0-adjacent items: no version control; no real old-schema migration tests (blocked by missing historical schema JSONs).

## 8. P1 product blockers

1. ~~Post-scan results flow~~ — done 2026-11-23.
2. Foreground monitoring mode + monitoring state machine (STOPPED/ACTIVE/DEGRADED/…) missing.
3. ~~Connectivity event detection and audit persistence~~ — done 2026-11-24 (process-lifetime limitation documented).
4. Notifications lack channels-by-severity, cooldowns, quiet hours, tap-to-evidence, sound options; alerts only evaluated on manual scans.

## 9. Battery/performance risks

- 15-minute periodic full-scope TCP scan is the WorkManager floor; on a /24 this is ~1,000 socket attempts per run. Acceptable but not tunable by the user yet.
- Worker retries capped at 3; no unbounded coroutines (semaphore = 4 hosts, batches of 16).
- Findings table grows without retention controls; repeated service oscillation can insert near-duplicate findings.

## 10. Security and privacy risks

- Hash chain detects local modification/reordering but is not tamper-proof against full device compromise (documented in-app and in code).
- Notification content is not yet minimised for lock-screen privacy.
- `telemetry_secrets` uses EncryptedSharedPreferences (good) but the connector is unused; pairing UI absent.
- No root-only or privileged APIs used anywhere; no unauthorised scan paths found — scope validation is enforced before any socket attempt.

## 11. Roadmap (confirmed order)

1. ~~Sprint 0 audit~~ / ~~Sprint 1 audit integrity~~ / ~~Sprint 2 post-scan results~~ / ~~Sprint 3 Mode A monitoring~~ — done and device-verified.
2. Sprint 3 remainder: connectivity events + monitoring state machine + foreground service (Mode B) — **next**.
3. Sprint 4: notification system (channels, cooldowns, quiet hours, tap-to-evidence, sound) + alerts from background scans.
4. Sprint 5–6: mDNS/SSDP providers, network map.
5. Sprint 7–8: audit search/filter/pagination, CSV/JSONL export, retention.
6. Sprint 9: release hardening.

## 12. Known pre-existing failure (kept separate per project rule)

`AntaresAnalystEndToEndTest` — Compose condition timeout after 20 s waiting for "Local AI loaded…" (no model is imported in the test environment). Reproduced 2026-11-21. LLM work is frozen; not a regression from any sprint.
