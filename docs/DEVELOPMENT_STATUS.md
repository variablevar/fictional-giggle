# CyberGuard AI — Development Status

Last verified: 2026-12-04, against source and executed test/build runs. Current verification: 153 JVM tests, debug build, lint, and R8 release build pass; the full connected suite passes 41/41 on Huawei FIG-LX1 (Android 9/API 28). Sony SOG06 (Android 14) full-suite verification passed earlier; repeat it after the next device-specific change.

## Current product-plan session delta (updated 2026-12-04)

The following accepted, uncommitted work is implemented. Test status is stated precisely; do not infer device verification where none exists.

- Phase 1 notification foundation: smart rules are evaluated after manual, WorkManager, and dedicated-service scans; severity channels, cooldown, quiet hours, sound/vibration selection, reduced lock-screen content, and notification-to-evidence navigation are implemented.
- Phase 0 safety baseline: first-scan capability acknowledgement, `SCOPE_APPROVED` chained audit insertion before discovery, schema v12 assessment sessions, and a real 11→12 `MigrationTestHelper` test are implemented. Assessments link scope approval and discovery outcome.
- Phase 2/3 operator workflow: reports carry scope and limitations; deliberate human-readable, CSV, and JSONL sharing records audit evidence; trust, finding lifecycle, and asset-change acknowledgements require operator rationale and atomic audit insertion.
- Phase 4 import foundation: `docs/PROVIDER_INVENTORY_IMPORT_CONTRACT.md` defines the provider-neutral, read-only CSV contract. Preview validates IPv4 rows before persistence. Schema v13 retains imported rows, source batch, row number, provider, source method, and reported-evidence quality separately from handset observations. Reports and CSV/JSONL exports retain this distinction. A compiled 12→13 `MigrationTestHelper` test verifies existing assets survive and imported rows can persist after upgrade.
- Consultant validation: `docs/CONSULTANT_FIELD_TRIAL_PROTOCOL.md`, `docs/CONSULTANT_FIELD_TRIAL_RECORD_TEMPLATE.md`, and `docs/CONSULTANT_FIELD_TRIAL_INTERVIEW_GUIDE.md` define authorised trial handling, anonymous metric capture, recruitment/interview prompts, and explicit exclusion of customer network data from trial notes.
- Multi-site isolation foundation: schema v15 gives core assessment evidence a site key and changes asset identity to `(siteId, ipAddress)`. Discovery, the main inventory streams, posture input, comparison, reports, and CSV/JSONL exports now use the active legacy site’s core evidence. Unscoped incidents are deliberately excluded from those site outputs.
- Multi-site isolation, evidence tables (2026-11-28): schema v16 adds `siteId` to `security_events` (rebuilt so dedupe uniqueness is per site), `incidents`, `incident_history`, `smart_alerts`, and `security_posture_snapshots`. IDS import, incident correlation, smart-alert generation/delivery, posture snapshots, the main UI streams, and Security Investigation evidence now stay inside the active legacy site. A real 15→16 `MigrationTestHelper` test verifies preservation, legacy backfill, and per-site dedupe independence. Audit events remain deliberately unscoped (append-only history is never rewritten).
- Multi-site isolation, monitoring binding (2026-11-28): background monitoring is bound to one explicit site. `MonitoringSiteBinding` records the bound site when scheduled or dedicated monitoring is enabled and clears it on disable; WorkManager and dedicated-service scans pass the bound site to `NetworkDiscovery` explicitly instead of relying on the legacy default. An absent binding resolves to the legacy site so existing installations are unaffected.
- Multi-site isolation, site switching (2026-11-28): site profiles can now be created, selected, and archived from Settings. The active site is persisted and every evidence stream (assets, sessions, assessments, changes, findings, events, incidents, alerts, posture snapshots, imported inventory, Security Investigation context, reports, CSV/JSONL exports) follows it. Switching stops background monitoring because it is bound to one site; archiving never deletes records and is blocked for the active and legacy sites (`SiteProfilePolicy`). Site creation and archive are audited atomically (`SITE_CREATED`/`SITE_ARCHIVED`); switching itself is a view preference and is not audited. Also fixed two pre-existing gaps: manual assessments and imported inventory rows now record the active site instead of silently defaulting to legacy.

- Sprint 7 audit timeline (2026-11-28): the audit screen now searches (literal text — LIKE wildcards stripped by `AuditQueryPolicy`), filters by category, and pages older events in bounded 50-row pages. A filtered `auditTimeline` DAO query backs it; the unfiltered latest-200 stream still feeds export history.

Latest verification (site switching, 2026-11-28): `:app:testDebugUnitTest` **137 passed, 0 failed** (26 suites), `:app:assembleDebug` exit 0, `:app:lintDebug` exit 0. Focused `:app:connectedDebugAndroidTest` on Sony SOG06/Android 14 passed **2/2** for `SiteProfileAuditTest` (audited create/archive, archive no-op repeat, audit-conflict rollback). Full connected-suite rerun and Huawei FIG-LX1/API 28 re-verification remain pending; the earlier dedicated-service focused run still needs a device re-run (device had disconnected).

- Sprint 8 evidence retention (2026-11-28): bounded 30-day retention. Only bulk rows expire — TCP probe observations and mDNS advertisements of completed sessions, plus acknowledged smart alerts. The audit ledger, findings, incidents, session summaries, imported inventory, and site profiles are never pruned. Pruning runs after every completed scan (manual, WorkManager, dedicated) via `AlertPipeline.processCompletedScan`, and each non-empty prune commits atomically with a chained `EVIDENCE_RETENTION_APPLIED` audit event; a failed audit insert rolls the deletions back.

Latest verification (Sprint 7 audit timeline, 2026-11-28): `:app:testDebugUnitTest` **141 passed, 0 failed** (27 suites), `:app:assembleDebug` exit 0, `:app:lintDebug` exit 0. **Full `:app:connectedDebugAndroidTest` on Sony SOG06/Android 14 passed 38/38**, incl. 4 new `AuditTimelineQueryTest` DAO tests. Note: an earlier full-suite attempt failed 9 Compose UI tests because the device display dozed mid-run (environmental, not a regression); keeping the screen awake resolved it. Huawei FIG-LX1/API 28 re-verification remains pending.

- Sprint 6 SSDP provider (2026-11-28): SSDP/UPnP M-SEARCH discovery (`monitoring/SsdpDiscovery.kt`) runs after manual scans alongside mDNS — bounded 3 s budget, ≤20 responses, multicast lock always released, failures never fail the scan. Responses are self-reported and persisted per session in `ssdp_advertisements` (schema v17) with REPORTED provenance; LOCATION URLs are stored as text and never fetched. Shown on the scan and results screens with the same honesty wording as mDNS. Kept out of TCP comparability and covered by the 30-day retention prune.

Latest verification (Sprint 8 evidence retention, 2026-11-28): `:app:testDebugUnitTest` **143 passed, 0 failed** (28 suites), `:app:assembleDebug` exit 0, `:app:lintDebug` exit 0. Focused `:app:connectedDebugAndroidTest` on Sony SOG06/Android 14 passed **1/1** for `EvidenceRetentionTest` (eligible rows pruned, ineligible rows and session summaries preserved, prune audited atomically, empty second pass appends nothing). Huawei FIG-LX1/API 28 re-verification remains pending.

- Sprint 6 network map (2026-11-28): a logical map screen built from CyberGuard's own records only — the handset's Wi-Fi attachment (IP/SSID/gateway) and the active site's recorded assets, sorted numerically, with operator-name/hostname label precedence and no fabricated vendor, OS, or topology. The screen states plainly that it is not a measured topology. `security/NetworkMapModel.kt` is pure and JVM-tested; the screen itself has no dedicated Compose test yet.

- Sprint 9 release hardening (2026-11-29): lock-screen notification content minimised — alert and dedicated-monitoring notifications use `VISIBILITY_PRIVATE`, so assessment content stays behind the lock screen. The dead `SuricataHttpsConnector` (unused HTTPS client + credential store with no call site) was removed per the deferred-integration rule, together with the `androidx.security:security-crypto` dependency it was the only consumer of; the `telemetry_sources` table and posture input are unaffected. Release builds now run R8 (`isMinifyEnabled` + `isShrinkResources`): unsigned release APK 2,197,332 bytes (~2.1 MiB) vs debug 17,945,194 bytes (~17.1 MiB). Version bumped to `0.3.0` (versionCode 3). Release signing/keystore remains an owner decision. Notification permission is only requested from the Settings explanation card, never at cold start.

Huawei verification (2026-11-29, FIG-LX1, Android 9/API 28): **full `:app:connectedDebugAndroidTest` passed 40/40**, closing the long-pending API 28 re-verification. Three Compose results-screen assertions initially failed because the FIG-LX1's smaller display pushes target nodes below the fold; the tests now scroll to their targets (the one edge-clipped line is existence-checked). **Release smoke passed**: the R8 release APK (debug-signed locally, test-only) installed, launched, and rendered the dashboard on API 28 with no crash; the debug build was reinstalled afterwards.

- Phase 4 reconciliation view (2026-12-03): the imported-inventory screen is now a full reconciliation view per the provider contract — summary counts, matched addresses showing both records side by side, provider-only rows, and handset records absent from the export. All comparisons use exact IPv4 equality and are labelled address comparisons, never identity proof; reconciliation never alters either record set. Pure builder `security/InventoryReconciliation.kt` (3 JVM tests).

- Premium dual-audience UI/UX (Phase A–E complete, 2026-12-04): `docs/PREMIUM_UI_DUAL_AUDIENCE_UX_PLAN.md` defines the visual and language system. Theme tokens, shapes, shared primary-action/plain-language evidence components, dashboard, approved-check flow, results, device review, guided device recognition, asset-change review, network view, alerts, reports, audit presentation, security posture, investigation queue and detail, record-review assistant, and Settings use a business-owner-first hierarchy while preserving consultant technical evidence through explicit technical/export/audit surfaces. A first-run dashboard action now explains what the handset can and cannot observe before directing the owner to approve an authorised range. Guided device recognition now describes an ownership decision—not a safety verdict—and its UI regression test verifies the no-devices-to-review state. Security posture now turns its score, evidence coverage, actions, and limitation into a business health-review narrative, leaving policy/control details behind an explicit IT-review section. Asset-change review now uses plain decision language and filters while retaining its address, port, baseline, and audited rationale. The network view now states its recorded-device scope and non-topology limitation before showing phone context and device cards. Investigation queue and detail explain observations as review items—not proof of compromise—and preserve technical correlation records through explicit disclosure. The offline record-review assistant starts with business questions and makes clear that deterministic local-record answers cannot manufacture evidence or prove an incident. Settings makes the separation of client-site records, report display name, notifications, and advanced monitoring explicit. Phase E added a real Compose regression test proving technical details are explicitly disclosed after the owner summary. These refinements passed `:app:testDebugUnitTest` **153/153**, `:app:assembleDebug`, `:app:lintDebug`, and the full Huawei FIG-LX1/API 28 connected suite **41/41**.

- Approved-check session detail (2026-12-04): owner-facing summary now precedes the approved range, status, counts, and any error; those exact technical values remain available through explicit disclosure.

Latest verification (provider-record reconciliation language, 2026-12-04): `:app:testDebugUnitTest` **153 passed, 0 failed** (31 suites), `:app:assembleDebug` exit 0, `:app:lintDebug` exit 0. **Full `:app:connectedDebugAndroidTest` on Huawei FIG-LX1/Android 9 passed 41/41.**

Historical verification (schema v15, superseded by the current full-device verification): focused Sony SOG06/Android 14 test passed **1/1** for `SiteScopedAssetMigrationTest` (v14→v15 asset preservation and same-IP separation by site).

Historical verification (schema v16, superseded by the current full-device verification): focused Sony SOG06/Android 14 test passed **1/1** for `SiteScopedEvidenceMigrationTest` (v15→v16).

Historical verification (monitoring site binding): the focused Sony dedicated-service test was interrupted by ADB disconnect; later full connected-device suites provide broader regression coverage.

## 1. Repository and Git status

- Repository: `/home/gt/Desktop/CyberGuard-Mobile`, single module `:app`, package `ai.cyberguard.mobile`, versionCode 3 / `0.3.0`.
- **Git initialised 2026-11-23** with a baseline commit and hardened `.gitignore` (secrets, keystores, databases, logs, model files, build outputs excluded). The llama.cpp submodule was removed with the LLM feature (2026-11-24). Standing rules for agents live in the root `AGENTS.md`.

## 2. Build toolchain

- Gradle 9.9.2 (wrapper, owner-approved), AGP **8.9.2**, Kotlin 2.1.20, Compose BOM 2025.01.00, Room 2.8.5 (kapt), WorkManager 2.9.1, Java 17 target. **No NDK/CMake/native build** — removed with the LLM feature.
- JDK is supplied by the Android Studio JBR; the IDE added `foojay-resolver-convention` to `settings.gradle.kts` and configured Daemon JVM criteria.
- **Incident (2026-11-20):** the IDE's AGP Upgrade Assistant silently bumped AGP to 8.13.2, which is incompatible with Gradle 9.6.0 (`InternalProblems` API removed) and broke all builds. Reverted to the proven 8.9.2. An AGP upgrade requires a deliberate Gradle downgrade to 9.5 or an AGP 9 migration; it has not been done.

## 3. Android SDK configuration

- compileSdk 35, targetSdk 35, minSdk 26 (covers FIG-LX1 API 28). No ABI filter (all supported ABIs; only androidx native libs are packaged).
- Manifest permissions: `INTERNET`, `ACCESS_NETWORK_STATE`, `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC`. `DedicatedMonitoringService` (dataSync FGS) registered; no receivers.
- `allowBackup=false`, cleartext traffic disabled.

## 4. Room database and migration state

- **Schema version 17**, sequential non-destructive migrations 1→17, no destructive fallback. v11 adds `mdns_advertisements`; v12 adds assessment sessions; v13 adds `imported_inventory`; v14 adds a preserved `site_profiles` legacy-record anchor; v15 adds site IDs to core assessment evidence and changes asset identity to `(siteId, ipAddress)` without exposing multi-site switching; v16 adds site IDs to `security_events` (rebuilt: dedupe uniqueness is now `(siteId, dedupeKey)`), `incidents`, `incident_history`, `smart_alerts`, and `security_posture_snapshots`; v17 adds `ssdp_advertisements` for self-reported UPnP evidence.
- `room.schemaLocation` is configured; schemas **10–17** are exported under `app/schemas/`. v1–v9 predate export and are unrecoverable from this repo, so full 1→17 `MigrationTestHelper` coverage is not possible; 10→11, 11→12, 12→13, 13→14, 14→15, 15→16, and 16→17 have real migration tests. The focused 14→15, 15→16, and 16→17 tests passed on Sony SOG06/Android 14. The later full Huawei suite passed 40/40 on Android 9/API 28.
- Audit ledger: `security_audit_events` with unique `eventId` + `idempotencyKey`; `@Transaction` wrappers with a `requireAuditInserted` guard ensure state transitions (device trust, smart-alert ack, incident status, accepted IDS events) cannot commit without their audit record — a conflict throws and rolls back. Hash-chain fields (`previousHash`/`eventHash`) are populated transactionally by `addChainedAuditEvent`; discovery lifecycle events (started/completed/failed/cancelled) are chained. `SCOPE_APPROVED` is declared but still never emitted.

## 5. Test baseline (executed 2026-11-24 after LLM removal; counts legitimately lower because inference tests were deleted)

- `:app:assembleDebug` — PASSED, exit 0 (from clean outputs; no NDK/CMake/native build remains)
- `:app:testDebugUnitTest` — **131 passed, 0 failed**, exit 0 (24 suites; 2026-11-28 after schema v16)
- `:app:lintDebug` — PASSED, exit 0
- Debug APK after removal: **18,600,856 bytes (~17.7 MiB)** vs 31,645,609 bytes before (−41%); packaged `.so` count 4 (all androidx) vs 6 (incl. ~13 MB llama/ggml)
- `:app:connectedDebugAndroidTest` — 2026-11-26 FIG-LX1 (Android 9): **21/21 passed**. 2026-11-27 Sony SOG06 (Android 14): **23/23 passed**, incl. Sprint 5.1 migration/persistence tests and Sprint UX-1 plain-English results card. A kotlinx-serialization 1.6.3/1.8.1 strict-constraint clash in room-testing was diagnosed and fixed via an aligned `force`. FIG-LX1 re-run pending (phone unplugged).
  - Sole historical failure (pre-removal): `AntaresAnalystEndToEndTest.importedAntaresLoadsAndReceivesAnalystQuestion` — removed with the LLM feature on 2026-11-24.
  - Includes 5 Compose UI tests for the Discovery Results screen and 8 real-SQLite audit-integrity tests.

## 6. Feature implementation matrix

| Feature | Status | Evidence |
|---|---|---|
| Authorised bounded TCP discovery (RFC1918 /16–/30, ports 22/80/443/445, 4-way concurrency, batch persistence, cancel/fail audit) | VERIFIED_WORKING | `security/NetworkDiscovery.kt`, `DiscoveryExecutionPolicy.kt`; device test `completedDiscoveryAuditsStartedAndCompletedInChainOrder` |
| 254-host enumeration cap | VERIFIED LIMITATION | `SecurityAnalysis.kt:21` — larger approved scopes are silently truncated; coverage stats record only what was checked |
| Scope approval audit event | IMPLEMENTED (local build/unit verification) | Chained `SCOPE_APPROVED` insertion precedes discovery; device re-verification pending |
| Asset inventory + audited trust labelling | VERIFIED_WORKING | `SecurityDatabase.kt:256`, device tests. Dashboard "Online in latest check" counts only endpoints with a positive response in the latest completed session; full history retained in DB and inventory (2026-11-26 fix) |
| Asset change detection (strict comparability, baseline) | VERIFIED_WORKING | `AssetChangeDetector.kt`, 13 JVM tests |
| Findings (new/service-change/missing, honest wording) | VERIFIED_WORKING | `NetworkDiscovery.kt` |
| Suricata EVE import, dedupe, incident correlation, audited atomic insert | VERIFIED_WORKING | `SecurityAnalysis.kt`, `SecurityDatabase.kt:283`, device tests. Import, per-site dedupe, and incident correlation are site-scoped (schema v16); correlation never merges incidents across sites |
| Smart alerts (rule engine, dedupe, audited ack) | PARTIALLY_IMPLEMENTED | `SmartAlertRuleEngine.kt`; evaluated after manual, WorkManager, and dedicated-service scans; alerts and their delivery are site-scoped (schema v16) |
| Posture scorecard (16 controls, attestations, snapshots) | VERIFIED_WORKING | `SecurityPostureEvaluator.kt`, 8 JVM tests; snapshots are recorded per site (schema v16); attestations remain operator-global by design |
| Audit timeline screen | IMPLEMENTED (local + full device suite 2026-11-28) | `CyberGuardApp.kt` AuditScreen — literal-text search, category filter, 50-row paging via `AuditQueryPolicy` + filtered `auditTimeline` DAO query |
| Audit hash chain | VERIFIED_WORKING (2026-11-20) | `addChainedAuditEvent`; device tests verify linkage/recomputation |
| Scheduled monitoring (WorkManager, 15 min best-effort, retry cap 3, cancellation-safe, legacy self-termination, enabled flag, last-success/failure status, Settings toggle) | VERIFIED_WORKING (2026-11-21) | `monitoring/MonitoringWorker.kt`, `MonitoringAttemptPolicyTest` |
| Notifications | IMPLEMENTED (2026-11-28; lock-screen minimisation 2026-11-29) | `FindingNotifier.kt`/severity channels, cooldown, quiet hours, tap-to-evidence, sound/vibration options, `VISIBILITY_PRIVATE`; permission requested only from the Settings explanation card |
| Connectivity events (disconnect/restore, transport change incl. mobile fallback, internet validation loss/restore; proper raw→pending→committed state machine, monotonic deadlines, cancellable-delay confirmation, flap-safe handoffs, chained audit persistence with replay-safe sequence keys) | VERIFIED_WORKING (2026-11-24) | `monitoring/ConnectivityStateMachine.kt` (16 JVM tests), `ConnectivityEventRecorder.kt` + `ConnectivityEventMonitor.kt` (4 device tests), audit categories; process-lifetime only |
| Monitoring state machine (STOPPED/STARTING/ACTIVE/DEGRADED/PAUSED/NETWORK_UNAVAILABLE/ERROR + mode NONE/SCHEDULED/DEDICATED, persisted, shown in Dashboard/Settings) | VERIFIED_WORKING (2026-11-24) | `monitoring/MonitoringStatusStore.kt`, `MonitoringStatusReducer` (7 JVM tests), worker/service updates |
| Dedicated monitoring — Mode B foreground service (dataSync, persistent notification + Stop, PAUSED when offline, bounded 15–60 min interval, no wakelocks, scan coordination shared with WorkManager, modes exclusive, bound to one explicit site via `MonitoringSiteBinding`) | VERIFIED_WORKING (2026-11-24; site binding 2026-11-28 local verification, device run pending) | `monitoring/DedicatedMonitoringService.kt`, manifest FGS + type permissions, device test `DedicatedMonitoringServiceTest` |
| Connectivity events in background (no app process) | PARTIALLY_IMPLEMENTED | covered only while the dedicated service or app process is alive; no always-on guarantee by design |
| Post-scan results screen | VERIFIED_WORKING (2026-11-23) | Auto-navigates after successful manual scan only; coverage stats incl. 254-cap truncation warning; ownership vs security flags separated; historic-vs-current labels; 5 device-verified Compose tests |
| Multi-site client records (create / switch / archive; per-site evidence isolation; non-destructive archive; audited lifecycle) | IMPLEMENTED (local + focused device verification 2026-11-28) | `SecurityDatabase.kt` site DAO transactions, `SiteProfilePolicy.kt`, Settings site card, `SiteProfileAuditTest` (2 device tests) |
| SSDP/UPnP discovery (M-SEARCH, 3 s budget, ≤20 responses, multicast lock always released, self-reported provenance, **persisted per session in `ssdp_advertisements` (schema v17)**, LOCATION never fetched, shown on scan and results screens) | IMPLEMENTED (local + focused device verification 2026-11-28; FIG-LX1 re-run pending) | `monitoring/SsdpDiscovery.kt`, `SsdpResponseParserTest` (4 JVM tests), `SsdpAdvertisementMigrationTest` |
| Network map (logical view of handset attachment + active-site recorded endpoints; honest non-topology wording; numeric ordering; label precedence with no fabrication) | IMPLEMENTED (local + full device suite 2026-11-28) | `security/NetworkMapModel.kt` (3 JVM tests), `NetworkMapScreen` |
| mDNS/DNS-SD discovery (NsdManager, 10 service types, 5 s budget, ≤10 resolutions, multicast lock always released, self-reported provenance, hostname enrichment of known assets, **persisted per session in `mdns_advertisements` (schema v11), shown on the results screen**) | VERIFIED_WORKING (Sony SOG06, Android 14, 2026-11-27; FIG-LX1 re-run pending) | `monitoring/MdnsDiscovery.kt`, `MdnsResultProcessorTest` (3 JVM tests), `MdnsAdvertisementPersistenceTest` (incl. real MigrationTestHelper 10→11) |
| ARP-table MAC enrichment + OUI vendor (kernel ARP = genuine-communication evidence only; invalid IPs/multicast excluded; randomised/locally administered MACs never vendor-labelled; stored MAC never overwritten by IP reuse) | VERIFIED_WORKING (Sony SOG06, Android 14, 2026-11-27; FIG-LX1 re-run pending) | `security/NetworkContextEnrichment.kt` (7 JVM tests), wired into `NetworkDiscovery.scan` |
| Local network context (SSID/gateway/DNS/own IP + suggested scope chip on the Scan screen) | VERIFIED_WORKING (Sony SOG06, Android 14, 2026-11-27; FIG-LX1 re-run pending) | `monitoring/LocalNetworkContextProvider.kt` |
| mDNS advertisements kept OUT of TCP observation tables | DESIGN | prevents false service-change churn in comparability |
| Router/AP inventory CSV import | IMPLEMENTED (local + device verification) | Preview/validation, schema v13 persistence, batch and row provenance, separate observation source; reconciliation view (matched/provider-only/handset-only) added 2026-12-03; no credentials or direct provider API |
| `SuricataHttpsConnector` | REMOVED (2026-11-29) | unused HTTPS client + credential store deleted with the deferred-integration rule; rebuild from the provider contract if a reviewed integration is chosen |
| CSV/JSONL export | IMPLEMENTED (local build/unit verification) | Deliberate Android share flow, export-preparation audit, and separate imported-inventory provenance |
| Guided device naming ("Name your devices" — plain-English cards with vendor/service hints, audited name+trust via `labelAssetWithAudit`, entries from results screen and inventory) | VERIFIED_WORKING (build/unit; device run pending — phone disconnected) | `GuidedNamingContent` + `CyberGuardViewModel.nameAsset` (DEVICE_RENAMED audit), 4 Compose tests written |
| Plain-English operator UX (one-tap "Check my business network" with auto-suggested range, plain consent with named network, plain results summary, coverage note in business language, technical detail behind Advanced) | VERIFIED_WORKING (Sony SOG06, 2026-11-27) | `security/PlainEnglishPresenter.kt` (7 JVM tests) + results/scan screens |
| RoboShadow comparison tool | VERIFIED_WORKING | `DiscoveryCoverageDiagnostics.kt`, JVM tests |
| Analyst / Security Investigation (deterministic-only after LLM removal) | VERIFIED_WORKING | `security/analyst/AnalystEngine.kt` (DeterministicAnalyst, evidence retrieval/validation); evidence retrieval is limited to the active site (schema v16); historical `analyst_*` rows and all origin enum values preserved; renamed "Security Investigation" in UI |
| LLM inference (Antares, llama.cpp, GGUF, JNI, model import) | REMOVED (2026-11-24, owner decision) | see `docs/LLM_REMOVAL_AUDIT.md`; native build, submodule, inference code/tests deleted; no replacement framework |

## 7. P0 defects

All P0 audit-integrity defects from Sprint 1 are **closed and device-verified** (2026-11-20/21): schema export, hash-chain population, discovery-start auditing, atomicity rollback tests. Remaining P0-adjacent items: no migration coverage for schema versions 1–9 (blocked by missing historical schema JSONs; 10→11 is covered).

## 8. P1 product blockers

1. ~~Post-scan results flow~~ — done 2026-11-23.
2. ~~Foreground monitoring mode + monitoring state machine~~ — done 2026-11-24 (Android may still kill the service under memory pressure; documented).
3. ~~Connectivity event detection and audit persistence~~ — done 2026-11-24.
4. ~~Notifications lack channels-by-severity, cooldowns, quiet hours, tap-to-evidence, sound options; alerts only evaluated on manual scans.~~ — done 2026-11-28 (Phase 1 notification foundation; severity channels, cooldown, quiet hours, tap-to-evidence, background-scan evaluation).

## 9. Battery/performance risks

- 15-minute periodic full-scope TCP scan is the WorkManager floor; on a /24 this is ~1,000 socket attempts per run. Acceptable but not tunable by the user yet.
- Worker retries capped at 3; no unbounded coroutines (semaphore = 4 hosts, batches of 16).
- Findings table is retained indefinitely by design (assessment record); bulk growth is bounded by the 30-day retention of probe observations, mDNS rows, and acknowledged alerts (Sprint 8, 2026-11-28). Near-duplicate findings from service oscillation remain a known limitation.

## 10. Security and privacy risks

- Hash chain detects local modification/reordering but is not tamper-proof against full device compromise (documented in-app and in code).
- Notification content is minimised for lock-screen privacy (`VISIBILITY_PRIVATE` on alert and monitoring notifications, 2026-11-29).
- No root-only or privileged APIs used anywhere; no unauthorised scan paths found — scope validation is enforced before any socket attempt.

## 11. Roadmap (confirmed order)

1. ~~Sprint 0 audit~~ / ~~Sprint 1 audit integrity~~ / ~~Sprint 2 post-scan results~~ / ~~Sprint 3 monitoring (A+B, connectivity, state machine)~~ — done and device-verified.
2. ~~Sprint 4: notification system (channels, cooldowns, quiet hours, tap-to-evidence, sound) + alerts from background scans~~ — done 2026-11-28 (Phase 1 notification foundation).
3. ~~Sprint 5–6: mDNS/SSDP providers, network map~~ — mDNS/DNS-SD done (Sprint 5); SSDP done 2026-11-28; network map done 2026-11-28.
4. ~~Sprint 7–8: audit search/filter/pagination, CSV/JSONL export, retention~~ — audit timeline done 2026-11-28 (Sprint 7); bounded evidence retention done 2026-11-28 (Sprint 8); export delivered in the Phase 2/3 work.
5. ~~Sprint 9: release hardening~~ — done 2026-11-29 (lock-screen privacy, dead-connector removal, R8 release build, version 0.3.0). Remaining: release signing/keystore decision, on-device release smoke, Huawei FIG-LX1/API 28 re-verification, consultant field trials.

### Sprint 3B operational notes (verified 2026-11-24)

- **Connectivity state machine**: raw ConnectivityManager snapshots never produce audit events directly. A differing raw state is a pending candidate that must stay stable for 3 s (monotonic clock) before becoming committed; only committed-to-committed transitions are recorded. Handoffs inside the window cancel the offline candidate — no invented outage. Confirmation is driven by a cancellable coroutine delay, not by waiting for another callback.
- **Persistence**: one serial pipeline; audit insert commits before the committed-state checkpoint is written; idempotency keys are a persisted sequence (`connectivity:<n>`), so a crash between insert and checkpoint replays into Room's IGNORE — no duplicates after process restart. Insert failure rolls the machine back and records a local failure string; the transition retries on the next observation.
- **Mode B (dedicated)**: `foregroundServiceType="dataSync"`, `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_DATA_SYNC` permissions, ongoing low-importance notification with a Stop action, no wakelocks. Interval bounded 15–60 min (default 15). When the committed connectivity state is offline the service reports PAUSED and does no network work (rechecks every 60 s).
- **No overlap**: dedicated, scheduled and manual scans all pass through `DiscoveryScanCoordinator`; a concurrent attempt is rejected (device-tested). Enabling one monitoring mode cancels the other.
- **Limitations**: WorkManager periodic work is best-effort (Android may defer; OEM battery managers on Huawei may kill it). The foreground service is not a 24/7 guarantee — Android can still kill the process under memory pressure; START_STICKY restarts it when possible. Connectivity observation requires a live app process or the dedicated service. Handset connectivity evidence never proves a router or ISP-wide outage.
- **Battery**: dedicated mode performs one bounded full-scope scan per interval (254 hosts × 4 ports max, 4-way concurrency); no scans happen merely to detect internet loss — validation state comes free from ConnectivityManager.

## 12. Removed feature note

LLM inference (Antares, llama.cpp, GGUF import, JNI) was permanently removed on 2026-11-24 by owner decision. See `docs/LLM_REMOVAL_AUDIT.md` for the full inventory, removed files and the database compatibility decision (historical analyst records preserved; schema continued to v11 for unrelated mDNS persistence). Do not reintroduce inference without explicit owner approval.
