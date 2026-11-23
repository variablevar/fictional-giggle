# CyberGuard AI Mobile — Sprint 2

CyberGuard AI is an offline-first Android monitoring companion for a dedicated business phone. It performs **explicitly authorised, bounded TCP reachability checks** and imports compatible Suricata EVE JSONL records. It is not a replacement for a network sensor, firewall, or SIEM.

## Implemented

- Private-network scope validation (RFC1918 only; /16–/30), explicit operator approval, 254-host cap, short TCP checks for 22/80/443/445, and per-host rate limiting.
- Room-backed local asset inventory: observed IP, optional reverse hostname, services, first/last seen, status, trust label, discovery method, and confidence.
- Findings for newly observed devices, changed reachable services, and assets not observed during a subsequent run. “Not observed” is never presented as proof of disconnection.
- Best-effort periodic monitoring of the last approved scope with WorkManager (minimum 15-minute Android cadence; OS scheduling restrictions apply).
- Suricata EVE alert validation, normalisation, SHA-256 identity deduplication, explicit severity mapping, local event/finding persistence, and conservative incident model.
- Dark dashboard, inventory details/trust action, local notification channel (subject to Android notification permission), and Android Sharesheet reports.
- A SecurityAnalyst interface with a deterministic implementation; no cloud model is required.
- Unit tests for scope validation, event parsing/deduplication identity, severity mapping, correlation language, and report output.

## Build and test

1. Open the project with Android Studio, SDK 35 and Java 17.
2. Sync Gradle and run on Android 8.0/API 26 or later.
3. Run local unit tests with `app:testDebugUnitTest`.
4. Import `fixtures/sample-eve.jsonl` using the in-app picker.

## Permissions

- `INTERNET`: bounded operator-approved TCP reachability checks.
- `ACCESS_NETWORK_STATE`: display active network state.
- `POST_NOTIFICATIONS`: optional notifications for new observed devices on Android 13+.

No location, Wi-Fi scan, root, VPN, storage, or packet-capture permissions are requested.

## Limitations and remaining work

- Android does not provide reliable LAN-wide passive visibility. This app cannot sniff traffic, obtain a reliable MAC address, or prove physical device identity.
- A closed or filtered port does not establish that a host is absent; discovery only confirms successful TCP connections to its allowlist.
- WorkManager is deferred by Android and does not provide continuous monitoring. A future foreground service, with clear operator controls, is required for that use case.
- Imported logs are not authenticated. Production use requires a signed/authenticated collector channel, retention policy, encryption-at-rest strategy, user authentication, and instrumented Room migration tests.
- The current inventory UI is a compact dashboard list; full-text inventory/event filtering and detailed incident grouping are the next UI increment.

## Sprint 4 additions

- Discovery sessions now retain approved scope, timing, status, checked/reachable totals, asset/service changes, errors, and monitoring limits.
- A device must miss two consecutive bounded observations before it becomes a missing-device candidate; reappearances and hostname changes are recorded conservatively.
- Imported Suricata alerts preserve event type, ports, protocol, source identity, original priority, internal severity, and evidence reference. Deduplication and endpoint-plus-rule correlation are separate stages.
- Incidents support New, Investigating, Resolved, and False positive lifecycle states with an audit-history model.
- The HTTPS telemetry connector is a secure, paired polling architecture using platform TLS and Android Keystore-backed encrypted preferences. It intentionally does not expose an unauthenticated phone-hosted listener.

Typography continues to use the system sans-serif/monospace fallback role system. The requested bundled Plus Jakarta Sans, DM Sans, and JetBrains Mono font binaries are not included because no trusted binary-download resource is available through this IDE file-editing environment. Add verified font files and OFL licence notices under app/src/main/res/font before changing the named FontFamily roles.

## Sprint 6 local-AI boundary

- The app now accepts an operator-selected `.gguf` file through Android's Storage Access Framework, checks the `GGUF` header, copies it to app-private storage, and stores a SHA-256 integrity hash. The model can be removed from Settings without affecting Analyst conversations or deterministic analysis.
- Imported models do **not** imply that Local AI is active. This build has no bundled native GGUF runtime or verified model, so the Analyst remains rule-based and displays that state explicitly.
- To add genuine local inference, integrate a pinned ARM64 `llama.cpp` JNI build, load only the verified private GGUF path, implement streaming/cancellation and bounded token generation in `LlmInferenceProvider`, then benchmark on the target low-cost device. Do not enable the Local AI label before an actual inference test succeeds.

See [architecture documentation](docs/architecture.md) and [Compose UI architecture](docs/ui-architecture.md).
