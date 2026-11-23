# Sprint 3 UI architecture

CyberGuard AI uses Jetpack Compose and Material 3 for its application shell. `MainActivity` is limited to edge-to-edge setup, notification permission, the document-picker result, and Android Sharesheet integration.

`CyberGuardViewModel` observes Room flows for assets, findings, events, and incidents as `StateFlow`. Discovery and file ingestion execute on `Dispatchers.IO`; Compose screens never access Room or sockets directly.

Navigation Compose provides Dashboard, Devices, Discovery, Incidents, Reports, Settings, device detail, and finding detail destinations. The dashboard metrics derive from observed Room data only. Empty states explain the required data source; no threat score, scan progress, or activity is fabricated.

The design system is in `ui/theme` and `ui/components`. It uses dark Material 3 tokens, an 8dp spacing rhythm, severity-aware colour, accessible labels, and `Scaffold`-provided system-bar insets. Discovery remains an explicit approval flow and reports still share through the platform Sharesheet.

## Visual system and verification

Sprint 3.5 centralises the palette, 8dp spacing rhythm, corner radii, icon sizing, and Material typography in `ui/theme/CyberGuardTheme.kt`. The app uses Android system sans-serif and monospace fallbacks rather than bundling third-party font files; consequently no additional font licence is distributed. The display and body roles are intentionally separate so Manrope/Inter can be added later as verified, appropriately licensed resources without changing screen code.

A running-device inspection at the default font scale found and corrected a bottom-navigation label wrap at phone width; the compact labels Home, Assets, Scan, Alerts, and Reports now use selected-label mode. The dashboard was visually checked for card alignment, metric grid balance, system-bar spacing, and the empty-data state. Larger font scales, landscape, and screenshot regression tests were not run because this environment has no configured screenshot test suite or controllable font-scale test device.

The current project has local unit coverage for domain behaviour. Compose instrumentation/screenshot tests require an Android emulator or device plus a dedicated Compose test source set; they were not run in this environment.
