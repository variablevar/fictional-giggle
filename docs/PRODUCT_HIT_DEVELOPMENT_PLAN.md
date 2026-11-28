# CyberGuard AI — Product Hit Development Plan

**Purpose:** The working plan for this development session.  
**Created:** 2026-11-27  
**Product truth:** CyberGuard is an offline-first, authorised local-network hygiene and evidence tool for unrooted Android—not a complete network-security platform, passive traffic monitor, or substitute for managed security services.

## 1. The product to build

### Positioning

> CyberGuard helps a small-business owner or trusted IT provider safely check the business network, identify devices that need review, and retain clear, auditable evidence of what was observed.

Do **not** market it as:
- complete network visibility;
- intrusion prevention/detection;
- malware detection;
- continuous, guaranteed monitoring;
- a compliance certification;
- a substitute for a firewall, managed Wi-Fi, endpoint protection, backups, or professional incident response.

### Initial beachhead customer

The first credible buyer is an **IT consultant / MSP serving small businesses**, not an unaided pub owner or small law firm.

Why:
- They understand scan scope, incomplete visibility, and false positives.
- They can interpret evidence and own an approved scan.
- They value mobile site-walks, repeatable checks, evidence capture, and client-facing reports.
- They can use CyberGuard alongside router/AP/firewall consoles rather than expect it to replace them.

### Initial use case

**“On-site small-business network health check.”**

A consultant arrives at a pub, restaurant, or small office, joins an approved business network, explicitly approves a narrowly scoped scan, reviews discovered endpoints and changes, labels known assets, and exports a client-ready report with limits stated clearly.

The first success measure is not “detect every threat.” It is:

> A consultant can complete an honest, useful site assessment in under 15 minutes and deliver a report that prompts a concrete customer action.

## 2. Customer segments and boundaries

| Segment | Phase | Job to be done | Required product standard |
|---|---|---|---|
| IT consultant / MSP | First | Assess a site, document assets and changes, produce evidence | Operator-grade MVP |
| Pub / restaurant owner with IT support | Second | Spot unknown/review-needed devices; check business vs guest network | Plain-English, low-noise workflow |
| Direct-to-owner without IT support | Not first | “Tell me if my network is safe” | Do not promise this; the app cannot honestly provide it |

## 3. Non-negotiable product principles

1. **Authorisation first.** No socket operation before explicit operator scope approval. Record the approval in the audit chain.
2. **Evidence, not certainty.** Every observation carries source and limitation wording. No fabricated MAC address, manufacturer, OS, topology, identity, or traffic claim.
3. **Trust is not risk.** A new device is review-needed—not malicious.
4. **Android limits are product limits.** Background work is best effort; an unrooted phone has incomplete LAN visibility.
5. **Actionable beats alarming.** Each alert must state what was observed, why it needs review, what to check next, and what CyberGuard cannot infer.
6. **Private by default.** Keep assessment data local unless the operator deliberately exports it; minimise lock-screen notification content.
7. **Battery-aware.** Never make recurring scans look continuous or guaranteed; preserve bounded concurrency, cancellation, approved scope, and the 254-host limit.

## 4. Definition of a “hit”

CyberGuard has early product-market evidence when, over at least 20 real authorised assessment sessions:

- at least 70% of trial consultants complete an assessment and export a report without help;
- median time from launch to usable report is 15 minutes or less;
- at least 50% use it again for a second customer/site within 30 days;
- at least 30% identify a device, configuration gap, or operational follow-up the client acts on;
- fewer than 10% of reports are described as confusing, alarmist, or misleading;
- no user reports a scan outside an approved scope;
- support requests reveal a repeatable workflow, not only isolated feature demands.

Revenue or store-growth claims should wait until these behaviour signals exist.

## 5. Product roadmap

## Phase 0 — Establish the measurement and safety baseline

**Goal:** Make the existing app testable with real operators without overclaiming.

### Deliverables

- Add a first-run role choice:
  - “IT consultant / MSP”
  - “Business owner working with IT support”
- Add a clear capability-and-limits acknowledgement before first scan.
- Emit the existing `SCOPE_APPROVED` audit event before discovery begins, with a deterministic scope summary and operator confirmation.
- Add an assessment/session record that groups scope approval, discovery, review actions, findings, and export.
- Add local, privacy-preserving product telemetry only if explicitly approved by the owner. Until then, use opt-in export of anonymised feedback rather than cloud telemetry.
- Add an in-app “Send feedback” flow that exports no assessment data without a separate explicit selection.

### Acceptance criteria

- No scan can begin without recorded scope approval.
- The audit timeline makes an assessment understandable from start to finish.
- The user can identify the network and IP range that were approved.
- All new persistence is non-destructive and migration-tested.

## Phase 1 — Finish the alert and monitoring foundation

**Goal:** Deliver alerts that lead to evidence, without claiming Android provides guaranteed continuous monitoring.

This is the verified next repository sprint and should be completed before broadening scope.

### Deliverables

- Evaluate smart alert rules after both manual and background scans.
- Replace the single generic notification approach with severity channels.
- Add deterministic cooldown and deduplication policy.
- Add quiet hours with an explicit critical-event policy.
- Add operator-configurable sound/vibration policy consistent with Android notification channels.
- Make every notification open the exact finding, asset, or incident evidence screen.
- Minimise lock-screen content by default.
- Show monitoring freshness, next expected run, last successful run, last failure, and the platform best-effort limitation.
- Add tests for notification policy, deep-link/evidence routing, background-rule evaluation, quiet hours, cooldown, and permission rationale.

### Acceptance criteria

- The same evidence does not produce repeated alerts during its cooldown.
- A notification never opens a dead end.
- A user can see whether a monitoring claim is current, stale, paused, or failed.
- The UI never implies guaranteed background surveillance.

## Phase 2 — Make a site assessment deliverable

**Goal:** Turn raw discovery data into a trustworthy result a consultant can hand to a client.

### Deliverables

- Build an assessment summary with:
  - approved scope and date/time;
  - discovered responsive endpoints;
  - known, review-needed, and changed assets;
  - high-priority findings;
  - coverage statistics and the 254-host truncation warning where applicable;
  - observation sources (TCP, mDNS, ARP) and evidence limits;
  - follow-up checklist.
- Implement export in two formats:
  - human-readable PDF or shareable document;
  - structured CSV/JSONL export for operator records.
- Include a standard limitations section in every report.
- Add an export-history screen and append an audit event for each successful export.
- Add deterministic report identifiers and optional client/site name stored locally.
- Build share-sheet handling that requires deliberate operator action and does not silently upload data.

### Acceptance criteria

- A report is useful to a non-technical client without hiding uncertainty.
- A report never asserts complete discovery or labels a new device as malicious.
- Exported data is traceable to its assessment and audit history.
- No export breaks existing historical Room data.

## Phase 3 — Asset review and change-management workflow

**Goal:** Make repeat visits to a site meaningfully better than the first visit.

### Deliverables

- Improve asset inventory with:
  - client/site grouping;
  - plain-language asset naming;
  - ownership/trust status;
  - reason-for-trust notes;
  - last-seen and evidence provenance;
  - review queue for new or changed assets.
- Add a guided “review changes” workflow:
  1. New device observed.
  2. Confirm whether it is known.
  3. Assign a name/trust state or keep it under review.
  4. Record a required audited explanation.
- Add controlled baselines, with visible rules for comparability.
- Add finding lifecycle: open, acknowledged, resolved, false-positive/expected, with audited operator rationale.
- Add fast, honest filters for changes since last assessment, unresolved items, and assets not seen recently.

### Acceptance criteria

- The operator can explain why an item is in the review queue.
- A resolved finding retains its original evidence and audit history.
- Trust labels do not modify or suppress security evidence.
- The repeat-assessment report clearly differentiates observed changes from absence of evidence.

## Phase 4 — Integrate authoritative infrastructure evidence

**Goal:** Reduce Android-only blind spots by integrating data sources that actually know the network.

### Deliverables

- Define a provider contract for read-only router/AP/firewall inventory imports.
- Start with import/export adapters rather than credential-heavy direct integrations:
  - CSV import from supported router/AP platforms;
  - documented mapping and provenance;
  - validation preview before persistence.
- Add a site evidence model distinguishing:
  - handset TCP observation;
  - handset mDNS/ARP evidence;
  - imported router/AP inventory;
  - operator assertion.
- Later, select one high-value integration based on discovery interviews—not preference alone.
- Never merge imported identity claims over handset observations without retaining both provenance records.

### Acceptance criteria

- The app visibly states the source of every identity and status claim.
- Imported inventory can be reconciled with observed endpoints but not overwrite evidence.
- Credentials are not required until a justified, reviewed direct integration exists.

## 6. UX requirements

### The primary journey

1. Choose or create a client/site.
2. Join the authorised business network.
3. See detected local context and a suggested scope.
4. Read and approve the named scope.
5. Run the bounded scan.
6. Review plain-language summary first.
7. Review new/changed/unresolved items.
8. Label known devices or leave them under review.
9. Add a follow-up note/checklist.
10. Export/share the assessment report.
11. On the next visit, review changes since the last baseline.

### UX language rules

Use:
- “Device needs review”
- “We observed a response from this address”
- “Not seen in this assessment”
- “CyberGuard could not verify…”
- “This check covers the approved address range and listed ports only”

Avoid:
- “Safe”
- “Compromised” unless corroborated evidence supports that conclusion
- “All devices”
- “Network fully scanned”
- “Attacker”
- “Threat removed”

## 7. Technical implementation guardrails

- Preserve Room history and non-destructive sequential migrations.
- Preserve append-only, chained audit events; new state transitions need atomic audit insertion.
- Preserve approved ports, four-host concurrency, 254-host cap, cancellation, and explicit authorisation.
- Keep mDNS evidence separate from TCP observations to avoid false service-change churn.
- Keep the app offline-first. Do not add LLM inference, cloud AI, model assets, JNI inference, or unnecessary cloud dependencies.
- Maintain API 26 compatibility and test key flows on Huawei FIG-LX1/API 28.
- Do not silently collect or send network assessment data.
- For each new feature: unit tests, debug build, lint, and relevant device tests; update `docs/DEVELOPMENT_STATUS.md` with verified results.

## 8. Delivery sequence for this session

1. Finish verification of the completed safety, alert, assessment, reporting, review, and import work on both supported device generations.
2. Complete Phase 4’s provider contract and reconciliation view without merging provider-declared data into handset observations.
3. Run the consultant field-trial protocol in `docs/CONSULTANT_FIELD_TRIAL_PROTOCOL.md`; do not expand the product based only on internal development judgement.
4. Use trial evidence to select one read-only provider integration, if the same provider demand appears repeatedly.
5. Commit only coherent, verified increments and update the development-status report with exact results.

## 9. Validation plan

### Automated

For every sprint:
- `:app:testDebugUnitTest`
- `:app:assembleDebug`
- `:app:lintDebug`
- focused `:app:connectedDebugAndroidTest` when a device is connected

Add production-behaviour tests, not disconnected UI-only tests, for:
- scope approval audit emission;
- transactional rollback when audit insertion fails;
- notification cooldown/quiet-hour boundary conditions;
- notification-to-evidence routing;
- alert evaluation from a monitoring worker;
- report limitations and deterministic report content;
- export audit events;
- migration preservation for every new schema version.

### Field trials

Recruit 5–8 trusted IT consultants to run authorised assessments at varied small sites.

For each session, record:
- customer type and network size band;
- time to approved scope;
- time to first useful finding;
- time to export;
- whether the result caused a follow-up action;
- confusing language or unexpected result;
- background-monitoring expectations;
- whether the operator would use/pay for it again.

No unattended or unauthorised testing. Do not collect customer network data as product analytics.

## 10. Commercial milestones

| Milestone | Evidence needed before progressing |
|---|---|
| Consultant alpha | Phase 1 completed; 5 real authorised sessions; report export available |
| Consultant beta | 20 sessions; repeat-use and task-completion metrics meet Section 4 |
| Hospitality pilot | Proven consultant workflow at 3 pubs/restaurants; low-noise review process |
| Paid offering | Clear repeat usage, supportable onboarding, pricing validated with pilot users |

## 11. Explicit non-goals for the first release

- Passive packet capture on unrooted Android.
- “Complete network security” score or safety guarantee.
- Automatic malicious-device classification.
- Automatic remediation on customer infrastructure.
- Always-on monitoring promise.
- Direct router credential storage/integration before an evidence-based provider decision.
- Multi-tenant cloud dashboard.
- Any LLM or cloud AI feature.

## 12. Decision log for this session

- **Primary buyer:** IT consultants/MSPs serving small hospitality and office sites.
- **Explicitly out of scope:** law firms/solicitors and sector-specific compliance or governance positioning.
- **Core deliverable:** a truthful, exportable on-site network assessment.
- **Current engineering focus:** verify the completed Phase 0–4 foundations on devices, preserve imported-inventory provenance, and prepare authorised consultant field trials.
- **Success standard:** repeatable useful evidence and operator actions—not broad security claims.
- **Platform stance:** Android evidence is partial by design and must be explained at every customer-facing boundary.
