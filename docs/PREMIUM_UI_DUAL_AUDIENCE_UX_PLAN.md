# CyberGuard AI — Premium UI and Dual-Audience UX Plan

## Design objective

Create a calm, premium cyber-safety product for small-business operators while preserving precise evidence and audit detail for IT consultants and security reviewers.

## Audience rule

Every customer-facing screen must answer two questions:

| Audience | First question | Default experience |
|---|---|---|
| Business owner / manager | What needs my attention, and what should I do? | Plain language, impact, next step |
| IT consultant / auditor | What was observed, where, when, and how reliable is it? | Expandable technical evidence, scope, timestamps, ports, sources, audit references |

Technical evidence is never hidden; it is progressively disclosed behind Technical details, Evidence, or Audit record.

## Language system

Each evidence card uses this order:

1. Meaning: A device needs review.
2. Reason: It answered the approved network check for the first time.
3. Next step: Ask your IT provider whether this is an expected business device.
4. Limit: This does not prove the device is unsafe.
5. Technical details: IP address, observed ports, source, timestamp, scope, evidence reference.

Use “approved network check”, “device”, “network address”, and “security sensor alert” in owner-facing text. Preserve port, IP, and audit terminology in technical detail.

## Visual system

- Deep graphite/navy base; three clear surface levels.
- Cyan for primary action and observed state; amber for review; red only for confidence-backed urgency; green for successful completion.
- Large, succinct titles and readable body copy; monospace only for technical values.
- 20–24 dp primary containers, 12–16 dp compact controls, and 48 dp touch targets.
- Short purposeful motion, colour-independent status labels, and Android 9-safe performance.

## Delivery order

### Phase A — Foundation

1. Refine theme tokens, typography, elevation, and navigation surfaces.
2. Create shared screen-heading, primary-action, plain-language-evidence, technical-disclosure, status-chip, and empty/loading components.
3. Preserve test tags and accessibility.

### Phase B — First-run and dashboard

1. Focus site header, current status, and one primary “Run an approved network check” action.
2. Surface meaningful review state and recent activity.
3. Move dense operations into a secondary explore section.

### Phase C — Approved check and results

1. Rewrite scope approval in owner language with explicit authorisation.
2. Give results an executive summary, review queue, and technical evidence in that order.
3. Explain Android and address-range limits clearly.

### Phase D — Devices, alerts, reports, and audits

1. Rebuild inventory around device name, ownership/review state, and next step.
2. Make alert meaning and action primary while retaining evidence navigation.
3. Make reports deliberate and professional.
4. Make audits consultant-first without losing a plain-language explanation.

### Phase E — Validation

1. Refresh primary-flow Compose tests.
2. Test on Huawei FIG-LX1/API 28 and Sony SOG06/Android 14.
3. Refine wording from authorised consultant trials.

## Non-negotiables

- No deceptive safety claims.
- No removal of audit evidence.
- No imitation of Uber or Apple trade dress, assets, or copy.
- No performance-heavy visuals on Android 9.
- No redesign that permits unauthorised checking.
