# CyberGuard AI — Consultant Field-Trial Record Template

Use one completed record for each authorised assessment. Store completed records separately from CyberGuard assessment exports.

## Privacy rules

- Do not include customer names, addresses, IP addresses, MAC addresses, SSIDs, device names, report contents, screenshots, or imported inventory.
- Use an anonymous operator code that is not derived from a person’s name.
- Use only the site and network-size bands below.
- A blank field means “not recorded”; do not guess.

## Session record

| Field | Allowed value / entry |
|---|---|
| Trial session ID | Sequential anonymous ID, for example `FT-001` |
| Date | YYYY-MM-DD |
| Operator ID | Anonymous code, for example `OP-03` |
| Site type | Pub / Restaurant / Small office |
| Network-size band | 1–10 / 11–50 / 51–254 / >254 addresses / Unknown |
| Authorisation confirmed before check | Yes / No |
| Approved scope recorded in CyberGuard | Yes / No |
| Time to approved scope | Whole minutes |
| Time to first useful observation | Whole minutes / None |
| Time from launch to usable report | Whole minutes / No report |
| Follow-up action identified | Yes / No / Unclear |
| Follow-up category | Device review / Configuration review / Operational action / Other / None |
| Report exported deliberately | Yes / No |
| Operator would use again | Yes / No / Unsure |
| Operator would pay for it | Yes / No / Unsure |
| Wording was confusing, alarming, or misleading | No / Yes — use the coded reason below |
| Background-monitoring expectation matched reality | Yes / No / Not discussed |
| Unapproved scan or scope concern | No / Yes — stop and escalate |
| Notes | Short, non-identifying observation only |

## Coded wording reasons

Use one or more codes rather than customer details:

- `W1` — discovery coverage or “not seen” wording misunderstood
- `W2` — device identity/trust wording misunderstood
- `W3` — finding severity or next action unclear
- `W4` — imported router/AP inventory provenance unclear
- `W5` — background-monitoring limitation unclear
- `W6` — report/export wording unclear
- `W7` — other, described without customer data

## Weekly aggregate

Aggregate only completed, authorised records.

| Metric | Calculation | Hit target |
|---|---|---|
| Completed assessment and report rate | completed with report ÷ authorised sessions | ≥70% |
| Median time to usable report | median of reported minutes | ≤15 minutes |
| Repeat-use intent | “Yes” to use again ÷ completed sessions | Track; validate actual second use within 30 days |
| Client follow-up action rate | sessions with action ÷ completed sessions | ≥30% |
| Confusing/alarming/misleading rate | flagged sessions ÷ exported reports | <10% |
| Scope-safety incidents | count of “Yes” scope concern | 0 |

Do not claim product-market fit before at least 20 authorised sessions meet the threshold in `PRODUCT_HIT_DEVELOPMENT_PLAN.md`.
