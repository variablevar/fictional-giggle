# CyberGuard AI — Consultant Field Trial Protocol

## Purpose

Validate whether an authorised on-site assessment is useful, understandable, and repeatable for IT consultants/MSPs. This is not a penetration test, compliance assessment, or a claim of complete network visibility. Record each session with `docs/CONSULTANT_FIELD_TRIAL_RECORD_TEMPLATE.md`.

## Before each session

- Obtain the site owner’s authorisation and agree the exact private IPv4 scope.
- Confirm the operator understands CyberGuard checks only approved TCP ports and does not passively inspect LAN traffic.
- Do not upload, email, or add customer network data to trial notes.
- Use a separate local client/site profile for each customer.

## Operator workflow

1. Join the approved business network.
2. Record time to approved scope.
3. Run one bounded authorised check.
4. Review new, changed, unresolved, and imported provider-declared evidence separately.
5. Add ownership/trust and change-review rationales where applicable.
6. Generate a report and deliberately choose whether to share it.
7. Record time from launch to usable report.

## Trial record (no network data)

Record only:

- anonymous operator ID;
- site type: pub, restaurant, or small office;
- network-size band: 1–10, 11–50, 51–254, or >254 addresses;
- time to approved scope, first useful observation, and report;
- whether a client follow-up action was identified;
- whether report wording was confusing, alarming, or misleading;
- whether the operator would use the workflow again;
- expected background-monitoring behaviour versus actual expectation.

Do not record IP addresses, MAC addresses, SSIDs, device names, report contents, customer names, or imported inventory rows in field-trial notes.

## Success threshold

Do not claim product-market fit until at least 20 authorised sessions provide evidence for the targets in `PRODUCT_HIT_DEVELOPMENT_PLAN.md`: task completion, median time-to-report, repeat use, customer action, low misleading-language rate, and zero unapproved scans.

## Escalation

If an operator sees evidence requiring action, preserve the source record, follow the client’s incident process, and avoid presenting CyberGuard output as proof of compromise or attribution.
