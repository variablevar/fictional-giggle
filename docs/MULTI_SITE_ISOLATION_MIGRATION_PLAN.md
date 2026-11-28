# CyberGuard AI — Multi-Site Isolation Migration Plan

## Objective

Allow an IT consultant to retain separate local records for multiple client sites without mixing assets, observations, findings, imported inventory, reports, or review decisions.

This is a privacy and evidence-boundary feature. A site name selector alone is not sufficient.

## Current constraint

Schema v13 has a global unique constraint on assets.ipAddress. Discovery and several DAO queries read globally. Consequently, the same RFC1918 address at two customers would currently be treated as one asset. The app is correctly described as single-site-first until this migration is complete.

## Target model

Create a site_profiles table:

| Field | Meaning |
|---|---|
| id | Stable local site ID |
| displayName | Operator-entered client/site label |
| createdAt | Local creation time |
| updatedAt | Last profile update |
| archivedAt | Optional archive timestamp; no destructive deletion |
| isLegacy | The preserved pre-migration record bucket |

Every data source that participates in assessment, review, or export must carry siteId:

- assets;
- discovery sessions and assessment sessions;
- findings and asset changes;
- imported router/AP inventory;
- mDNS advertisements;
- smart alerts and posture snapshots;
- security events, incidents, and incident history when those features are used for a site;
- future audit events.

Existing audit events remain append-only and retain their original hashes. Historical pre-migration records belong to the generated legacy site through record association, not by rewriting audit rows.

## Migration strategy

1. Create one Legacy local site profile.
2. Add siteId columns with the legacy ID to rows that can be altered safely.
3. Rebuild tables whose uniqueness/index rules must change, especially assets:
   - replace global unique ipAddress with unique (siteId, ipAddress);
   - preserve primary keys and every existing field;
   - recreate required indices.
4. Create indices for siteId plus common ordering/filter fields.
5. Add a schema export and a real MigrationTestHelper test using populated v13 data.
6. Do not expose site switching until every primary screen, report, and background workflow filters by the active site.

## Runtime rules

- A site must be selected before an assessment, import, review, export, or monitoring configuration starts.
- NetworkDiscovery receives the active site ID and uses site-scoped asset/session queries exclusively.
- A scan scope approval and assessment session retain the selected site ID.
- The report uses only records for its linked assessment’s site.
- Import batches store the selected site ID and never appear in another site’s reconciliation view.
- Background monitoring is bound to one explicit site and pauses when no active approved site is configured.
- Site archive hides the profile from new work but preserves historical data and audit evidence.

## Required test coverage

- v13 data migrates into exactly one legacy site with no loss.
- Two sites can retain the same IPv4 address independently.
- A scan at site B does not create missing-device findings or changes from site A.
- Reports, CSV, JSONL, and import reconciliation contain only the selected site’s rows.
- A failed audit insertion still rolls back a site-scoped state transition.
- Alert deep links and background monitoring cannot open or evaluate another site’s evidence.
- Sony SOG06 and Huawei FIG-LX1 run the focused migration and site-isolation suites.

## Explicitly deferred

- Cloud or multi-operator tenancy.
- Sharing site data between phones.
- Automatic customer matching based on SSID, gateway, IP range, MAC address, or router identity.
- Deleting a site and its audit history.
