# CyberGuard AI — Provider Inventory CSV Contract v1

## Purpose

This contract defines the read-only CSV evidence CyberGuard can import from a router, access-point, firewall, or controller export. It is provider-neutral and requires no credentials, API access, or background connection.

Imported rows are **provider-declared evidence**. They do not prove physical device identity, ownership, presence during the handset assessment, or security status.

## Operator obligations

Before importing:

1. Obtain authority to export and import the provider inventory.
2. Enter a truthful provider label, for example `UniFi controller export` or `Router DHCP leases`.
3. Preview the rows and rejected-row count.
4. Save only after reviewing the limitation statement.

Never use a provider export to widen or retrospectively authorise a handset scan.

## Required field

| Logical field | Accepted header aliases | Validation |
|---|---|---|
| IPv4 address | `IP`, `IP Address`, `ip_address`, `Address` | Required; exactly four decimal octets, each 0–255 |

A file without a recognised address header is rejected. A row with an invalid or blank address is rejected and retained only as a rejected source-row number in the preview—not as inventory evidence.

## Optional fields

| Logical field | Accepted header aliases | Stored meaning |
|---|---|---|
| Provider-declared name | `Name`, `Device Name`, `Hostname` | A label claimed by the export; not verified identity |
| Provider-declared MAC | `MAC`, `MAC Address`, `mac_address` | A provider-reported identifier; not merged over handset ARP evidence |
| Provider-declared status | `Status`, `State` | A provider-reported status at export time; not a CyberGuard availability finding |

Unknown columns are ignored. Empty optional values are stored as absent. The current importer accepts comma-separated UTF-8 text and supports quoted commas and escaped quotes.

## Required provenance retained per accepted row

- provider label entered by the operator;
- unique import batch ID;
- original CSV row number;
- import timestamp;
- source method: `Operator-imported CSV`;
- evidence quality: `REPORTED`.

The app must not overwrite handset TCP, mDNS, or ARP observations with an imported name, MAC, or status. IP equality is only an address comparison and is not identity proof.

## Reconciliation display requirement

When the same IPv4 address exists in both sources, display both records and this meaning:

> A local handset observation also uses this IP. This is an address comparison, not proof of the same device.

When no local observation has the address, state only that no retained handset observation currently uses it.

## Out of scope for v1

- Router/API credentials or tokens.
- Direct polling, scheduled imports, or cloud synchronisation.
- Automatic trust assignment, finding resolution, or device merging.
- Importing raw packet captures, client traffic, passwords, or customer contact details.
- Treating a controller’s “online” status as proof that the handset observed the device.

## Provider selection rule for a later direct integration

Do not build a direct provider integration until field trials identify the same platform as a repeated source of workflow friction. The candidate must support a documented read-only inventory endpoint, preserve source timestamps, require a scoped credential, and be useful across multiple pilot consultants.
