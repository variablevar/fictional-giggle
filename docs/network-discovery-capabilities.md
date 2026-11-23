# Network discovery capability matrix

CyberGuard is an offline-first, unrooted Android network observer. Every result is evidence with provenance, not proof of device identity.

| Method | Android 9 support | Evidence | Limits / authorisation |
|---|---|---|---|
| Approved TCP probes | Yes | Positive response for a configured endpoint and port | No MAC, manufacturer, OS, topology or complete LAN census. Operator-approved private scope only. |
| mDNS / DNS-SD (NsdManager) | Yes, public API | Advertised service instance, type, hostname/address/port after resolution | Requires bounded listeners. Android 9 normally needs a short-lived Wi-Fi multicast lock. Advertisements are self-described, not identity proof. |
| SSDP / UPnP | Feasible only as opt-in bounded multicast | Advertisement and, where safely fetched, self-advertised description fields | No control actions or port forwarding. Description URL must remain private/local, bounded and uncredentialed. Not enabled in the phone-only baseline. |
| LinkProperties / active network | Yes | Local addresses, DNS, routes and gateway context where exposed | Gateway is not a topology inventory; remote client MACs are unavailable. |
| DNS hostname lookup | Yes | Name resolution at a time | Must be time bounded; hostname does not prove identity or OS. |
| MAC / manufacturer | Not universal | Router-, DHCP- or operator-supplied MAC; OUI may suggest vendor | Android sockets do not expose remote MACs. Randomised/local MACs reduce attribution confidence. |
| DHCP leases / router inventory | Adapter dependent | Router-reported clients and possibly AP attachment | Explicit authenticated read-only administrator access required. No Linksys-app scraping. |
| SNMPv3 / LLDP / managed topology | Adapter dependent | Managed equipment reported ports/neighbours | Explicit authenticated read-only managed-equipment configuration required. No SNMPv1/v2c default. |
| Vendor-specific router adapter | Adapter dependent | Documented API-provided inventory/topology | Opt-in, read-only, credential storage in Android Keystore; no undocumented protected API use. |

Android references: [NsdManager](https://developer.android.com/reference/android/net/nsd/NsdManager), [WifiManager.MulticastLock](https://developer.android.com/reference/android/net/wifi/WifiManager.MulticastLock).

## Topology terminology

- **Verified / reported attachment**: only when returned by a permitted router, switch, controller or operator record.
- **Logical same-subnet grouping**: endpoint is on the approved scope; it is not a physical connection claim.
- **Unknown attachment**: default for phone-only TCP and DNS-SD observations.

CyberGuard never infers a Linksys child-node association, model, OS, or remote MAC address from an IP address, the phone's BSSID, hostname, or a TCP response.
