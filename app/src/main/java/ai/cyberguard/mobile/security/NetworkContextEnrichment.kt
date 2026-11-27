package ai.cyberguard.mobile.security

import java.io.File

/** Pure network-context enrichment helpers; every rule is unit-testable without Android. */

/**
 * Reads the kernel ARP table. Entries exist only for hosts this device has
 * genuinely communicated with, so an entry is legitimate local evidence —
 * never a guessed remote identity.
 */
object ArpTable {
    private val ipv4 = Regex("""\d{1,3}(\.\d{1,3}){3}""")
    private val macPattern = Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}")
    private val multicastPrefixes = listOf("01:00:5E", "33:33:", "01:80:C2", "FF:FF:FF")

    fun parse(content: String): Map<String, String> =
        content.lineSequence()
            .drop(1) // header
            .map { it.trim().split(Regex("\\s+")) }
            .filter { it.size >= 6 }
            .mapNotNull { parts ->
                val ip = parts[0].takeIf { it.matches(ipv4) && isUsableHostIpv4(it) } ?: return@mapNotNull null
                val mac = parts[3].uppercase()
                val flags = parts[2]
                if (flags == "0x2" && mac.matches(macPattern) && mac != "00:00:00:00:00:00" &&
                    multicastPrefixes.none(mac::startsWith)
                ) {
                    ip to mac
                } else null
            }
            .toMap()

    private fun isUsableHostIpv4(ip: String): Boolean {
        val octets = ip.split(".").map { it.toIntOrNull() ?: return false }
        return octets.all { it in 0..255 } && octets[0] != 0 && octets[0] != 127 && octets[0] !in 224..255
    }

    fun read(path: String = "/proc/net/arp"): Map<String, String> =
        runCatching { File(path).readText() }.map(::parse).getOrDefault(emptyMap())
}

/**
 * Small curated OUI prefix map. Only widely recognised, high-confidence IANA
 * registrations are included; unknown or locally administered addresses stay
 * unknown. Vendor attribution is descriptive metadata, never a security
 * classification.
 */
object OuiVendor {
    private val prefixes = mapOf(
        "00:17:88" to "Philips Lighting (Hue)",
        "3C:5A:B4" to "Google",
        "F4:F5:D8" to "Google",
        "54:60:09" to "Google",
        "44:65:0D" to "Amazon",
        "74:C2:46" to "Amazon",
        "AC:63:BE" to "Amazon",
        "B0:7B:25" to "Apple",
        "A4:83:E7" to "Apple",
        "F0:18:98" to "Apple",
        "3C:22:FB" to "Apple",
        "8C:85:90" to "Apple",
        "00:50:56" to "VMware",
        "00:0C:29" to "VMware",
        "00:15:5D" to "Microsoft Hyper-V",
        "DC:A6:32" to "Raspberry Pi",
        "B8:27:EB" to "Raspberry Pi",
        "E4:5F:01" to "Raspberry Pi",
        "00:E0:4C" to "Realtek",
        "FC:EC:DA" to "Ubiquiti",
        "78:8A:20" to "Ubiquiti",
        "24:5A:4C" to "Ubiquiti",
        "00:14:BF" to "Linksys",
        "C8:D7:19" to "Cisco-Linksys",
        "00:1E:E5" to "Cisco-Linksys",
        "28:C6:8E" to "Netgear",
        "A0:40:A0" to "Netgear",
        "50:C7:BF" to "TP-Link",
        "5C:62:8B" to "TP-Link",
        "30:B5:C2" to "TP-Link",
        "D4:6E:0E" to "TP-Link",
        "44:03:A7" to "Sonos",
        "5C:AA:FD" to "Sonos",
        "00:0E:58" to "Sonos",
        "8C:F5:A3" to "Samsung",
        "E8:50:8B" to "Samsung",
        "00:1C:62" to "LG Electronics"
    )

    /**
     * Locally administered (incl. randomised) MAC addresses have the second-least-
     * significant bit of the first octet set. They carry no vendor meaning.
     */
    fun isLocallyAdministered(macAddress: String): Boolean {
        val first = macAddress.uppercase().take(2).toIntOrNull(16) ?: return false
        return first and 0x02 != 0
    }

    /** Returns the registered vendor for a MAC's OUI prefix, or null when unknown or locally administered. */
    fun lookup(macAddress: String): String? {
        if (isLocallyAdministered(macAddress)) return null
        val prefix = macAddress.uppercase().take(8)
        return if (prefix.matches(Regex("([0-9A-F]{2}:){2}[0-9A-F]{2}"))) prefixes[prefix] else null
    }
}

object NetworkContextEnrichment {
    /** Derives a private /16–/30 scope suggestion from the handset's own address; null when not applicable. */
    fun suggestScope(ipAddress: String?, prefixLength: Int?): String? {
        if (ipAddress == null || prefixLength == null || prefixLength !in 16..30) return null
        if (!NetworkScopeValidator.isPrivateIpv4(ipAddress)) return null
        val value = ipAddress.split(".").fold(0L) { acc, part -> (acc shl 8) or (part.toLongOrNull() ?: return null) }
        val mask = (-1L shl (32 - prefixLength)) and 0xffffffffL
        val base = value and mask
        return listOf((base shr 24) and 255, (base shr 16) and 255, (base shr 8) and 255, base and 255)
            .joinToString(".") + "/" + prefixLength
    }

    fun prefixFromNetmask(netmaskInt: Int): Int? =
        Integer.bitCount(netmaskInt).takeIf { it in 16..30 }

    /**
     * Applies ARP evidence to an asset: fills MAC only when absent; vendor only
     * when OUI-registered. A stored MAC is never overwritten by a newer ARP
     * observation (IP reuse must not silently rewrite a recorded identity);
     * randomised/locally administered MACs receive no vendor label.
     */
    fun enrichAsset(
        ipAddress: String,
        currentMac: String?,
        currentClassification: String?,
        arpEntries: Map<String, String>
    ): Pair<String?, String?> {
        val mac = currentMac ?: arpEntries[ipAddress]
        val vendor = currentClassification ?: mac?.let(OuiVendor::lookup)?.let { "Vendor (OUI): " + it }
        return mac to vendor
    }
}
