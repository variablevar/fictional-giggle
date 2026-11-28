package ai.cyberguard.mobile.security

/** Read-only, provider-neutral inventory preview. Nothing here persists or merges identity claims. */
data class ImportedInventoryRow(
    val rowNumber: Int,
    val ipAddress: String,
    val declaredName: String?,
    val declaredMac: String?,
    val declaredStatus: String?,
    val sourceProvider: String
)
data class InventoryImportPreview(
    val provider: String,
    val accepted: List<ImportedInventoryRow>,
    val rejectedRows: List<Int>,
    val limitation: String = "Imported inventory is provider-declared evidence. It does not prove device identity and never overwrites handset observations."
)

object InventoryImport {
    fun previewCsv(csv: String, provider: String): InventoryImportPreview {
        val rows = csv.lineSequence().filter { it.isNotBlank() }.toList()
        if (rows.isEmpty()) return InventoryImportPreview(provider, emptyList(), emptyList())
        val headers = parse(rows.first()).map { it.trim().lowercase() }
        val ipIndex = headers.indexOfFirst { it in setOf("ip", "ip address", "ip_address", "address") }
        if (ipIndex < 0) return InventoryImportPreview(provider, emptyList(), (2..rows.size).toList())
        val nameIndex = headers.indexOfFirst { it in setOf("name", "device name", "hostname") }
        val macIndex = headers.indexOfFirst { it in setOf("mac", "mac address", "mac_address") }
        val statusIndex = headers.indexOfFirst { it in setOf("status", "state") }
        val accepted = mutableListOf<ImportedInventoryRow>(); val rejected = mutableListOf<Int>()
        rows.drop(1).forEachIndexed { index, line ->
            val values = parse(line)
            val ip = values.getOrNull(ipIndex)?.trim().orEmpty()
            if (!isIpv4(ip)) rejected += index + 2 else accepted += ImportedInventoryRow(index + 2, ip, values.getOrNull(nameIndex)?.trim()?.ifBlank { null }, values.getOrNull(macIndex)?.trim()?.ifBlank { null }, values.getOrNull(statusIndex)?.trim()?.ifBlank { null }, provider)
        }
        return InventoryImportPreview(provider, accepted, rejected)
    }

    private fun isIpv4(value: String): Boolean = value.split('.').let { parts -> parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 } }
    private fun parse(line: String): List<String> {
        val fields = mutableListOf<String>(); val field = StringBuilder(); var quoted = false; var i = 0
        while (i < line.length) { val c = line[i]; if (c == '"') { if (quoted && line.getOrNull(i + 1) == '"') { field.append(c); i++ } else quoted = !quoted } else if (c == ',' && !quoted) { fields += field.toString(); field.clear() } else field.append(c); i++ }
        fields += field.toString(); return fields
    }
}
