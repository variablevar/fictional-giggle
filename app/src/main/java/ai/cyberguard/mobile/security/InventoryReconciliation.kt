package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssetEntity
import ai.cyberguard.mobile.data.ImportedInventoryEntity

/** One imported provider row matched to a retained handset record by exact IPv4 equality. */
data class ReconciliationMatch(val row: ImportedInventoryEntity, val handsetAsset: AssetEntity)

data class InventoryReconciliation(
    val matches: List<ReconciliationMatch>,
    /** Provider-declared rows with no retained handset record at the same address. */
    val providerOnly: List<ImportedInventoryEntity>,
    /** Retained handset records absent from the imported provider export. */
    val handsetOnly: List<AssetEntity>
)

/**
 * Compares provider-declared rows with retained handset records for the active
 * site. IPv4 equality is an address comparison only — never identity proof —
 * and reconciliation never alters either record set.
 */
object InventoryReconciliationBuilder {
    fun build(rows: List<ImportedInventoryEntity>, assets: List<AssetEntity>): InventoryReconciliation {
        val assetsByIp = assets.associateBy { it.ipAddress }
        val matchedIps = rows.mapTo(mutableSetOf()) { it.ipAddress }.intersect(assetsByIp.keys)
        return InventoryReconciliation(
            matches = rows.filter { it.ipAddress in matchedIps }.map { ReconciliationMatch(it, assetsByIp.getValue(it.ipAddress)) },
            providerOnly = rows.filter { it.ipAddress !in matchedIps },
            handsetOnly = assets.filter { it.ipAddress !in rows.mapTo(mutableSetOf()) { row -> row.ipAddress } }
        )
    }
}
