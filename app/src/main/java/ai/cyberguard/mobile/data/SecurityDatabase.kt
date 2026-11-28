package ai.cyberguard.mobile.data

import android.content.Context
import androidx.room.*
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import ai.cyberguard.mobile.security.AuditEventFactory
import kotlinx.coroutines.flow.Flow

enum class AssetStatus { REACHABLE, NOT_OBSERVED, UNKNOWN }
enum class FindingType { NEW_DEVICE, MISSING_DEVICE, REAPPEARED_DEVICE, SERVICE_CHANGE, SECURITY_ALERT, SENSOR_FAILURE }
enum class FindingSeverity { INFO, LOW, MEDIUM, HIGH, CRITICAL }
enum class DiscoveryStatus { RUNNING, COMPLETED, FAILED, CANCELLED }
enum class IncidentStatus { NEW, INVESTIGATING, RESOLVED, FALSE_POSITIVE }
enum class AnalystResponseOrigin { DETERMINISTIC, ANTARES_LOCAL, FALLBACK }
enum class AssetChangeCategory { NEW_OBSERVATION, SERVICE_OBSERVED, SERVICE_NOT_OBSERVED, ENDPOINT_NOT_OBSERVED, ENDPOINT_REOBSERVED, BASELINE_CREATED }
enum class AttestationAnswer { YES, NO, UNKNOWN, NOT_APPLICABLE }
enum class AuditEventCategory { DISCOVERY_STARTED, DISCOVERY_COMPLETED, DISCOVERY_FAILED, DISCOVERY_CANCELLED, ENDPOINT_NEWLY_OBSERVED, ENDPOINT_NOT_OBSERVED, SERVICE_OBSERVED, SERVICE_NOT_OBSERVED, FINDING_CREATED, FINDING_STATUS_CHANGED, ASSET_CHANGE_ACKNOWLEDGED, INVENTORY_IMPORTED, INCIDENT_STATUS_CHANGED, IDS_EVENT_IMPORTED, ALERT_CREATED, ALERT_ACKNOWLEDGED, DEVICE_TRUST_CHANGED, DEVICE_MARKED_TRUSTED, DEVICE_MARKED_UNRECOGNISED, DEVICE_RENAMED, SCOPE_APPROVED, REPORT_EXPORTED, CONNECTIVITY_LOST, CONNECTIVITY_RESTORED, TRANSPORT_CHANGED, INTERNET_REACHABILITY_LOST, INTERNET_REACHABILITY_RESTORED, MONITORING_CHECK_FAILED, SITE_CREATED, SITE_ARCHIVED, EVIDENCE_RETENTION_APPLIED }
enum class AuditSeverity { INFO, LOW, MEDIUM, HIGH, CRITICAL }
enum class AuditActorType { SYSTEM, OPERATOR_LOCAL, SENSOR, IMPORTED_SOURCE }
enum class AuditOutcome { SUCCESS, FAILURE, UNKNOWN }
enum class AuditEvidenceQuality { OBSERVED, REPORTED, INFERRED, DECLARED }
/** Result of a state transition paired with an append-only audit record. */
enum class AuditedMutationResult { APPLIED, NO_CHANGE, MISSING }
enum class SmartAlertCategory { NEW_ENDPOINT, ENDPOINT_NOT_OBSERVED, SERVICE_CHANGE, MONITORING_FAILURE, HIGH_SEVERITY_IDS_EVENT, REVIEW_REQUIRED }
enum class SmartAlertSeverity { INFO, WARNING, HIGH }

object SiteProfileIds { const val LEGACY: Long = 1L }

@Entity(tableName = "site_profiles", indices = [Index(value = ["displayName"], unique = true), Index("updatedAt")])
data class SiteProfileEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val displayName: String,
    val createdAt: Long,
    val updatedAt: Long,
    val archivedAt: Long? = null,
    val isLegacy: Boolean = false
)

@Entity(tableName = "assets", indices = [Index("siteId"), Index(value = ["siteId", "ipAddress"], unique = true)])
data class AssetEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val ipAddress: String, val hostname: String? = null, val macAddress: String? = null,
    val classification: String? = null, val firstSeen: Long, val lastSeen: Long,
    val status: AssetStatus, val services: String = "", val userName: String? = null,
    val trusted: Boolean = false, val discoveryMethod: String, val confidence: Int = 0,
    val missingObservations: Int = 0,
    val lastDiscoveryScope: String = ""
)

@Entity(tableName = "discovery_sessions", indices = [Index("siteId"), Index("startedAt"), Index("scope")])
data class DiscoverySessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val scope: String, val startedAt: Long, val completedAt: Long? = null,
    val status: DiscoveryStatus = DiscoveryStatus.RUNNING, val checkedHosts: Int = 0,
    val reachableHosts: Int = 0, val newAssets: Int = 0, val serviceChanges: Int = 0,
    val missingCandidates: Int = 0, val error: String? = null,
    val limitations: String = "Bounded TCP reachability only; no passive LAN visibility or identity proof.",
    val scanPolicy: String = "", val observationsComplete: Boolean = false,
    val discoveryMethod: String = "",
    val candidateAddresses: Int = 0, val hostsActuallyChecked: Int = 0,
    val attemptedTcpProbes: Int = 0, val positiveTcpObservations: Int = 0,
    val skippedTcpProbes: Int = 0
)

@Entity(
    tableName = "assessment_sessions",
    indices = [Index("siteId"), Index("approvedAt"), Index("scope"), Index("discoverySessionId")]
)
data class AssessmentSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val businessName: String,
    val scope: String,
    val approvedAt: Long,
    val discoverySessionId: Long? = null,
    val completedAt: Long? = null,
    val status: String = "APPROVED"
)

@Entity(
    tableName = "discovery_observations",
    indices = [Index("sessionId"), Index(value = ["sessionId", "ipAddress", "port"], unique = true)]
)
data class DiscoveryObservationEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sessionId: Long,
    val ipAddress: String,
    val port: Int,
    val positivelyObserved: Boolean,
    val attempted: Boolean,
    val observedAt: Long,
    val errorCategory: String? = null
)

@Entity(
    tableName = "asset_changes",
    indices = [
        Index("siteId"),
        Index("currentSessionId"),
        Index("detectedAt"),
        Index(value = ["currentSessionId", "baselineSessionId", "ipAddress", "port", "category"], unique = true)
    ]
)
data class AssetChangeEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val currentSessionId: Long,
    /** 0 denotes baseline creation with no prior comparable session. */
    val baselineSessionId: Long = 0,
    val ipAddress: String,
    /** -1 represents an endpoint-level change without a single relevant port. */
    val port: Int = -1,
    val category: AssetChangeCategory,
    val detectedAt: Long,
    val explanation: String,
    val acknowledged: Boolean = false
)

@Entity(tableName = "findings", indices = [Index("siteId"), Index("createdAt"), Index("type")])
data class FindingEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0, val siteId: Long = SiteProfileIds.LEGACY, val type: FindingType,
    val severity: FindingSeverity, val title: String, val detail: String,
    val assetIp: String? = null, val evidence: String = "", val createdAt: Long,
    val resolved: Boolean = false
)

@Entity(tableName = "security_events", indices = [Index("siteId"), Index(value = ["siteId", "dedupeKey"], unique = true), Index("sourceTimestamp"), Index("signatureId")])
data class SecurityEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0, val siteId: Long = SiteProfileIds.LEGACY, val dedupeKey: String,
    val sourceTimestamp: String, val signatureId: String, val signature: String,
    val severity: FindingSeverity, val sourceIp: String, val destinationIp: String,
    val sensor: String = "Imported EVE file", val rawReference: String,
    val eventType: String = "alert", val sourcePort: Int? = null, val destinationPort: Int? = null,
    val protocol: String = "", val originalPriority: Int = 3
)

@Entity(tableName = "incidents", indices = [Index("siteId"), Index("lastSeen"), Index("status")])
data class IncidentEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0, val siteId: Long = SiteProfileIds.LEGACY, val correlationKey: String,
    val severity: FindingSeverity, val title: String, val eventCount: Int,
    val firstSeen: Long, val lastSeen: Long, val evidence: String,
    val interpretation: String, val confidence: String, val recommendedAction: String,
    val status: IncidentStatus = IncidentStatus.NEW, val notes: String = ""
)

@Entity(tableName = "incident_history", indices = [Index("incidentId"), Index("changedAt")])
data class IncidentHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0, val incidentId: Long, val siteId: Long = SiteProfileIds.LEGACY,
    val fromStatus: IncidentStatus? = null, val toStatus: IncidentStatus,
    val note: String = "", val changedAt: Long
)

@Entity(tableName = "analyst_sessions", indices = [Index("updatedAt"), Index("incidentId")])
data class AnalystSessionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val incidentId: Long? = null, val title: String = "Security Analyst", val createdAt: Long, val updatedAt: Long
)

@Entity(tableName = "analyst_messages", indices = [Index("sessionId"), Index("createdAt")])
data class AnalystMessageEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0, val sessionId: Long,
    val role: String, val content: String, val evidenceIds: String = "", val createdAt: Long,
    val origin: AnalystResponseOrigin = AnalystResponseOrigin.DETERMINISTIC
)

@Entity(
    tableName = "security_audit_events",
    indices = [Index(value = ["eventId"], unique = true), Index(value = ["idempotencyKey"], unique = true), Index("eventTime"), Index("category"), Index("assetId")]
)
data class SecurityAuditEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val eventId: String,
    val schemaVersion: Int = 1,
    val idempotencyKey: String,
    val category: AuditEventCategory,
    val severity: AuditSeverity,
    val eventTime: Long,
    val recordedAt: Long,
    val sourceType: String,
    val sourceRecordId: String? = null,
    val discoverySessionId: Long? = null,
    val assetId: Long? = null,
    val endpointIp: String? = null,
    val endpointPort: Int? = null,
    val actorType: AuditActorType,
    val action: String,
    val outcome: AuditOutcome,
    val summary: String,
    val details: String = "",
    val correlationId: String? = null,
    val evidenceReference: String? = null,
    val evidenceQuality: AuditEvidenceQuality,
    val previousHash: String? = null,
    val eventHash: String? = null
)

@Entity(
    tableName = "smart_alerts",
    indices = [Index("siteId"), Index("createdAt"), Index(value = ["ruleId", "evidenceReference"], unique = true)]
)
data class SmartAlertEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val ruleId: String,
    val category: SmartAlertCategory,
    val severity: SmartAlertSeverity,
    val title: String,
    val detail: String,
    val evidenceReference: String,
    val endpointIp: String? = null,
    val createdAt: Long,
    val acknowledged: Boolean = false,
    val notifiedAt: Long? = null
)

@Entity(tableName = "security_control_attestations")
data class SecurityControlAttestationEntity(
    @PrimaryKey val controlId: String,
    val answer: AttestationAnswer,
    val recordedAt: Long,
    val expiresAt: Long?,
    val note: String = "",
    val updatedAt: Long
)

@Entity(tableName = "security_posture_snapshots", indices = [Index("siteId"), Index("assessedAt")])
data class SecurityPostureSnapshotEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val assessedAt: Long,
    val policyVersion: String,
    val assessedScore: Int?,
    val coveragePercent: Int,
    val passCount: Int,
    val attentionCount: Int,
    val unknownCount: Int,
    val staleCount: Int,
    val categorySummary: String
)

@Entity(tableName = "telemetry_sources")
data class TelemetrySourceEntity(
    @PrimaryKey val id: String = "suricata_https",
    val endpoint: String = "", val enabled: Boolean = false, val paired: Boolean = false,
    val lastSuccessAt: Long? = null, val lastError: String? = null, val eventCount: Int = 0
)

/**
 * Self-reported mDNS/DNS-SD advertisements, kept deliberately separate from TCP
 * probe observations so they can never affect scan comparability or create
 * misleading service-change records. Advertised data is device-reported, never
 * verified identity.
 */
@Entity(
    tableName = "imported_inventory",
    indices = [Index("siteId"), Index("importedAt"), Index("ipAddress"), Index(value = ["siteId", "batchId", "sourceRow"], unique = true)]
)
data class ImportedInventoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val siteId: Long = SiteProfileIds.LEGACY,
    val batchId: String,
    val provider: String,
    val sourceRow: Int,
    val ipAddress: String,
    val declaredName: String? = null,
    val declaredMac: String? = null,
    val declaredStatus: String? = null,
    val importedAt: Long,
    val sourceMethod: String = "Operator-imported CSV",
    val evidenceQuality: AuditEvidenceQuality = AuditEvidenceQuality.REPORTED
)

@Entity(
    tableName = "mdns_advertisements",
    indices = [Index("observedAt"), Index(value = ["discoverySessionId", "name", "serviceType", "host"], unique = true)]
)
data class MdnsAdvertisementEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val discoverySessionId: Long,
    val name: String,
    val serviceType: String,
    val host: String? = null,
    val port: Int,
    val observedAt: Long,
    val sourceMethod: String = "mDNS/DNS-SD via NsdManager",
    val evidenceQuality: AuditEvidenceQuality = AuditEvidenceQuality.REPORTED
)

@Entity(
    tableName = "ssdp_advertisements",
    indices = [Index("observedAt"), Index(value = ["discoverySessionId", "host", "st", "usn"], unique = true)]
)
data class SsdpAdvertisementEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val discoverySessionId: Long,
    val host: String,
    val st: String,
    val server: String? = null,
    val location: String? = null,
    val usn: String? = null,
    val observedAt: Long,
    val sourceMethod: String = "SSDP M-SEARCH (self-reported)",
    val evidenceQuality: AuditEvidenceQuality = AuditEvidenceQuality.REPORTED
)

class Converters {
    @TypeConverter fun fromAssetStatus(value: AssetStatus) = value.name
    @TypeConverter fun toAssetStatus(value: String) = AssetStatus.valueOf(value)
    @TypeConverter fun fromFindingType(value: FindingType) = value.name
    @TypeConverter fun toFindingType(value: String) = FindingType.valueOf(value)
    @TypeConverter fun fromSeverity(value: FindingSeverity) = value.name
    @TypeConverter fun toSeverity(value: String) = FindingSeverity.valueOf(value)
    @TypeConverter fun fromDiscoveryStatus(value: DiscoveryStatus) = value.name
    @TypeConverter fun toDiscoveryStatus(value: String) = DiscoveryStatus.valueOf(value)
    @TypeConverter fun fromIncidentStatus(value: IncidentStatus) = value.name
    @TypeConverter fun toIncidentStatus(value: String) = IncidentStatus.valueOf(value)
    @TypeConverter fun fromAnalystResponseOrigin(value: AnalystResponseOrigin) = value.name
    @TypeConverter fun toAnalystResponseOrigin(value: String) = AnalystResponseOrigin.valueOf(value)
    @TypeConverter fun fromAssetChangeCategory(value: AssetChangeCategory) = value.name
    @TypeConverter fun toAssetChangeCategory(value: String) = AssetChangeCategory.valueOf(value)
    @TypeConverter fun fromSmartAlertCategory(value: SmartAlertCategory) = value.name
    @TypeConverter fun toSmartAlertCategory(value: String) = SmartAlertCategory.valueOf(value)
    @TypeConverter fun fromSmartAlertSeverity(value: SmartAlertSeverity) = value.name
    @TypeConverter fun toSmartAlertSeverity(value: String) = SmartAlertSeverity.valueOf(value)
    @TypeConverter fun fromAuditEventCategory(value: AuditEventCategory) = value.name
    @TypeConverter fun toAuditEventCategory(value: String) = AuditEventCategory.valueOf(value)
    @TypeConverter fun fromAuditSeverity(value: AuditSeverity) = value.name
    @TypeConverter fun toAuditSeverity(value: String) = AuditSeverity.valueOf(value)
    @TypeConverter fun fromAuditActorType(value: AuditActorType) = value.name
    @TypeConverter fun toAuditActorType(value: String) = AuditActorType.valueOf(value)
    @TypeConverter fun fromAuditOutcome(value: AuditOutcome) = value.name
    @TypeConverter fun toAuditOutcome(value: String) = AuditOutcome.valueOf(value)
    @TypeConverter fun fromAuditEvidenceQuality(value: AuditEvidenceQuality) = value.name
    @TypeConverter fun toAuditEvidenceQuality(value: String) = AuditEvidenceQuality.valueOf(value)
}

@Dao
interface SecurityDao {
    @Query("SELECT * FROM site_profiles WHERE archivedAt IS NULL ORDER BY isLegacy DESC, displayName")
    fun activeSiteProfiles(): Flow<List<SiteProfileEntity>>
    @Query("SELECT * FROM site_profiles WHERE isLegacy = 1 LIMIT 1")
    suspend fun legacySiteProfile(): SiteProfileEntity?
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun addSiteProfile(site: SiteProfileEntity): Long
    @Query("SELECT * FROM site_profiles WHERE id = :id LIMIT 1")
    suspend fun siteProfile(id: Long): SiteProfileEntity?
    @Query("UPDATE site_profiles SET archivedAt = :archivedAt, updatedAt = :archivedAt WHERE id = :id")
    suspend fun markSiteProfileArchived(id: Long, archivedAt: Long)
    @Transaction suspend fun createSiteProfileWithAudit(site: SiteProfileEntity, audit: SecurityAuditEventEntity): Long {
        val id = addSiteProfile(site)
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), evidenceReference = "site_profile:" + id))
        return id
    }
    @Transaction suspend fun archiveSiteProfileWithAudit(id: Long, archivedAt: Long, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val current = siteProfile(id) ?: return AuditedMutationResult.MISSING
        if (current.archivedAt != null) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), evidenceReference = "site_profile:" + id))
        markSiteProfileArchived(id, archivedAt)
        return AuditedMutationResult.APPLIED
    }

    @Query("SELECT * FROM assets ORDER BY lastSeen DESC") fun assets(): Flow<List<AssetEntity>>
    @Query("SELECT * FROM assets WHERE siteId = :siteId ORDER BY lastSeen DESC") fun assetsForSite(siteId: Long): Flow<List<AssetEntity>>
    @Query("SELECT * FROM assets") suspend fun assetList(): List<AssetEntity>
    @Query("SELECT * FROM assets WHERE siteId = :siteId") suspend fun assetListForSite(siteId: Long): List<AssetEntity>
    @Query("SELECT * FROM assets WHERE ipAddress = :ip LIMIT 1") suspend fun asset(ip: String): AssetEntity?
    @Query("SELECT * FROM assets WHERE siteId = :siteId AND ipAddress = :ip LIMIT 1") suspend fun assetForSite(siteId: Long, ip: String): AssetEntity?
    @Query("SELECT * FROM assets WHERE id = :id LIMIT 1") suspend fun assetById(id: Long): AssetEntity?
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun saveAsset(asset: AssetEntity): Long
    @Query("UPDATE assets SET trusted = :trusted, userName = :name WHERE id = :id") suspend fun labelAsset(id: Long, trusted: Boolean, name: String?)
    @Transaction suspend fun labelAssetWithAudit(id: Long, trusted: Boolean, name: String?, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val existing = assetById(id) ?: return AuditedMutationResult.MISSING
        if (existing.trusted == trusted && existing.userName == name) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(assetId = id, sourceRecordId = id.toString(), evidenceReference = "asset:" + id, details = "previous=" + existing.trusted + ";new=" + trusted))
        labelAsset(id, trusted, name)
        return AuditedMutationResult.APPLIED
    }

    @Insert suspend fun startSession(session: DiscoverySessionEntity): Long
    @Update suspend fun updateSession(session: DiscoverySessionEntity)
    @Query("SELECT * FROM discovery_sessions ORDER BY startedAt DESC") fun sessions(): Flow<List<DiscoverySessionEntity>>
    @Query("SELECT * FROM discovery_sessions WHERE siteId = :siteId ORDER BY startedAt DESC") fun sessionsForSite(siteId: Long): Flow<List<DiscoverySessionEntity>>
    @Query("SELECT * FROM discovery_sessions WHERE id = :id LIMIT 1") suspend fun session(id: Long): DiscoverySessionEntity?
    @Query("SELECT * FROM discovery_sessions ORDER BY startedAt DESC LIMIT :limit") suspend fun sessionList(limit: Int = 50): List<DiscoverySessionEntity>
    @Query("SELECT * FROM discovery_sessions WHERE siteId = :siteId ORDER BY startedAt DESC LIMIT :limit") suspend fun sessionListForSite(siteId: Long, limit: Int = 50): List<DiscoverySessionEntity>
    @Insert suspend fun createAssessmentSession(session: AssessmentSessionEntity): Long
    @Query("UPDATE assessment_sessions SET discoverySessionId = :discoverySessionId, completedAt = :completedAt, status = :status WHERE id = :id")
    suspend fun completeAssessmentSession(id: Long, discoverySessionId: Long?, completedAt: Long, status: String)
    @Query("SELECT * FROM assessment_sessions ORDER BY approvedAt DESC LIMIT :limit") suspend fun assessmentSessionList(limit: Int = 50): List<AssessmentSessionEntity>
    @Query("SELECT * FROM assessment_sessions WHERE siteId = :siteId ORDER BY approvedAt DESC LIMIT :limit") suspend fun assessmentSessionListForSite(siteId: Long, limit: Int = 50): List<AssessmentSessionEntity>
    @Query("SELECT * FROM assessment_sessions ORDER BY approvedAt DESC LIMIT :limit") fun assessmentSessions(limit: Int = 50): Flow<List<AssessmentSessionEntity>>
    @Query("SELECT * FROM assessment_sessions WHERE siteId = :siteId ORDER BY approvedAt DESC LIMIT :limit") fun assessmentSessionsForSite(siteId: Long, limit: Int = 50): Flow<List<AssessmentSessionEntity>>
    @Transaction suspend fun createAssessmentSessionWithAudit(session: AssessmentSessionEntity, audit: SecurityAuditEventEntity): Long {
        val id = createAssessmentSession(session)
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), correlationId = "assessment:" + id))
        return id
    }
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun addDiscoveryObservations(observations: List<DiscoveryObservationEntity>)
    @Query("SELECT * FROM discovery_observations WHERE sessionId = :sessionId ORDER BY ipAddress, port") suspend fun discoveryObservations(sessionId: Long): List<DiscoveryObservationEntity>
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addAssetChanges(changes: List<AssetChangeEntity>)
    @Query("SELECT * FROM asset_changes ORDER BY detectedAt DESC") fun assetChanges(): Flow<List<AssetChangeEntity>>
    @Query("SELECT * FROM asset_changes WHERE siteId = :siteId ORDER BY detectedAt DESC") fun assetChangesForSite(siteId: Long): Flow<List<AssetChangeEntity>>
    @Query("SELECT * FROM asset_changes WHERE currentSessionId = :sessionId ORDER BY id") suspend fun assetChangesForSession(sessionId: Long): List<AssetChangeEntity>
    @Query("SELECT * FROM asset_changes ORDER BY detectedAt DESC") suspend fun assetChangeList(): List<AssetChangeEntity>
    @Query("SELECT * FROM asset_changes WHERE siteId = :siteId ORDER BY detectedAt DESC") suspend fun assetChangeListForSite(siteId: Long): List<AssetChangeEntity>
    @Query("SELECT * FROM asset_changes WHERE acknowledged = 0 ORDER BY detectedAt DESC") fun unacknowledgedAssetChanges(): Flow<List<AssetChangeEntity>>
    @Query("UPDATE asset_changes SET acknowledged = 1 WHERE id = :id") suspend fun acknowledgeAssetChange(id: Long)
    @Query("SELECT * FROM asset_changes WHERE id = :id LIMIT 1") suspend fun assetChange(id: Long): AssetChangeEntity?
    @Transaction suspend fun acknowledgeAssetChangeWithAudit(id: Long, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val current = assetChange(id) ?: return AuditedMutationResult.MISSING
        if (current.acknowledged) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), discoverySessionId = current.currentSessionId, evidenceReference = "asset_change:" + id))
        acknowledgeAssetChange(id)
        return AuditedMutationResult.APPLIED
    }

    @Query("SELECT * FROM findings WHERE resolved = 0 ORDER BY createdAt DESC LIMIT :limit") fun findings(limit: Int = 50): Flow<List<FindingEntity>>
    @Query("SELECT * FROM findings WHERE siteId = :siteId AND resolved = 0 ORDER BY createdAt DESC LIMIT :limit") fun findingsForSite(siteId: Long, limit: Int = 50): Flow<List<FindingEntity>>
    @Query("SELECT * FROM findings WHERE resolved = 0 ORDER BY createdAt DESC LIMIT :limit") suspend fun findingList(limit: Int = 100): List<FindingEntity>
    @Query("SELECT * FROM findings WHERE siteId = :siteId AND resolved = 0 ORDER BY createdAt DESC LIMIT :limit") suspend fun findingListForSite(siteId: Long, limit: Int = 100): List<FindingEntity>
    @Insert suspend fun addFinding(finding: FindingEntity): Long
    @Query("SELECT * FROM findings WHERE id = :id LIMIT 1") suspend fun finding(id: Long): FindingEntity?
    @Transaction suspend fun updateFindingResolvedWithAudit(id: Long, resolved: Boolean, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val current = finding(id) ?: return AuditedMutationResult.MISSING
        if (current.resolved == resolved) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), evidenceReference = "finding:" + id, details = "previous=" + current.resolved + ";new=" + resolved))
        addFinding(current.copy(resolved = resolved))
        return AuditedMutationResult.APPLIED
    }

    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addEvent(event: SecurityEventEntity): Long
    @Transaction suspend fun addAcceptedIdsEventWithAudit(event: SecurityEventEntity, finding: FindingEntity, audit: SecurityAuditEventEntity): Long {
        val eventId = addEvent(event)
        if (eventId != -1L) {
            requireAuditInserted(audit.copy(sourceRecordId = eventId.toString(), evidenceReference = "security_event:" + eventId))
            addFinding(finding)
        }
        return eventId
    }
    @Query("SELECT * FROM security_events ORDER BY sourceTimestamp DESC LIMIT :limit") fun events(limit: Int = 200): Flow<List<SecurityEventEntity>>
    @Query("SELECT * FROM security_events WHERE siteId = :siteId ORDER BY sourceTimestamp DESC LIMIT :limit") fun eventsForSite(siteId: Long, limit: Int = 200): Flow<List<SecurityEventEntity>>
    @Query("SELECT * FROM security_events ORDER BY sourceTimestamp DESC LIMIT :limit") suspend fun eventList(limit: Int = 200): List<SecurityEventEntity>
    @Query("SELECT * FROM security_events WHERE siteId = :siteId ORDER BY sourceTimestamp DESC LIMIT :limit") suspend fun eventListForSite(siteId: Long, limit: Int = 200): List<SecurityEventEntity>
    @Query("SELECT * FROM security_events WHERE siteId = :siteId AND signatureId = :signatureId AND sourceIp = :sourceIp AND destinationIp = :destinationIp ORDER BY sourceTimestamp DESC LIMIT :limit") suspend fun relatedEvents(siteId: Long, signatureId: String, sourceIp: String, destinationIp: String, limit: Int = 100): List<SecurityEventEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun saveIncident(incident: IncidentEntity): Long
    @Query("SELECT * FROM incidents ORDER BY lastSeen DESC LIMIT :limit") fun incidents(limit: Int = 50): Flow<List<IncidentEntity>>
    @Query("SELECT * FROM incidents WHERE siteId = :siteId ORDER BY lastSeen DESC LIMIT :limit") fun incidentsForSite(siteId: Long, limit: Int = 50): Flow<List<IncidentEntity>>
    @Query("SELECT * FROM incidents ORDER BY lastSeen DESC LIMIT :limit") suspend fun incidentList(limit: Int = 100): List<IncidentEntity>
    @Query("SELECT * FROM incidents WHERE siteId = :siteId ORDER BY lastSeen DESC LIMIT :limit") suspend fun incidentListForSite(siteId: Long, limit: Int = 100): List<IncidentEntity>
    @Query("SELECT * FROM incidents WHERE id = :id LIMIT 1") suspend fun incident(id: Long): IncidentEntity?
    @Query("SELECT * FROM incidents WHERE siteId = :siteId AND correlationKey = :key AND status IN ('NEW', 'INVESTIGATING') LIMIT 1") suspend fun activeIncident(siteId: Long, key: String): IncidentEntity?
    @Insert suspend fun addIncidentHistory(history: IncidentHistoryEntity)
    @Transaction suspend fun updateIncidentWithAudit(incidentId: Long, requestedStatus: IncidentStatus, note: String, updatedAt: Long, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val current = incident(incidentId) ?: return AuditedMutationResult.MISSING
        if (current.status == requestedStatus) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(sourceRecordId = incidentId.toString(), correlationId = current.correlationKey, evidenceReference = "incident:" + incidentId, details = "previous=" + current.status + ";new=" + requestedStatus))
        saveIncident(current.copy(status = requestedStatus, notes = note.ifBlank { current.notes }, lastSeen = updatedAt))
        addIncidentHistory(IncidentHistoryEntity(incidentId = incidentId, siteId = current.siteId, fromStatus = current.status, toStatus = requestedStatus, note = note, changedAt = updatedAt))
        return AuditedMutationResult.APPLIED
    }
    @Query("SELECT * FROM incident_history WHERE incidentId = :incidentId ORDER BY changedAt DESC") fun incidentHistory(incidentId: Long): Flow<List<IncidentHistoryEntity>>
    @Query("SELECT * FROM incident_history WHERE incidentId = :incidentId ORDER BY changedAt DESC") suspend fun incidentHistoryNow(incidentId: Long): List<IncidentHistoryEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun saveTelemetrySource(source: TelemetrySourceEntity)
    @Query("SELECT * FROM telemetry_sources WHERE id = 'suricata_https' LIMIT 1") fun telemetrySource(): Flow<TelemetrySourceEntity?>
    @Query("SELECT * FROM telemetry_sources WHERE id = 'suricata_https' LIMIT 1") suspend fun telemetrySourceNow(): TelemetrySourceEntity?
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addImportedInventory(rows: List<ImportedInventoryEntity>)
    @Query("SELECT * FROM imported_inventory ORDER BY importedAt DESC, sourceRow") fun importedInventory(): Flow<List<ImportedInventoryEntity>>
    @Query("SELECT * FROM imported_inventory WHERE siteId = :siteId ORDER BY importedAt DESC, sourceRow") fun importedInventoryForSite(siteId: Long): Flow<List<ImportedInventoryEntity>>
    @Query("SELECT * FROM imported_inventory ORDER BY importedAt DESC, sourceRow") suspend fun importedInventoryList(): List<ImportedInventoryEntity>
    @Query("SELECT * FROM imported_inventory WHERE siteId = :siteId ORDER BY importedAt DESC, sourceRow") suspend fun importedInventoryListForSite(siteId: Long): List<ImportedInventoryEntity>
    @Transaction suspend fun addImportedInventoryWithAudit(rows: List<ImportedInventoryEntity>, audit: SecurityAuditEventEntity) {
        require(rows.isNotEmpty())
        requireAuditInserted(audit)
        addImportedInventory(rows)
    }
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addMdnsAdvertisements(advertisements: List<MdnsAdvertisementEntity>)
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addSsdpAdvertisements(advertisements: List<SsdpAdvertisementEntity>)
    @Query("SELECT * FROM ssdp_advertisements WHERE discoverySessionId = :sessionId ORDER BY host") suspend fun ssdpForSession(sessionId: Long): List<SsdpAdvertisementEntity>
    @Query("DELETE FROM ssdp_advertisements WHERE discoverySessionId IN (SELECT id FROM discovery_sessions WHERE completedAt IS NOT NULL AND completedAt < :cutoff)")
    suspend fun pruneSsdpAdvertisementsBefore(cutoff: Long): Int
    @Query("DELETE FROM discovery_observations WHERE sessionId IN (SELECT id FROM discovery_sessions WHERE completedAt IS NOT NULL AND completedAt < :cutoff)")
    suspend fun pruneDiscoveryObservationsBefore(cutoff: Long): Int
    @Query("DELETE FROM mdns_advertisements WHERE discoverySessionId IN (SELECT id FROM discovery_sessions WHERE completedAt IS NOT NULL AND completedAt < :cutoff)")
    suspend fun pruneMdnsAdvertisementsBefore(cutoff: Long): Int
    @Query("DELETE FROM smart_alerts WHERE acknowledged = 1 AND createdAt < :cutoff")
    suspend fun pruneAcknowledgedSmartAlertsBefore(cutoff: Long): Int
    /**
     * Expires retention-eligible rows and records the prune in the same
     * transaction; a failed audit insert rolls the deletions back. Sessions,
     * findings, incidents, and the audit ledger itself are never touched.
     */
    @Transaction suspend fun pruneExpiredEvidenceWithAudit(cutoff: Long, audit: (observations: Int, mdns: Int, ssdp: Int, alerts: Int) -> SecurityAuditEventEntity): Int {
        val observations = pruneDiscoveryObservationsBefore(cutoff)
        val mdns = pruneMdnsAdvertisementsBefore(cutoff)
        val ssdp = pruneSsdpAdvertisementsBefore(cutoff)
        val alerts = pruneAcknowledgedSmartAlertsBefore(cutoff)
        val total = observations + mdns + ssdp + alerts
        if (total > 0) requireAuditInserted(audit(observations, mdns, ssdp, alerts))
        return total
    }
    @Query("SELECT * FROM mdns_advertisements WHERE discoverySessionId = :sessionId ORDER BY name") suspend fun mdnsForSession(sessionId: Long): List<MdnsAdvertisementEntity>
    @Query("SELECT * FROM mdns_advertisements ORDER BY observedAt DESC LIMIT :limit") fun mdnsAdvertisements(limit: Int = 100): Flow<List<MdnsAdvertisementEntity>>
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addAuditEvent(event: SecurityAuditEventEntity): Long
    @Query("SELECT * FROM security_audit_events WHERE idempotencyKey = :key LIMIT 1") suspend fun auditEventByIdempotencyKey(key: String): SecurityAuditEventEntity?
    /**
     * Appends an event with its hash chain fields filled from the latest stored event.
     * The chain proves local ordering and later modification of rows, not protection
     * against a fully compromised device.
     */
    @Transaction suspend fun addChainedAuditEvent(event: SecurityAuditEventEntity): Long {
        val previousHash = lastAuditEvent()?.eventHash
        return addAuditEvent(event.copy(previousHash = previousHash, eventHash = AuditEventFactory.hash(event, previousHash)))
    }
    /** IGNORE means replay only when no state transition is required; otherwise roll back. */
    @Transaction suspend fun requireAuditInserted(event: SecurityAuditEventEntity) {
        if (addChainedAuditEvent(event) == -1L) {
            val existing = auditEventByIdempotencyKey(event.idempotencyKey)
            throw IllegalStateException(if (existing != null) "Audit command already recorded: " + event.idempotencyKey else "Audit event was not recorded")
        }
    }
    @Query("SELECT * FROM security_audit_events ORDER BY id DESC LIMIT :limit") fun auditEvents(limit: Int = 200): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events WHERE (:category IS NULL OR category = :category) AND (:query = '' OR summary LIKE '%' || :query || '%' OR details LIKE '%' || :query || '%' OR evidenceReference LIKE '%' || :query || '%') ORDER BY id DESC LIMIT :limit")
    fun auditTimeline(category: String?, query: String, limit: Int): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events WHERE category = :category ORDER BY id DESC LIMIT :limit") fun auditEventsByCategory(category: AuditEventCategory, limit: Int = 200): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events WHERE assetId = :assetId ORDER BY id DESC LIMIT :limit") fun auditEventsForAsset(assetId: Long, limit: Int = 200): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events WHERE discoverySessionId = :sessionId ORDER BY id DESC LIMIT :limit") fun auditEventsForSession(sessionId: Long, limit: Int = 200): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events WHERE correlationId = :correlationId ORDER BY id DESC LIMIT :limit") fun auditEventsForCorrelation(correlationId: String, limit: Int = 200): Flow<List<SecurityAuditEventEntity>>
    @Query("SELECT * FROM security_audit_events ORDER BY id DESC LIMIT 1") suspend fun lastAuditEvent(): SecurityAuditEventEntity?
    @Query("SELECT * FROM security_audit_events ORDER BY id") suspend fun auditEventList(): List<SecurityAuditEventEntity>
    @Query("SELECT COUNT(*) FROM findings") suspend fun allFindingCount(): Int
    @Query("SELECT * FROM smart_alerts ORDER BY createdAt DESC") fun smartAlerts(): Flow<List<SmartAlertEntity>>
    @Query("SELECT * FROM smart_alerts WHERE siteId = :siteId ORDER BY createdAt DESC") fun smartAlertsForSite(siteId: Long): Flow<List<SmartAlertEntity>>
    @Query("SELECT * FROM smart_alerts ORDER BY createdAt DESC") suspend fun smartAlertsNow(): List<SmartAlertEntity>
    @Query("SELECT * FROM smart_alerts WHERE siteId = :siteId ORDER BY createdAt DESC") suspend fun smartAlertsNowForSite(siteId: Long): List<SmartAlertEntity>
    @Query("SELECT * FROM smart_alerts WHERE id = :id LIMIT 1") suspend fun smartAlert(id: Long): SmartAlertEntity?
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addSmartAlerts(alerts: List<SmartAlertEntity>)
    @Query("UPDATE smart_alerts SET acknowledged = 1 WHERE id = :id") suspend fun acknowledgeSmartAlert(id: Long)
    @Query("UPDATE smart_alerts SET notifiedAt = :at WHERE id = :id") suspend fun markSmartAlertNotified(id: Long, at: Long)
    @Transaction suspend fun acknowledgeSmartAlertWithAudit(id: Long, audit: SecurityAuditEventEntity): AuditedMutationResult {
        val alert = smartAlert(id) ?: return AuditedMutationResult.MISSING
        if (alert.acknowledged) return AuditedMutationResult.NO_CHANGE
        requireAuditInserted(audit.copy(sourceRecordId = id.toString(), endpointIp = alert.endpointIp, evidenceReference = "smart_alert:" + id))
        acknowledgeSmartAlert(id)
        return AuditedMutationResult.APPLIED
    }
    @Query("SELECT * FROM security_control_attestations") suspend fun attestations(): List<SecurityControlAttestationEntity>
    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun saveAttestation(attestation: SecurityControlAttestationEntity)
    @Query("SELECT * FROM security_posture_snapshots ORDER BY assessedAt DESC LIMIT :limit") fun postureSnapshots(limit: Int = 24): Flow<List<SecurityPostureSnapshotEntity>>
    @Query("SELECT * FROM security_posture_snapshots WHERE siteId = :siteId ORDER BY assessedAt DESC LIMIT :limit") fun postureSnapshotsForSite(siteId: Long, limit: Int = 24): Flow<List<SecurityPostureSnapshotEntity>>
    @Insert(onConflict = OnConflictStrategy.IGNORE) suspend fun addPostureSnapshot(snapshot: SecurityPostureSnapshotEntity): Long
    @Query("SELECT * FROM security_posture_snapshots WHERE siteId = :siteId AND assessedAt = :assessedAt AND policyVersion = :policyVersion LIMIT 1") suspend fun postureSnapshotAt(siteId: Long, assessedAt: Long, policyVersion: String): SecurityPostureSnapshotEntity?

    @Insert suspend fun createAnalystSession(session: AnalystSessionEntity): Long
    @Query("SELECT * FROM analyst_sessions ORDER BY updatedAt DESC") fun analystSessions(): Flow<List<AnalystSessionEntity>>
    @Insert suspend fun addAnalystMessage(message: AnalystMessageEntity): Long
    @Query("SELECT * FROM analyst_messages WHERE sessionId = :sessionId ORDER BY createdAt ASC") fun analystMessages(sessionId: Long): Flow<List<AnalystMessageEntity>>
    @Query("DELETE FROM analyst_sessions WHERE id = :sessionId") suspend fun deleteAnalystSession(sessionId: Long)
    @Query("DELETE FROM analyst_messages WHERE sessionId = :sessionId") suspend fun deleteAnalystMessages(sessionId: Long)
    @Query("UPDATE analyst_sessions SET title = :title, updatedAt = :updatedAt WHERE id = :sessionId") suspend fun renameAnalystSession(sessionId: Long, title: String, updatedAt: Long)
    @Query("UPDATE analyst_sessions SET updatedAt = :updatedAt WHERE id = :sessionId") suspend fun touchAnalystSession(sessionId: Long, updatedAt: Long)

    @Query("SELECT COUNT(*) FROM assets") suspend fun assetCount(): Int
    @Query("SELECT COUNT(*) FROM findings WHERE resolved = 0 AND type = 'NEW_DEVICE'") suspend fun newDeviceCount(): Int
    @Query("SELECT COUNT(*) FROM security_events") suspend fun eventCount(): Int
    @Query("SELECT MAX(lastSeen) FROM assets") suspend fun lastObservation(): Long?
}

@Database(entities = [SiteProfileEntity::class, AssetEntity::class, DiscoverySessionEntity::class, AssessmentSessionEntity::class, DiscoveryObservationEntity::class, AssetChangeEntity::class, FindingEntity::class, SecurityEventEntity::class, IncidentEntity::class, IncidentHistoryEntity::class, AnalystSessionEntity::class, AnalystMessageEntity::class, SecurityAuditEventEntity::class, SmartAlertEntity::class, SecurityControlAttestationEntity::class, SecurityPostureSnapshotEntity::class, TelemetrySourceEntity::class, MdnsAdvertisementEntity::class, ImportedInventoryEntity::class, SsdpAdvertisementEntity::class], version = 17, exportSchema = true)
@TypeConverters(Converters::class)
abstract class SecurityDatabase : RoomDatabase() {
    abstract fun securityDao(): SecurityDao
    companion object {
        private val migration1To2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE assets ADD COLUMN missingObservations INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE security_events ADD COLUMN eventType TEXT NOT NULL DEFAULT 'alert'")
                db.execSQL("ALTER TABLE security_events ADD COLUMN sourcePort INTEGER")
                db.execSQL("ALTER TABLE security_events ADD COLUMN destinationPort INTEGER")
                db.execSQL("ALTER TABLE security_events ADD COLUMN protocol TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE security_events ADD COLUMN originalPriority INTEGER NOT NULL DEFAULT 3")
                db.execSQL("ALTER TABLE incidents ADD COLUMN status TEXT NOT NULL DEFAULT 'NEW'")
                db.execSQL("ALTER TABLE incidents ADD COLUMN notes TEXT NOT NULL DEFAULT ''")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_security_events_signatureId ON security_events (signatureId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_incidents_status ON incidents (status)")
                db.execSQL("CREATE TABLE IF NOT EXISTS discovery_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, scope TEXT NOT NULL, startedAt INTEGER NOT NULL, completedAt INTEGER, status TEXT NOT NULL, checkedHosts INTEGER NOT NULL, reachableHosts INTEGER NOT NULL, newAssets INTEGER NOT NULL, serviceChanges INTEGER NOT NULL, missingCandidates INTEGER NOT NULL, error TEXT, limitations TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_discovery_sessions_startedAt ON discovery_sessions (startedAt)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_discovery_sessions_scope ON discovery_sessions (scope)")
                db.execSQL("CREATE TABLE IF NOT EXISTS incident_history (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, incidentId INTEGER NOT NULL, fromStatus TEXT, toStatus TEXT NOT NULL, note TEXT NOT NULL, changedAt INTEGER NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_incident_history_incidentId ON incident_history (incidentId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_incident_history_changedAt ON incident_history (changedAt)")
                db.execSQL("CREATE TABLE IF NOT EXISTS telemetry_sources (id TEXT NOT NULL PRIMARY KEY, endpoint TEXT NOT NULL, enabled INTEGER NOT NULL, paired INTEGER NOT NULL, lastSuccessAt INTEGER, lastError TEXT, eventCount INTEGER NOT NULL)")
            }
        }
        private val migration2To3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE assets ADD COLUMN lastDiscoveryScope TEXT NOT NULL DEFAULT ''")
            }
        }
        private val migration3To4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS analyst_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, incidentId INTEGER, title TEXT NOT NULL, createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_analyst_sessions_updatedAt ON analyst_sessions (updatedAt)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_analyst_sessions_incidentId ON analyst_sessions (incidentId)")
                db.execSQL("CREATE TABLE IF NOT EXISTS analyst_messages (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, sessionId INTEGER NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, evidenceIds TEXT NOT NULL, createdAt INTEGER NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_analyst_messages_sessionId ON analyst_messages (sessionId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_analyst_messages_createdAt ON analyst_messages (createdAt)")
            }
        }
        internal val migration4To5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Historic messages predate response-origin tracking and remain conservatively deterministic.
                db.execSQL(
                    "ALTER TABLE analyst_messages ADD COLUMN origin TEXT NOT NULL DEFAULT 'DETERMINISTIC'"
                )
            }
        }
        internal val migration5To6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN scanPolicy TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN observationsComplete INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN discoveryMethod TEXT NOT NULL DEFAULT ''")
                db.execSQL("CREATE TABLE IF NOT EXISTS discovery_observations (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, sessionId INTEGER NOT NULL, ipAddress TEXT NOT NULL, port INTEGER NOT NULL, positivelyObserved INTEGER NOT NULL, attempted INTEGER NOT NULL, observedAt INTEGER NOT NULL, errorCategory TEXT)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_discovery_observations_sessionId ON discovery_observations (sessionId)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_discovery_observations_sessionId_ipAddress_port ON discovery_observations (sessionId, ipAddress, port)")
                db.execSQL("CREATE TABLE IF NOT EXISTS asset_changes (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, currentSessionId INTEGER NOT NULL, baselineSessionId INTEGER NOT NULL, ipAddress TEXT NOT NULL, port INTEGER NOT NULL, category TEXT NOT NULL, detectedAt INTEGER NOT NULL, explanation TEXT NOT NULL, acknowledged INTEGER NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_asset_changes_currentSessionId ON asset_changes (currentSessionId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_asset_changes_detectedAt ON asset_changes (detectedAt)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_asset_changes_currentSessionId_baselineSessionId_ipAddress_port_category ON asset_changes (currentSessionId, baselineSessionId, ipAddress, port, category)")
            }
        }
        internal val migration6To7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN candidateAddresses INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN hostsActuallyChecked INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN attemptedTcpProbes INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN positiveTcpObservations INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN skippedTcpProbes INTEGER NOT NULL DEFAULT 0")
            }
        }
        internal val migration7To8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS security_control_attestations (controlId TEXT NOT NULL PRIMARY KEY, answer TEXT NOT NULL, recordedAt INTEGER NOT NULL, expiresAt INTEGER, note TEXT NOT NULL, updatedAt INTEGER NOT NULL)")
                db.execSQL("CREATE TABLE IF NOT EXISTS security_posture_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, assessedAt INTEGER NOT NULL, policyVersion TEXT NOT NULL, assessedScore INTEGER, coveragePercent INTEGER NOT NULL, passCount INTEGER NOT NULL, attentionCount INTEGER NOT NULL, unknownCount INTEGER NOT NULL, staleCount INTEGER NOT NULL, categorySummary TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_security_posture_snapshots_assessedAt ON security_posture_snapshots (assessedAt)")
            }
        }
        internal val migration8To9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS smart_alerts (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, ruleId TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL, evidenceReference TEXT NOT NULL, endpointIp TEXT, createdAt INTEGER NOT NULL, acknowledged INTEGER NOT NULL, notifiedAt INTEGER)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_smart_alerts_createdAt ON smart_alerts (createdAt)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_smart_alerts_ruleId_evidenceReference ON smart_alerts (ruleId, evidenceReference)")
            }
        }
        internal val migration9To10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS security_audit_events (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, eventId TEXT NOT NULL, schemaVersion INTEGER NOT NULL, idempotencyKey TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, eventTime INTEGER NOT NULL, recordedAt INTEGER NOT NULL, sourceType TEXT NOT NULL, sourceRecordId TEXT, discoverySessionId INTEGER, assetId INTEGER, endpointIp TEXT, endpointPort INTEGER, actorType TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, summary TEXT NOT NULL, details TEXT NOT NULL, correlationId TEXT, evidenceReference TEXT, evidenceQuality TEXT NOT NULL, previousHash TEXT, eventHash TEXT)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_security_audit_events_eventId ON security_audit_events (eventId)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_security_audit_events_idempotencyKey ON security_audit_events (idempotencyKey)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_security_audit_events_eventTime ON security_audit_events (eventTime)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_security_audit_events_category ON security_audit_events (category)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_security_audit_events_assetId ON security_audit_events (assetId)")
            }
        }
        internal val migration10To11 = object : Migration(10, 11) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS mdns_advertisements (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, discoverySessionId INTEGER NOT NULL, name TEXT NOT NULL, serviceType TEXT NOT NULL, host TEXT, port INTEGER NOT NULL, observedAt INTEGER NOT NULL, sourceMethod TEXT NOT NULL, evidenceQuality TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_mdns_advertisements_observedAt ON mdns_advertisements (observedAt)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_mdns_advertisements_discoverySessionId_name_serviceType_host ON mdns_advertisements (discoverySessionId, name, serviceType, host)")
            }
        }
        internal val migration11To12 = object : Migration(11, 12) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS assessment_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, businessName TEXT NOT NULL, scope TEXT NOT NULL, approvedAt INTEGER NOT NULL, discoverySessionId INTEGER, completedAt INTEGER, status TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_assessment_sessions_approvedAt ON assessment_sessions (approvedAt)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_assessment_sessions_scope ON assessment_sessions (scope)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_assessment_sessions_discoverySessionId ON assessment_sessions (discoverySessionId)")
            }
        }
        internal val migration12To13 = object : Migration(12, 13) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS imported_inventory (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, batchId TEXT NOT NULL, provider TEXT NOT NULL, sourceRow INTEGER NOT NULL, ipAddress TEXT NOT NULL, declaredName TEXT, declaredMac TEXT, declaredStatus TEXT, importedAt INTEGER NOT NULL, sourceMethod TEXT NOT NULL, evidenceQuality TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_imported_inventory_importedAt ON imported_inventory (importedAt)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_imported_inventory_ipAddress ON imported_inventory (ipAddress)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_imported_inventory_batchId_sourceRow ON imported_inventory (batchId, sourceRow)")
            }
        }
        internal val migration13To14 = object : Migration(13, 14) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS site_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, displayName TEXT NOT NULL, createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL, archivedAt INTEGER, isLegacy INTEGER NOT NULL)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_site_profiles_displayName ON site_profiles (displayName)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_site_profiles_updatedAt ON site_profiles (updatedAt)")
                db.execSQL("INSERT OR IGNORE INTO site_profiles (id, displayName, createdAt, updatedAt, archivedAt, isLegacy) VALUES (1, 'Legacy local site', 0, 0, NULL, 1)")
            }
        }
        internal val migration14To15 = object : Migration(14, 15) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE assets_new (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, siteId INTEGER NOT NULL, ipAddress TEXT NOT NULL, hostname TEXT, macAddress TEXT, classification TEXT, firstSeen INTEGER NOT NULL, lastSeen INTEGER NOT NULL, status TEXT NOT NULL, services TEXT NOT NULL, userName TEXT, trusted INTEGER NOT NULL, discoveryMethod TEXT NOT NULL, confidence INTEGER NOT NULL, missingObservations INTEGER NOT NULL, lastDiscoveryScope TEXT NOT NULL)")
                db.execSQL("INSERT INTO assets_new (id, siteId, ipAddress, hostname, macAddress, classification, firstSeen, lastSeen, status, services, userName, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope) SELECT id, 1, ipAddress, hostname, macAddress, classification, firstSeen, lastSeen, status, services, userName, trusted, discoveryMethod, confidence, missingObservations, lastDiscoveryScope FROM assets")
                db.execSQL("DROP TABLE assets")
                db.execSQL("ALTER TABLE assets_new RENAME TO assets")
                db.execSQL("CREATE INDEX index_assets_siteId ON assets (siteId)")
                db.execSQL("CREATE UNIQUE INDEX index_assets_siteId_ipAddress ON assets (siteId, ipAddress)")
                db.execSQL("ALTER TABLE discovery_sessions ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_discovery_sessions_siteId ON discovery_sessions (siteId)")
                db.execSQL("ALTER TABLE assessment_sessions ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_assessment_sessions_siteId ON assessment_sessions (siteId)")
                db.execSQL("ALTER TABLE asset_changes ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_asset_changes_siteId ON asset_changes (siteId)")
                db.execSQL("ALTER TABLE findings ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_findings_siteId ON findings (siteId)")
                db.execSQL("ALTER TABLE imported_inventory ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("DROP INDEX index_imported_inventory_batchId_sourceRow")
                db.execSQL("CREATE INDEX index_imported_inventory_siteId ON imported_inventory (siteId)")
                db.execSQL("CREATE UNIQUE INDEX index_imported_inventory_siteId_batchId_sourceRow ON imported_inventory (siteId, batchId, sourceRow)")
            }
        }
        internal val migration15To16 = object : Migration(15, 16) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // security_events is rebuilt so dedupe uniqueness is per site; other tables only gain the column.
                db.execSQL("CREATE TABLE security_events_new (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, siteId INTEGER NOT NULL, dedupeKey TEXT NOT NULL, sourceTimestamp TEXT NOT NULL, signatureId TEXT NOT NULL, signature TEXT NOT NULL, severity TEXT NOT NULL, sourceIp TEXT NOT NULL, destinationIp TEXT NOT NULL, sensor TEXT NOT NULL, rawReference TEXT NOT NULL, eventType TEXT NOT NULL, sourcePort INTEGER, destinationPort INTEGER, protocol TEXT NOT NULL, originalPriority INTEGER NOT NULL)")
                db.execSQL("INSERT INTO security_events_new (id, siteId, dedupeKey, sourceTimestamp, signatureId, signature, severity, sourceIp, destinationIp, sensor, rawReference, eventType, sourcePort, destinationPort, protocol, originalPriority) SELECT id, 1, dedupeKey, sourceTimestamp, signatureId, signature, severity, sourceIp, destinationIp, sensor, rawReference, eventType, sourcePort, destinationPort, protocol, originalPriority FROM security_events")
                db.execSQL("DROP TABLE security_events")
                db.execSQL("ALTER TABLE security_events_new RENAME TO security_events")
                db.execSQL("CREATE INDEX index_security_events_siteId ON security_events (siteId)")
                db.execSQL("CREATE UNIQUE INDEX index_security_events_siteId_dedupeKey ON security_events (siteId, dedupeKey)")
                db.execSQL("CREATE INDEX index_security_events_sourceTimestamp ON security_events (sourceTimestamp)")
                db.execSQL("CREATE INDEX index_security_events_signatureId ON security_events (signatureId)")
                db.execSQL("ALTER TABLE incidents ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_incidents_siteId ON incidents (siteId)")
                db.execSQL("ALTER TABLE incident_history ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE smart_alerts ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_smart_alerts_siteId ON smart_alerts (siteId)")
                db.execSQL("ALTER TABLE security_posture_snapshots ADD COLUMN siteId INTEGER NOT NULL DEFAULT 1")
                db.execSQL("CREATE INDEX index_security_posture_snapshots_siteId ON security_posture_snapshots (siteId)")
            }
        }
        internal val migration16To17 = object : Migration(16, 17) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS ssdp_advertisements (id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, discoverySessionId INTEGER NOT NULL, host TEXT NOT NULL, st TEXT NOT NULL, server TEXT, location TEXT, usn TEXT, observedAt INTEGER NOT NULL, sourceMethod TEXT NOT NULL, evidenceQuality TEXT NOT NULL)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_ssdp_advertisements_observedAt ON ssdp_advertisements (observedAt)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_ssdp_advertisements_discoverySessionId_host_st_usn ON ssdp_advertisements (discoverySessionId, host, st, usn)")
            }
        }
        @Volatile private var instance: SecurityDatabase? = null
        fun get(context: Context): SecurityDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(context.applicationContext, SecurityDatabase::class.java, "cyberguard.db")
                .addMigrations(migration1To2, migration2To3, migration3To4, migration4To5, migration5To6, migration6To7, migration7To8, migration8To9, migration9To10, migration10To11, migration11To12, migration12To13, migration13To14, migration14To15, migration15To16, migration16To17)
                .build()
                .also { instance = it }
        }

    }
}