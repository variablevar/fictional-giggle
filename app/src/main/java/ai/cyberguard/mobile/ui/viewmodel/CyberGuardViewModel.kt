package ai.cyberguard.mobile.ui.viewmodel

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import ai.cyberguard.mobile.data.*
import ai.cyberguard.mobile.monitoring.AlertPipeline
import ai.cyberguard.mobile.monitoring.MonitoringWorker
import ai.cyberguard.mobile.monitoring.MonitoringStatusStore
import ai.cyberguard.mobile.monitoring.MonitoringStatus
import ai.cyberguard.mobile.monitoring.MonitoringStatusReducer
import ai.cyberguard.mobile.monitoring.MonitoringMode
import ai.cyberguard.mobile.monitoring.DedicatedMonitoringService
import ai.cyberguard.mobile.monitoring.ConnectivityEventRecorder
import androidx.core.content.ContextCompat
import ai.cyberguard.mobile.security.EventParser
import ai.cyberguard.mobile.security.IncidentCorrelator
import ai.cyberguard.mobile.security.NetworkDiscovery
import ai.cyberguard.mobile.security.NetworkScopeValidator
import ai.cyberguard.mobile.security.ReportBuilder
import ai.cyberguard.mobile.security.DiscoveryCoverageDiagnostics
import ai.cyberguard.mobile.security.ScannerComparison
import ai.cyberguard.mobile.security.PostureAssessment
import ai.cyberguard.mobile.security.PostureInput
import ai.cyberguard.mobile.security.SecurityPostureEvaluator
import ai.cyberguard.mobile.security.DiscoveryResults
import ai.cyberguard.mobile.security.DiscoveryResultsAssembler
import ai.cyberguard.mobile.security.AuditEventFactory
import ai.cyberguard.mobile.security.analyst.BoundedResponseValidator
import ai.cyberguard.mobile.security.analyst.DeterministicAnalyst
import ai.cyberguard.mobile.security.analyst.RoomAnalystRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class AnalystExecutionStage { IDLE, RETRIEVING_EVIDENCE, GENERATING, PERSISTING, COMPLETED, FAILED, CANCELLED }
data class AnalystRequestState(
    val requestId: String = "",
    val conversationId: Long? = null,
    val stage: AnalystExecutionStage = AnalystExecutionStage.IDLE,
    val startedAt: Long = 0,
    val completedAt: Long? = null,
    val provider: String = "deterministic",
    val responseOrigin: AnalystResponseOrigin? = null,
    val error: String? = null
)

data class SecurityUiState(
    val assets: List<AssetEntity> = emptyList(),
    val findings: List<FindingEntity> = emptyList(),
    val events: List<SecurityEventEntity> = emptyList(),
    val incidents: List<IncidentEntity> = emptyList(),
    val sessions: List<DiscoverySessionEntity> = emptyList(),
    val assessments: List<AssessmentSessionEntity> = emptyList(),
    val businessName: String = "Local business",
    val operatorRole: String = "IT consultant / MSP",
    val hasAcknowledgedCapabilities: Boolean = false,
    val approvedScope: String = "",
    val scanning: Boolean = false,
    val lastScan: String? = null,
    val error: String? = null
)

class CyberGuardViewModel(application: Application) : AndroidViewModel(application) {
    private val dao = SecurityDatabase.get(application).securityDao()
    /** No profile selector is exposed until every evidence path is site-scoped. */
    private val activeSiteId = SiteProfileIds.LEGACY
    private val prefs = application.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)
    private val mutable = MutableStateFlow(SecurityUiState(
        businessName = prefs.getString("business_name", "Local business") ?: "Local business",
        operatorRole = prefs.getString("operator_role", "IT consultant / MSP") ?: "IT consultant / MSP",
        hasAcknowledgedCapabilities = prefs.getBoolean("capability_limits_acknowledged", false),
        approvedScope = prefs.getString("approved_scope", "") ?: ""
    ))
    private val analystRepository = RoomAnalystRepository(dao, activeSiteId)
    private val analystRequestCoordinator = AnalystRequestCoordinator()
    val analystRequest: StateFlow<AnalystRequestState> = analystRequestCoordinator.current
    private val activeAnalystSession = MutableStateFlow<Long?>(null)
    private val activeAnalystIncident = MutableStateFlow<Long?>(null)
    val analystSessions: StateFlow<List<AnalystSessionEntity>> = dao.analystSessions().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    val assetChanges: StateFlow<List<AssetChangeEntity>> = dao.assetChangesForSite(activeSiteId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    val smartAlerts: StateFlow<List<SmartAlertEntity>> = dao.smartAlertsForSite(activeSiteId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    val auditEvents: StateFlow<List<SecurityAuditEventEntity>> = dao.auditEvents()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    val importedInventory: StateFlow<List<ImportedInventoryEntity>> = dao.importedInventoryForSite(activeSiteId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    private val mutableScannerComparison = MutableStateFlow<ScannerComparison?>(null)
    val scannerComparison: StateFlow<ScannerComparison?> = mutableScannerComparison.asStateFlow()
    private val mutablePosture = MutableStateFlow<PostureAssessment?>(null)
    val posture: StateFlow<PostureAssessment?> = mutablePosture.asStateFlow()
    private val monitoringStatusStore = MonitoringStatusStore(application)
    private val monitoringSiteBinding = ai.cyberguard.mobile.monitoring.MonitoringSiteBinding(application)
    private val mutableMonitoring = MutableStateFlow(monitoringStatusStore.snapshot())
    val monitoring: StateFlow<MonitoringStatus> = mutableMonitoring.asStateFlow()
    private val networkContextProvider = ai.cyberguard.mobile.monitoring.LocalNetworkContextProvider(application)
    private val mdnsDiscovery = ai.cyberguard.mobile.monitoring.MdnsDiscovery(application)
    private val mutableMdns = MutableStateFlow<List<ai.cyberguard.mobile.monitoring.MdnsAdvertisement>>(emptyList())
    val mdnsAdvertisements: StateFlow<List<ai.cyberguard.mobile.monitoring.MdnsAdvertisement>> = mutableMdns.asStateFlow()
    private val mutableCompletedDiscoverySession = MutableStateFlow<Long?>(null)
    val completedDiscoverySession: StateFlow<Long?> = mutableCompletedDiscoverySession.asStateFlow()
    /** IPs with a positive TCP response in the latest completed, fully recorded check. Not "all known devices". */
    val currentlyObservedIps: StateFlow<Set<String>> = dao.sessionsForSite(activeSiteId)
        .map { sessions -> sessions.firstOrNull { it.status == DiscoveryStatus.COMPLETED && it.observationsComplete } }
        .distinctUntilChanged()
        .flatMapLatest { session ->
            if (session == null) flowOf(emptySet())
            else flow {
                emit(dao.discoveryObservations(session.id).asSequence()
                    .filter { it.attempted && it.positivelyObserved }
                    .mapTo(mutableSetOf()) { it.ipAddress })
            }
        }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptySet())
    val postureSnapshots: StateFlow<List<SecurityPostureSnapshotEntity>> = dao.postureSnapshotsForSite(activeSiteId)
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())
    val analystMessages: StateFlow<List<AnalystMessageEntity>> = activeAnalystSession.flatMapLatest { id ->
        if (id == null) flowOf(emptyList()) else dao.analystMessages(id)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val uiState: StateFlow<SecurityUiState> = combine(dao.assetsForSite(activeSiteId), dao.findingsForSite(activeSiteId), dao.eventsForSite(activeSiteId), dao.incidentsForSite(activeSiteId), mutable) { assets, findings, events, incidents, current ->
        current.copy(assets = assets, findings = findings, events = events, incidents = incidents)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), mutable.value)

    init {
        viewModelScope.launch { dao.sessionsForSite(activeSiteId).collect { sessions -> mutable.update { it.copy(sessions = sessions) } } }
        viewModelScope.launch { dao.assessmentSessionsForSite(activeSiteId).collect { assessments -> mutable.update { it.copy(assessments = assessments) } } }
    }

    fun refreshMonitoringStatus() {
        mutableMonitoring.value = monitoringStatusStore.snapshot()
    }

    fun consumeCompletedDiscoveryNavigation() {
        mutableCompletedDiscoverySession.value = null
    }

    suspend fun discoveryResults(sessionId: Long): DiscoveryResults? = withContext(Dispatchers.IO) {
        val session = dao.session(sessionId) ?: return@withContext null
        DiscoveryResultsAssembler.build(
            session = session,
            observations = dao.discoveryObservations(sessionId),
            changes = dao.assetChangesForSession(sessionId),
            assets = dao.assetListForSite(session.siteId),
            unresolvedFindings = dao.findingListForSite(session.siteId),
            mdnsAdvertisements = dao.mdnsForSession(sessionId)
        )
    }

    fun setScheduledMonitoringEnabled(enabled: Boolean) {
        if (enabled) {
            monitoringSiteBinding.bind(activeSiteId)
            monitoringStatusStore.setMode(MonitoringMode.SCHEDULED)
            monitoringStatusStore.setEngineState(MonitoringStatusReducer.enabled())
            getApplication<Application>().stopService(DedicatedMonitoringService.stopIntent(getApplication()))
            MonitoringWorker.schedule(getApplication())
        } else {
            monitoringSiteBinding.clear()
            monitoringStatusStore.setMode(MonitoringMode.NONE)
            monitoringStatusStore.setEngineState(MonitoringStatusReducer.disabled())
            MonitoringWorker.cancel(getApplication())
        }
        refreshMonitoringStatus()
    }

    fun setDedicatedMonitoringEnabled(enabled: Boolean) {
        if (enabled) {
            monitoringSiteBinding.bind(activeSiteId)
            MonitoringWorker.cancel(getApplication())
            ContextCompat.startForegroundService(
                getApplication(),
                DedicatedMonitoringService.startIntent(getApplication(), dedicatedInterval())
            )
        } else {
            monitoringSiteBinding.clear()
            getApplication<Application>().startService(DedicatedMonitoringService.stopIntent(getApplication()))
        }
        refreshMonitoringStatus()
    }

    fun dedicatedInterval(): Long =
        prefs.getLong("dedicated_interval_minutes", DedicatedMonitoringService.DEFAULT_INTERVAL_MINUTES)

    fun committedConnectivityDescription(): String? {
        val committed = ConnectivityEventRecorder.readCommitted(prefs) ?: return null
        return if (!committed.connected) "No network on this device"
        else committed.transport.name.lowercase() + (if (committed.internetValidated) " · internet validated" else " · internet not validated")
    }

    fun localNetworkContext() = networkContextProvider.current()

    fun setDedicatedIntervalMinutes(minutes: Long) {
        val bounded = minutes.coerceIn(
            DedicatedMonitoringService.MIN_INTERVAL_MINUTES,
            DedicatedMonitoringService.MAX_INTERVAL_MINUTES
        )
        prefs.edit().putLong("dedicated_interval_minutes", bounded).apply()
        if (monitoringStatusStore.mode == MonitoringMode.DEDICATED) {
            getApplication<Application>().startService(DedicatedMonitoringService.stopIntent(getApplication()))
            ContextCompat.startForegroundService(
                getApplication(),
                DedicatedMonitoringService.startIntent(getApplication(), bounded)
            )
        }
        refreshMonitoringStatus()
    }

    fun saveImportedInventory(preview: ai.cyberguard.mobile.security.InventoryImportPreview) = viewModelScope.launch(Dispatchers.IO) {
        if (preview.accepted.isEmpty()) { mutable.update { it.copy(error = "No valid provider inventory rows to save.") }; return@launch }
        val batchId = java.util.UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val rows = preview.accepted.map { row ->
            ImportedInventoryEntity(batchId = batchId, provider = row.sourceProvider, sourceRow = row.rowNumber, ipAddress = row.ipAddress, declaredName = row.declaredName, declaredMac = row.declaredMac, declaredStatus = row.declaredStatus, importedAt = now)
        }
        dao.addImportedInventoryWithAudit(rows, AuditEventFactory.inventoryImported(batchId, preview.provider, rows.size, now))
        mutable.update { it.copy(lastScan = "Saved " + rows.size + " provider-declared inventory row(s) as separate imported evidence.", error = null) }
    }

    fun saveBusinessName(name: String) {
        prefs.edit().putString("business_name", name.trim().ifBlank { "Local business" }).apply()
        mutable.update { it.copy(businessName = prefs.getString("business_name", "Local business") ?: "Local business") }
    }

    fun saveOperatorRole(role: String) {
        prefs.edit().putString("operator_role", role).apply()
        mutable.update { it.copy(operatorRole = role) }
    }

    fun acknowledgeCapabilityLimits() {
        prefs.edit().putBoolean("capability_limits_acknowledged", true).apply()
        mutable.update { it.copy(hasAcknowledgedCapabilities = true) }
    }

    fun startDiscovery(scope: String) {
        if (ai.cyberguard.mobile.security.CapabilityLimitsAcknowledgement.isRequired(mutable.value.hasAcknowledgedCapabilities)) {
            mutable.update { it.copy(error = "Acknowledge CyberGuard's limits before starting a network check.") }
            return
        }
        if (!NetworkScopeValidator.isApprovedScope(scope)) {
            mutable.update { it.copy(error = "Enter an authorised private IPv4 subnet from /16 to /30.") }; return
        }
        val businessName = mutable.value.businessName
        var assessmentId: Long? = null
        mutable.update { it.copy(approvedScope = scope, scanning = true, error = null) }
        viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val approvedAt = System.currentTimeMillis()
                    assessmentId = dao.createAssessmentSessionWithAudit(
                        AssessmentSessionEntity(businessName = businessName, scope = scope, approvedAt = approvedAt),
                        AuditEventFactory.scopeApproved(scope, now = approvedAt)
                    )
                    prefs.edit().putString("approved_scope", scope).apply()
                    val discovery = NetworkDiscovery(dao, siteId = activeSiteId).scan(scope)
                    dao.completeAssessmentSession(assessmentId, discovery.sessionId, System.currentTimeMillis(), "DISCOVERY_COMPLETED")
                    discovery
                }
                AlertPipeline.processCompletedScan(getApplication(), dao, result.sessionId)
                // Time-bounded mDNS enrichment: self-reported advertisements only; failures never fail the scan.
                val advertisements = runCatching { mdnsDiscovery.discover() }.getOrDefault(emptyList())
                mutableMdns.value = advertisements
                dao.addMdnsAdvertisements(advertisements.map { ad ->
                    MdnsAdvertisementEntity(
                        discoverySessionId = result.sessionId, name = ad.name.take(128),
                        serviceType = ad.serviceType.take(64), host = ad.host?.take(64),
                        port = ad.port, observedAt = ad.observedAt
                    )
                })
                advertisements.forEach { ad ->
                    val ip = ad.host ?: return@forEach
                    val asset = dao.asset(ip) ?: return@forEach
                    if (asset.hostname.isNullOrBlank()) {
                        dao.saveAsset(asset.copy(hostname = ai.cyberguard.mobile.monitoring.MdnsResultProcessor.advertisedNameToHostname(ad.name)))
                    }
                }
                val needNaming = dao.assetList().count { !it.trusted }
                mutable.update { it.copy(scanning = false, lastScan = ai.cyberguard.mobile.security.PlainEnglishPresenter.scanCompletionLine(result.checked, result.reachable, result.newAssets, needNaming)) }
                mutableCompletedDiscoverySession.value = result.sessionId
            } catch (e: Exception) {
                assessmentId?.let { id ->
                    withContext(Dispatchers.IO) {
                        dao.completeAssessmentSession(id, null, System.currentTimeMillis(), "DISCOVERY_FAILED")
                    }
                }
                mutable.update { it.copy(scanning = false, error = "Discovery failed: ${e.message}") }
            }
        }
    }

    fun openAnalyst(incidentId: Long? = null) = viewModelScope.launch(Dispatchers.IO) {
        if (activeAnalystSession.value != null && incidentId == activeAnalystIncident.value) return@launch
        val now = System.currentTimeMillis()
        activeAnalystIncident.value = incidentId
        activeAnalystSession.value = dao.createAnalystSession(AnalystSessionEntity(incidentId = incidentId, title = if (incidentId == null) "Security Investigation" else "Incident investigation", createdAt = now, updatedAt = now))
    }

    fun askAnalyst(question: String) = viewModelScope.launch(Dispatchers.IO) {
        if (question.isBlank()) return@launch

        if (activeAnalystSession.value == null) {
            val now = System.currentTimeMillis()
            activeAnalystSession.value = dao.createAnalystSession(
                AnalystSessionEntity(title = "Security Investigation", createdAt = now, updatedAt = now)
            )
        }
        val sessionId = activeAnalystSession.value ?: return@launch
        val requestId = analystRequestCoordinator.tryStart(sessionId, "deterministic")
        if (requestId == null) {
            mutable.update { current -> current.copy(error = "An investigation request is already in progress.") }
            return@launch
        }

        val admittedRequest = analystRequest.value
        try {
            dao.addAnalystMessage(
                AnalystMessageEntity(
                    sessionId = sessionId,
                    role = "user",
                    content = question.trim(),
                    createdAt = admittedRequest.startedAt
                )
            )
            val context = analystRepository.context(activeAnalystIncident.value)
            check(analystRequestCoordinator.transition(requestId, AnalystExecutionStage.GENERATING))
            val response = BoundedResponseValidator.validate(
                DeterministicAnalyst().answer(question, context), context
            )
            check(analystRequestCoordinator.transition(requestId, AnalystExecutionStage.PERSISTING))
            dao.addAnalystMessage(
                AnalystMessageEntity(
                    sessionId = sessionId,
                    role = "analyst",
                    content = response.answer + "\n\nConfidence: " + response.confidence +
                        "\nLimitations: " + response.limitations,
                    evidenceIds = response.evidence.joinToString(",") {
                        it.sourceType + ":" + it.recordId
                    },
                    createdAt = System.currentTimeMillis(),
                    origin = AnalystResponseOrigin.DETERMINISTIC
                )
            )
            dao.touchAnalystSession(sessionId, System.currentTimeMillis())
            check(analystRequestCoordinator.recordResponseOrigin(requestId, AnalystResponseOrigin.DETERMINISTIC))
            analystRequestCoordinator.finish(requestId, AnalystExecutionStage.COMPLETED)
        } catch (cancelled: CancellationException) {
            analystRequestCoordinator.finish(
                requestId,
                AnalystExecutionStage.CANCELLED,
                error = "cancelled"
            )
            throw cancelled
        } catch (error: Throwable) {
            analystRequestCoordinator.finish(
                requestId,
                AnalystExecutionStage.FAILED,
                error = error.message ?: error.javaClass.simpleName
            )
        }
    }

    fun selectAnalystSession(session: AnalystSessionEntity) {
        activeAnalystSession.value = session.id
        activeAnalystIncident.value = session.incidentId
    }

    fun newAnalystConversation() = viewModelScope.launch(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        activeAnalystIncident.value = null
        activeAnalystSession.value = dao.createAnalystSession(AnalystSessionEntity(title = "Security Investigation", createdAt = now, updatedAt = now))
    }

    fun renameActiveAnalystConversation(title: String) = viewModelScope.launch(Dispatchers.IO) {
        activeAnalystSession.value?.let { dao.renameAnalystSession(it, title.trim().ifBlank { "Security Investigation" }, System.currentTimeMillis()) }
    }

    fun clearActiveAnalystConversation() = viewModelScope.launch(Dispatchers.IO) {
        activeAnalystSession.value?.let { dao.deleteAnalystMessages(it) }
    }

    fun deleteActiveAnalystConversation() = viewModelScope.launch(Dispatchers.IO) {
        val id = activeAnalystSession.value ?: return@launch
        dao.deleteAnalystMessages(id)
        dao.deleteAnalystSession(id)
        activeAnalystSession.value = null
        activeAnalystIncident.value = null
    }

    fun setTrusted(asset: AssetEntity, trusted: Boolean, rationale: String) = viewModelScope.launch(Dispatchers.IO) {
        val cleanRationale = rationale.trim().take(500)
        if (cleanRationale.isEmpty()) {
            mutable.update { it.copy(error = "Explain the ownership/trust decision before saving it.") }
            return@launch
        }
        val audit = AuditEventFactory.operator(
            category = AuditEventCategory.DEVICE_TRUST_CHANGED,
            action = if (trusted) "Marked endpoint trusted" else "Marked endpoint unrecognised",
            target = "asset:" + asset.id,
            previous = asset.trusted.toString(),
            current = trusted.toString() + "; rationale=" + cleanRationale
        ).copy(assetId = asset.id, evidenceReference = "asset:" + asset.id)
        dao.labelAssetWithAudit(asset.id, trusted, asset.userName, audit)
    }

    /** Operator names a device and marks it as theirs; audited atomically with the label change. */
    fun nameAsset(asset: AssetEntity, name: String) = viewModelScope.launch(Dispatchers.IO) {
        val clean = name.trim().take(64)
        if (clean.isEmpty()) return@launch
        val audit = AuditEventFactory.operator(
            category = AuditEventCategory.DEVICE_RENAMED,
            action = "Named device and marked as the operator's",
            target = "asset:" + asset.id,
            previous = asset.userName ?: asset.hostname ?: asset.ipAddress,
            current = clean
        ).copy(assetId = asset.id, evidenceReference = "asset:" + asset.id)
        dao.labelAssetWithAudit(asset.id, true, clean, audit)
    }

    fun setFindingResolved(finding: FindingEntity, resolved: Boolean, rationale: String) = viewModelScope.launch(Dispatchers.IO) {
        val note = rationale.trim().take(500)
        if (note.isEmpty()) { mutable.update { it.copy(error = "Explain the finding decision before saving it.") }; return@launch }
        val audit = AuditEventFactory.operator(AuditEventCategory.FINDING_STATUS_CHANGED, if (resolved) "Resolved finding" else "Reopened finding", "finding:" + finding.id, previous = finding.resolved.toString(), current = resolved.toString() + "; rationale=" + note)
        dao.updateFindingResolvedWithAudit(finding.id, resolved, audit)
    }

    fun acknowledgeAssetChange(changeId: Long, rationale: String) = viewModelScope.launch(Dispatchers.IO) {
        val note = rationale.trim().take(500)
        if (note.isEmpty()) { mutable.update { it.copy(error = "Explain the change acknowledgement before saving it.") }; return@launch }
        val audit = AuditEventFactory.operator(AuditEventCategory.ASSET_CHANGE_ACKNOWLEDGED, "Acknowledged asset change", "asset_change:" + changeId, current = "rationale=" + note)
        dao.acknowledgeAssetChangeWithAudit(changeId, audit)
    }

    fun acknowledgeSmartAlert(alertId: Long) = viewModelScope.launch(Dispatchers.IO) {
        val audit = AuditEventFactory.operator(
            category = AuditEventCategory.ALERT_ACKNOWLEDGED,
            action = "Acknowledged security alert",
            target = "smart_alert:" + alertId
        ).copy(evidenceReference = "smart_alert:" + alertId)
        dao.acknowledgeSmartAlertWithAudit(alertId, audit)
    }

    fun refreshPosture() = viewModelScope.launch(Dispatchers.IO) {
        val assessment = SecurityPostureEvaluator.evaluate(
            PostureInput(
                now = System.currentTimeMillis(), approvedScope = prefs.getString("approved_scope", "") ?: "",
                assets = dao.assetListForSite(activeSiteId), sessions = dao.sessionListForSite(activeSiteId), changes = dao.assetChangeListForSite(activeSiteId),
                findings = dao.findingListForSite(activeSiteId), incidents = emptyList(), telemetry = dao.telemetrySourceNow(),
                attestations = dao.attestations()
            )
        )
        mutablePosture.value = assessment
        dao.addPostureSnapshot(
            SecurityPostureSnapshotEntity(
                siteId = activeSiteId,
                assessedAt = assessment.assessedAt, policyVersion = assessment.policyVersion,
                assessedScore = assessment.assessedScore, coveragePercent = assessment.coveragePercent,
                passCount = assessment.controls.count { it.status == ai.cyberguard.mobile.security.PostureStatus.PASS },
                attentionCount = assessment.attentionCount, unknownCount = assessment.unknownCount,
                staleCount = assessment.staleCount,
                categorySummary = assessment.controls.groupBy { it.category }.entries.joinToString(";") {
                    it.key.name + ":" + it.value.count { control -> control.status == ai.cyberguard.mobile.security.PostureStatus.PASS }
                }
            )
        )
    }

    fun savePostureAttestation(controlId: String, answer: AttestationAnswer, note: String, expiresAt: Long?) =
        viewModelScope.launch(Dispatchers.IO) {
            val now = System.currentTimeMillis()
            dao.saveAttestation(SecurityControlAttestationEntity(controlId, answer, now, expiresAt, note.take(500), now))
            refreshPosture()
        }

    fun compareRoboShadowCurrentIps(ipList: String) = viewModelScope.launch(Dispatchers.IO) {
        val latest = dao.sessionListForSite(activeSiteId).firstOrNull {
            it.status == DiscoveryStatus.COMPLETED && it.observationsComplete
        }
        mutableScannerComparison.value = if (latest == null) {
            ScannerComparison(false, explanation = "No completed CyberGuard session with full recorded coverage is available for comparison.")
        } else {
            DiscoveryCoverageDiagnostics.compareWithRoboShadow(
                DiscoveryCoverageDiagnostics.report(latest, dao.discoveryObservations(latest.id)),
                DiscoveryCoverageDiagnostics.parseRoboShadowIpList(ipList)
            )
        }
    }

    fun updateIncidentStatus(incident: IncidentEntity, status: IncidentStatus, note: String = "") = viewModelScope.launch(Dispatchers.IO) {
        // The DAO reads the current row transactionally; this UI object may be stale.
        val now = System.currentTimeMillis()
        val audit = AuditEventFactory.operator(
            category = AuditEventCategory.INCIDENT_STATUS_CHANGED,
            action = "Changed incident status",
            target = "incident:" + incident.id,
            now = now
        )
        dao.updateIncidentWithAudit(incident.id, status, note, now, audit)
    }

    fun importEvents(uri: Uri) = viewModelScope.launch {
        var imported = 0
        var rejected = 0
        try {
            withContext(Dispatchers.IO) {
                getApplication<Application>().contentResolver.openInputStream(uri)?.bufferedReader()?.useLines { lines ->
                    lines.forEach { line ->
                        val event = EventParser.parse(line)
                        if (event == null) { if (line.isNotBlank()) rejected++; return@forEach }
                        val storedEvent = SecurityEventEntity(
                            siteId = activeSiteId,
                            dedupeKey = event.dedupeKey, sourceTimestamp = event.timestamp, signatureId = event.signatureId,
                            signature = event.signature, severity = event.severity, sourceIp = event.sourceIp,
                            destinationIp = event.destinationIp, sensor = event.sensor, rawReference = event.rawReference,
                            eventType = event.eventType, sourcePort = event.sourcePort, destinationPort = event.destinationPort,
                            protocol = event.protocol, originalPriority = event.originalPriority
                        )
                        val importedAt = System.currentTimeMillis()
                        val inserted = dao.addAcceptedIdsEventWithAudit(
                            event = storedEvent,
                            finding = FindingEntity(
                                siteId = activeSiteId,
                                type = FindingType.SECURITY_ALERT,
                                severity = event.severity,
                                title = event.signature,
                                detail = "Imported IDS alert from " + event.sourceIp + " to " + event.destinationIp + "; verify in the source sensor.",
                                assetIp = event.destinationIp,
                                evidence = event.dedupeKey,
                                createdAt = importedAt
                            ),
                            audit = AuditEventFactory.idsImported(storedEvent, importedAt)
                        )
                        if (inserted != -1L) {
                            val key = IncidentCorrelator.correlationKey(event)
                            val related = dao.relatedEvents(activeSiteId, event.signatureId, event.sourceIp, event.destinationIp)
                            val existing = dao.activeIncident(activeSiteId, key)
                            val incident = IncidentCorrelator.fromEvents(related, existing)
                            val incidentId = dao.saveIncident(incident)
                            if (existing == null) dao.addIncidentHistory(IncidentHistoryEntity(incidentId = incidentId, siteId = activeSiteId, fromStatus = null, toStatus = IncidentStatus.NEW, note = "Created from correlated Suricata observations", changedAt = System.currentTimeMillis()))
                            imported++
                        }
                    }
                } ?: error("Could not open selected file")
            }
            withContext(Dispatchers.IO) {
                AlertPipeline.processImportedFindings(getApplication(), dao, dao.findingListForSite(activeSiteId), activeSiteId)
            }
            mutable.update { it.copy(lastScan = "Imported $imported IDS alert(s); $rejected malformed or unsupported lines.", error = null) }
        } catch (e: Exception) { mutable.update { it.copy(error = "Import failed: ${e.message}") } }
    }

    suspend fun csvExportForOperatorSharing(): String = withContext(Dispatchers.IO) {
        val assessment = dao.assessmentSessionListForSite(activeSiteId, 1).firstOrNull()
        val export = ai.cyberguard.mobile.security.StructuredExportBuilder.csv(assessment, dao.assetListForSite(activeSiteId), dao.findingListForSite(activeSiteId), dao.importedInventoryListForSite(activeSiteId))
        dao.requireAuditInserted(AuditEventFactory.structuredExportPreparedForSharing(assessment, format = "CSV"))
        export
    }

    suspend fun structuredExportForOperatorSharing(): String = withContext(Dispatchers.IO) {
        val assessment = dao.assessmentSessionListForSite(activeSiteId, 1).firstOrNull()
        val export = ai.cyberguard.mobile.security.StructuredExportBuilder.jsonl(assessment, dao.assetListForSite(activeSiteId), dao.findingListForSite(activeSiteId), dao.importedInventoryListForSite(activeSiteId))
        dao.requireAuditInserted(AuditEventFactory.structuredExportPreparedForSharing(assessment))
        export
    }

    suspend fun reportForOperatorSharing(): String = withContext(Dispatchers.IO) {
        val assessment = dao.assessmentSessionListForSite(activeSiteId, 1).firstOrNull()
        val discovery = assessment?.discoverySessionId?.let { sessionId -> dao.session(sessionId) }
        val report = ReportBuilder.build(
            businessName = uiState.value.businessName,
            assets = dao.assetListForSite(activeSiteId),
            findings = dao.findingListForSite(activeSiteId),
            incidents = emptyList(),
            posture = mutablePosture.value,
            assessment = assessment,
            operatorRole = uiState.value.operatorRole,
            discovery = discovery,
            importedInventory = dao.importedInventoryListForSite(activeSiteId)
        )
        dao.requireAuditInserted(AuditEventFactory.reportPreparedForSharing(assessment))
        report
    }
}