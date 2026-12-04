package ai.cyberguard.mobile.ui.navigation

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavHostController
import androidx.navigation.compose.*
import ai.cyberguard.mobile.data.*
import ai.cyberguard.mobile.ui.components.*
import ai.cyberguard.mobile.security.analyst.EvidenceReference
import ai.cyberguard.mobile.security.DiscoveryResults
import ai.cyberguard.mobile.security.EndpointResult
import ai.cyberguard.mobile.security.OwnershipReviewState
import ai.cyberguard.mobile.security.SecurityAttentionState
import ai.cyberguard.mobile.security.PostureStatus
import ai.cyberguard.mobile.security.analyst.EvidenceType
import ai.cyberguard.mobile.ui.theme.*
import ai.cyberguard.mobile.monitoring.AlertEvidenceNavigation
import ai.cyberguard.mobile.monitoring.NotificationSettings
import ai.cyberguard.mobile.ui.viewmodel.CyberGuardViewModel
import kotlinx.coroutines.launch

private data class Destination(val route: String, val label: String, val icon: androidx.compose.ui.graphics.vector.ImageVector)
private fun formatMinutes(minutes: Int): String =
    (minutes / 60).toString().padStart(2, '0') + ":" + (minutes % 60).toString().padStart(2, '0')
private val destinations = listOf(
    Destination("dashboard", "Home", Icons.Default.Home),
    Destination("devices", "Assets", Icons.Default.Devices),
    Destination("discovery", "Scan", Icons.Default.Radar),
    Destination("incidents", "Alerts", Icons.Default.Warning),
    Destination("reports", "Reports", Icons.Default.Assessment)
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun CyberGuardApp(
    viewModel: CyberGuardViewModel,
    importLogs: () -> Unit,
    shareReport: (String) -> Unit,
    shareStructuredExport: (String) -> Unit,
    shareCsvExport: (String) -> Unit,
    shareFeedback: (String) -> Unit,
    openSmartAlertId: Long?,
    openSmartAlertNonce: Int,
    requestNotificationPermission: () -> Unit
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    LaunchedEffect(state.error) { state.error?.let { scope.launch { snackbar.showSnackbar(it) } } }
    LaunchedEffect(openSmartAlertId, openSmartAlertNonce) {
        openSmartAlertId?.let { alertId -> nav.navigate("smart_alert/" + alertId) { launchSingleTop = true } }
    }
    Scaffold(
        topBar = { CenterAlignedTopAppBar(title = { Text("CYBERGUARD AI", fontWeight = FontWeight.Bold, color = Cyan) }, actions = { IconButton(onClick = { viewModel.openAnalyst(); nav.navigate("analyst") }) { Icon(Icons.Default.Chat, "Security Investigation") }; IconButton(onClick = { nav.navigate("settings") { launchSingleTop = true } }) { Icon(Icons.Default.Settings, "Settings") } }) },
        bottomBar = { NavigationBar(containerColor = Surface) { destinations.forEach { item ->
            val selected = nav.currentBackStackEntryAsState().value?.destination?.route == item.route
            NavigationBarItem(selected = selected, alwaysShowLabel = false, onClick = { nav.navigate(item.route) { launchSingleTop = true; popUpTo("dashboard") { saveState = true }; restoreState = true } }, icon = { Icon(item.icon, item.label, modifier = Modifier.size(CyberGuardSpacing.icon)) }, label = { Text(item.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) })
        } } },
        snackbarHost = { SnackbarHost(snackbar) }
    ) { padding ->
        NavHost(navController = nav, startDestination = "dashboard", modifier = Modifier.padding(padding)) {
            composable("dashboard") { val monitoring by viewModel.monitoring.collectAsStateWithLifecycle(); val online by viewModel.currentlyObservedIps.collectAsStateWithLifecycle(); val sites by viewModel.siteProfiles.collectAsStateWithLifecycle(); val activeSiteId by viewModel.activeSiteId.collectAsStateWithLifecycle(); LaunchedEffect(Unit) { viewModel.refreshMonitoringStatus() }; DashboardScreen(state, nav, importLogs, sites.firstOrNull { it.id == activeSiteId }?.displayName, monitoring.lastConnectivityEvent, if (monitoring.enabled) monitoring.engineState.name.lowercase().replace('_', ' ') + " (" + monitoring.mode.name.lowercase() + ")" else null, online.size, onShare = { scope.launch { shareReport(viewModel.reportForOperatorSharing()) } }) }
            composable("devices") { val online by viewModel.currentlyObservedIps.collectAsStateWithLifecycle(); DevicesScreen(state, nav, online) }
            composable("inventory_import") { InventoryImportPreviewScreen(viewModel, nav) }
            composable("imported_inventory") { ImportedInventoryScreen(viewModel, nav) }
            composable("asset_changes") { AssetChangesScreen(viewModel, nav) }
            composable("posture") { PostureScreen(viewModel, nav) }
            composable("smart_alerts") { SmartAlertsScreen(viewModel, nav) }
            composable("smart_alert/{id}") { entry -> SmartAlertDetailScreen(viewModel, entry.arguments?.getString("id")?.toLongOrNull(), nav) }
            composable("asset_change/{id}") { entry -> AssetChangeDetailScreen(viewModel, entry.arguments?.getString("id")?.toLongOrNull(), nav) }
            composable("audit") { AuditScreen(viewModel, nav) }
            composable("discovery") { DiscoveryScreen(state, viewModel, nav) }
            composable("discovery_results/{id}") { entry -> DiscoveryResultsScreen(viewModel, entry.arguments?.getString("id")?.toLongOrNull(), nav) }
            composable("incidents") { IncidentsScreen(state, nav, viewModel) }
            composable("reports") { ReportsScreen(state, onShare = { scope.launch { shareReport(viewModel.reportForOperatorSharing()) } }, onShareStructured = { scope.launch { shareStructuredExport(viewModel.structuredExportForOperatorSharing()) } }, onShareCsv = { scope.launch { shareCsvExport(viewModel.csvExportForOperatorSharing()) } }, onHistory = { nav.navigate("export_history") }) }
            composable("export_history") { ExportHistoryScreen(viewModel, nav) }
            composable("settings") { SettingsScreen(state, viewModel, requestNotificationPermission, onFeedback = { nav.navigate("feedback") }) }
            composable("feedback") { FeedbackScreen(state, nav, shareFeedback) }
            composable("analyst") { AnalystScreen(viewModel, nav) }
            composable("name_devices") { GuidedNamingScreen(state, viewModel, nav) }
            composable("network_map") { NetworkMapScreen(viewModel, nav) }
            composable("device/{id}") { entry -> DeviceDetail(state.assets.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, viewModel, nav) }
            composable("finding/{id}") { entry -> IncidentDetail(state.findings.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, viewModel, nav) }
            composable("incident_record/{id}") { entry -> CorrelatedIncidentDetail(state.incidents.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, nav) }
            composable("session/{id}") { entry -> DiscoverySessionDetail(state.sessions.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, nav) }
        }
    }
}

@Composable private fun DashboardScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, nav: NavHostController, importLogs: () -> Unit, siteName: String?, connectivity: String?, engine: String?, onlineCount: Int, onShare: () -> Unit) {
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { Text("BUSINESS SECURITY", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { Text(siteName ?: state.businessName, style = MaterialTheme.typography.headlineSmall) }
        item { Text("A clear view of this site's approved checks and items that need review.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        item { MonitoringStatusCard(state.scanning, state.lastScan, connectivity, engine) }
        item {
            PrimaryActionCard(
                title = when {
                    state.scanning -> "Your network check is running"
                    !state.hasAcknowledgedCapabilities -> "Before your first network check"
                    else -> "Check this business network"
                },
                detail = when {
                    state.scanning -> "CyberGuard is completing the approved check. You can review results when it finishes."
                    !state.hasAcknowledgedCapabilities -> "Understand what CyberGuard can and cannot observe before you approve any private network range."
                    else -> "Review the approved private network range before CyberGuard checks it. Nothing runs until you authorise it."
                },
                buttonLabel = when {
                    state.scanning -> "View check status"
                    !state.hasAcknowledgedCapabilities -> "Review how checks work"
                    else -> "Review and start check"
                },
                onClick = { nav.navigate("discovery") }
            )
        }
        item { SectionHeader("At a glance") }
        item { Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            CyberGuardMetricCard("Answered latest check", onlineCount.toString(), Cyan, Modifier.weight(1f)) { nav.navigate("devices") }
            CyberGuardMetricCard("Devices to review", state.findings.count { it.type == FindingType.NEW_DEVICE }.toString(), Amber, Modifier.weight(1f)) { nav.navigate("incidents") }
        } }
        item { Text(state.assets.size.toString() + " recorded asset(s) retained in the local inventory for record-keeping; the count above shows only endpoints that responded in the latest completed check.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            CyberGuardMetricCard("Open findings", state.findings.size.toString(), Critical, Modifier.weight(1f)) { nav.navigate("incidents") }
            CyberGuardMetricCard("IDS alerts", state.events.size.toString(), Purple, Modifier.weight(1f)) { nav.navigate("incidents") }
        } }
        item { SecurityTrendChart(state.findings) }
        item { QuickActionCard("Security alerts", "Review evidence-backed network changes and sensor alerts.", { nav.navigate("smart_alerts") }) }
        item { QuickActionCard("Security audit", "View recorded discovery and operator actions.", { nav.navigate("audit") }) }
        item { QuickActionCard("Security posture", "Run an evidence-based posture assessment.", { nav.navigate("posture") }) }
        item { QuickActionCard("Network map", "Logical view of this device and recorded endpoints — not a measured topology.", { nav.navigate("network_map") }) }
        item { SectionHeader("Quick actions") }
        item { QuickActionCard("Start authorised discovery", "Review the approved private subnet before probing.", { nav.navigate("discovery") }) }
        item { QuickActionCard("Import Suricata EVE JSONL", "Select an authorised local sensor export.", importLogs) }
        item { QuickActionCard("Preview router/AP inventory CSV", "Validate provider-declared inventory before it can affect any local record.", { nav.navigate("inventory_import") }) }
        item { QuickActionCard("Generate security report", "Create a local report and share through Android.", onShare) }
        item { SectionHeader("Recent findings", "View all") { nav.navigate("incidents") } }
        item { ActivityTimeline(state.findings) { nav.navigate("finding/" + it.id) } }
        item { NetworkCoverageCard() }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable private fun NetworkMapScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val map by viewModel.networkMap.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("BUSINESS NETWORK VIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Recorded devices on this network") }
        item { Text("Use this view to recognise devices CyberGuard has recorded. It is not a measured network map, a complete inventory, or proof of how devices are connected.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
            Text("This phone's connection", style = MaterialTheme.typography.titleSmall)
            Text("Network address: " + (map.handsetIp ?: "not connected to Wi-Fi"), color = Cyan, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall)
            map.ssid?.let { Text("Wi-Fi name: " + it, color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            Text("Reported gateway: " + (map.gateway ?: "unknown"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Text("Latest approved check range: " + (map.latestScope ?: "no completed check yet"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        } } }
        item { Text(map.explanation, color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (map.nodes.isEmpty()) item { EmptyState("No recorded devices yet", "Run an authorised check to add observed devices to this view.") }
        else item { FlowRow(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            map.nodes.forEach { node ->
                ElevatedCard(Modifier.clickable(enabled = node.assetId != null) { nav.navigate("device/" + node.assetId) }.testTag("map_node_" + node.ipAddress)) {
                    Column(Modifier.padding(CyberGuardSpacing.sm), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                        Text(node.label, style = MaterialTheme.typography.titleSmall)
                        Text(node.ipAddress, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                        Text(
                            if (node.observedInLatestCheck) "Answered the latest check" else "Did not answer the latest check",
                            color = if (node.observedInLatestCheck) Cyan else SecondaryText,
                            style = MaterialTheme.typography.labelSmall
                        )
                        if (node.trusted) Text("Marked as yours", color = Amber, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        } }
    }
}

@Composable private fun DevicesScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, nav: NavHostController, onlineIps: Set<String>) {
    var filter by rememberSaveable { mutableStateOf("All") }
    val choices = listOf("All", ai.cyberguard.mobile.security.AssetInventoryFilter.ONLINE, "Trusted", "Review", "Recent", "Not observed")
    val filtered = ai.cyberguard.mobile.security.AssetInventoryFilter.apply(filter, state.assets, onlineIps)
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { Text("BUSINESS DEVICES", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Devices to recognise and review") }
        item { Text("A device appears here only when CyberGuard has recorded an observation. “Answered latest check” means it responded during the most recent approved check, not that it is proven safe or present all the time.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedButton(onClick = { nav.navigate("asset_changes") }, modifier = Modifier.fillMaxWidth()) { Text("Review changes since the last check") } }
        if (state.assets.any { !it.trusted }) {
            item { OutlinedButton(onClick = { nav.navigate("name_devices") }, modifier = Modifier.fillMaxWidth().testTag("name_devices_entry")) { Text("Name your devices (" + state.assets.count { !it.trusted } + " to name)") } }
        }
        item { ScrollableTabRow(selectedTabIndex = choices.indexOf(filter)) { choices.forEachIndexed { index, title -> Tab(selected = filter == title, onClick = { filter = title }, text = { Text(title) }) } } }
        if (filtered.isEmpty()) item { EmptyState("No matching assets", "Assets appear after an approved discovery run.") }
        else items(filtered, key = { it.id }) { DeviceStatusCard(it) { nav.navigate("device/" + it.id) } }
    }
}

@Composable private fun AuditScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val events by viewModel.auditTimeline.collectAsStateWithLifecycle()
    val filter by viewModel.auditFilter.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("TECHNICAL EVIDENCE", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Security audit record") }
        item { Text("For an IT consultant or auditor: this append-only local record shows supported observations and operator actions. Business decisions should use the plain-language report alongside this evidence.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { Text("Local database integrity can show ordering and later changes; it is not proof against full device compromise.", color = SecondaryText, style = MaterialTheme.typography.labelSmall) }
        item { OutlinedTextField(
            value = filter.query,
            onValueChange = { viewModel.setAuditQuery(it) },
            label = { Text("Search technical record or evidence reference") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("audit_search")
        ) }
        item { var expanded by remember { mutableStateOf(false) }
            Box {
                OutlinedButton(onClick = { expanded = true }, modifier = Modifier.testTag("audit_category_filter")) {
                    Text(filter.category?.name?.replace('_', ' ') ?: "All categories")
                }
                DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                    DropdownMenuItem(text = { Text("All categories") }, onClick = { viewModel.setAuditCategory(null); expanded = false })
                    AuditEventCategory.entries.forEach { category ->
                        DropdownMenuItem(text = { Text(category.name.replace('_', ' ')) }, onClick = { viewModel.setAuditCategory(category); expanded = false })
                    }
                }
            }
        }
        if (events.isEmpty()) item { EmptyState("No matching audit events", "New discovery completions and supported operator actions are recorded here; adjust the search or category filter.") }
        else items(events, key = { it.id }) { event ->
            ElevatedCard(Modifier.fillMaxWidth().testTag("audit_event_" + event.id)) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(event.category.name.replace('_', ' '), style = MaterialTheme.typography.titleSmall)
                    Text(event.summary, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(event.evidenceReference ?: event.sourceRecordId ?: "No source reference", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                }
            }
        }
        if (ai.cyberguard.mobile.security.AuditQueryPolicy.canLoadMore(events.size, filter.pages)) {
            item { OutlinedButton(onClick = { viewModel.loadMoreAuditEvents() }, modifier = Modifier.fillMaxWidth().testTag("audit_load_more")) { Text("Load older events") } }
        }
    }
}

@Composable private fun SmartAlertsScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val alerts by viewModel.smartAlerts.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("SECURITY REVIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Items that need attention") }
        item { Text("These are recorded observations that may need a business or IT decision. They do not by themselves prove a device is unsafe or that a compromise occurred.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (alerts.isEmpty()) item { EmptyState("No security alerts", "No evidence-backed alert decisions are stored locally.") }
        else items(alerts, key = { it.id }) { alert ->
            ElevatedCard(Modifier.fillMaxWidth().testTag("smart_alert_" + alert.id).clickable { nav.navigate("smart_alert/" + alert.id) }) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(alert.title, style = MaterialTheme.typography.titleSmall)
                    Text("Priority: " + alert.severity.name.lowercase().replaceFirstChar { it.titlecase() }, color = if (alert.severity == SmartAlertSeverity.HIGH) Critical else Amber, style = MaterialTheme.typography.labelMedium)
                    Text(alert.detail, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text("Technical evidence: " + alert.evidenceReference, color = SecondaryText, fontFamily = TechnicalFont, style = MaterialTheme.typography.labelSmall)
                    if (!alert.acknowledged) OutlinedButton(onClick = { viewModel.acknowledgeSmartAlert(alert.id) }) { Text("Mark as reviewed") }
                }
            }
        }
    }
}

@Composable private fun SmartAlertDetailScreen(viewModel: CyberGuardViewModel, alertId: Long?, nav: NavHostController) {
    val alerts by viewModel.smartAlerts.collectAsStateWithLifecycle()
    val alert = alerts.firstOrNull { it.id == alertId }
    if (alert == null) {
        EmptyState("Alert unavailable", "The alert may not be available in the local inbox.")
        return
    }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Security alert") }
        item { Text(alert.title, style = MaterialTheme.typography.titleLarge) }
        item { Text(alert.severity.name, color = if (alert.severity == SmartAlertSeverity.HIGH) Critical else Amber) }
        item { Text(alert.detail, color = SecondaryText) }
        alert.endpointIp?.let { endpointIp -> item { Text("Observed endpoint: " + endpointIp, fontFamily = TechnicalFont) } }
        item { Text("Evidence reference: " + alert.evidenceReference, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall) }
        item { Text("This is an evidence-backed observation. It does not prove compromise or complete network visibility.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        AlertEvidenceNavigation.destination(alert.evidenceReference)?.let { destination ->
            item {
                Button(onClick = { nav.navigate(destination) }) {
                    Text(if (alert.evidenceReference.startsWith("finding:")) "View related finding" else "View observed change")
                }
            }
        }
        if (!alert.acknowledged) item { OutlinedButton(onClick = { viewModel.acknowledgeSmartAlert(alert.id) }) { Text("Acknowledge") } }
    }
}

@Composable private fun AssetChangeDetailScreen(viewModel: CyberGuardViewModel, changeId: Long?, nav: NavHostController) {
    val changes by viewModel.assetChanges.collectAsStateWithLifecycle()
    val change = changes.firstOrNull { it.id == changeId }
    if (change == null) {
        EmptyState("Change unavailable", "The related change is not available in the local history.")
        return
    }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Observed asset change") }
        item { Text(change.category.name.lowercase().replace('_', ' '), style = MaterialTheme.typography.titleLarge) }
        item { Text(change.ipAddress, fontFamily = TechnicalFont) }
        if (change.port >= 0) item { Text("Approved TCP port " + change.port, color = SecondaryText) }
        item { Text("Observed at " + java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(change.detectedAt)), color = SecondaryText) }
        item { Text("This comparison covers authorised TCP observations. A missing response does not prove a device is gone, offline, or safe.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
    }
}

@Composable private fun PostureScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val history by viewModel.postureSnapshots.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { if (posture == null) viewModel.refreshPosture() }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("BUSINESS SECURITY REVIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Security posture") }
        item { Text("A practical health check based on CyberGuard's recorded evidence for this site.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        posture?.let { assessment ->
            item {
                PlainLanguageEvidenceCard(
                    meaning = assessment.assessedScore?.let { "Security review score: " + it + "/100" } ?: "More evidence is needed for a score",
                    reason = "This review covers " + assessment.coveragePercent + "% of its available checks. " + assessment.attentionCount + " item(s) need attention and " + assessment.unknownCount + " area(s) do not yet have enough evidence.",
                    nextStep = "Start with the actions below, then run this review again after recording your changes.",
                    limitation = "A score is not a certification, proof of safety, or a prediction of attack. It only reflects CyberGuard's saved evidence.",
                    modifier = Modifier.testTag("posture_summary"),
                    technicalDetail = "Policy " + assessment.policyVersion + " · weights: Asset visibility 20%, monitoring 25%, findings 20%, incidents 15%, business controls 20%."
                )
            }
            item { Button(onClick = { viewModel.refreshPosture() }, modifier = Modifier.fillMaxWidth()) { Text("Refresh this security review") } }
            item { SectionHeader("What to do next") }
            if (assessment.recommendations.isEmpty()) item { EmptyState("No priority actions", "This does not establish that the business is secure; review coverage limitations.") }
            else items(assessment.recommendations, key = { it.controlId }) { recommendation ->
                ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card)) {
                    Text(recommendation.controlId + " · " + recommendation.reason, style = MaterialTheme.typography.titleSmall)
                    Text(recommendation.action, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                } }
            }
            item { SectionHeader("Control details for IT review") }
            items(assessment.controls, key = { it.id }) { control ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("posture_control_" + control.id)) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(control.id + " · " + control.title, style = MaterialTheme.typography.titleSmall)
                    Text(control.status.name.replace('_', ' '), color = if (control.status == PostureStatus.PASS) Cyan else Amber)
                    Text(control.explanation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(control.evidence.firstOrNull()?.kind?.name?.replace('_', ' ') ?: "UNKNOWN", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                    Text(control.recommendation, style = MaterialTheme.typography.bodySmall)
                } }
            }
        } ?: item { EmptyState("Preparing posture assessment", "Collecting local evidence.") }
        item { SectionHeader("Assessment history") }
        if (history.isEmpty()) item { Text("No saved assessment history yet.", color = SecondaryText) }
        else items(history.take(8), key = { it.id }) { snapshot ->
            Text("Coverage " + snapshot.coveragePercent + "% · score " + (snapshot.assessedScore?.toString() ?: "insufficient evidence"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable private fun AssetChangesScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val changes by viewModel.assetChanges.collectAsStateWithLifecycle()
    var filter by rememberSaveable { mutableStateOf("All") }
    val acknowledgementDrafts = remember { mutableStateMapOf<Long, String>() }
    val filtered = changes.filter { change ->
        when (filter) {
            "New device" -> change.category == AssetChangeCategory.NEW_OBSERVATION
            "Did not answer" -> change.category == AssetChangeCategory.ENDPOINT_NOT_OBSERVED
            "Service changed" -> change.category == AssetChangeCategory.SERVICE_OBSERVED || change.category == AssetChangeCategory.SERVICE_NOT_OBSERVED
            "Answered again" -> change.category == AssetChangeCategory.ENDPOINT_REOBSERVED
            "Needs a decision" -> !change.acknowledged
            else -> true
        }
    }
    LazyColumn(
        contentPadding = PaddingValues(CyberGuardSpacing.screen),
        verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)
    ) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("WHAT CHANGED", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Changes between network checks") }
        item {
            Text(
                "Review differences between approved checks and record whether each one is expected. A missing response does not prove a device is offline, safe, or unsafe.",
                color = SecondaryText,
                style = MaterialTheme.typography.bodyMedium
            )
        }
        item {
            ScrollableTabRow(selectedTabIndex = listOf("All", "New device", "Did not answer", "Service changed", "Answered again", "Needs a decision").indexOf(filter)) {
                listOf("All", "New device", "Did not answer", "Service changed", "Answered again", "Needs a decision").forEach { title ->
                    Tab(selected = filter == title, onClick = { filter = title }, text = { Text(title) })
                }
            }
        }
        if (filtered.isEmpty()) {
            item {
                EmptyState(
                    "No comparable changes",
                    "No baseline yet — complete another comparable authorised check to identify changes."
                )
            }
        } else {
            items(filtered, key = { it.id }) { change ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("asset_change_" + change.id)) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                        Text("A change needs your review", style = MaterialTheme.typography.titleSmall)
                        Text(change.explanation, color = SecondaryText, style = MaterialTheme.typography.bodyMedium)
                        Text("Network address: " + change.ipAddress + if (change.port >= 0) " · approved TCP port " + change.port else "", color = Cyan, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall)
                        Text("Technical comparison: check #" + change.currentSessionId + " against baseline #" + change.baselineSessionId, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                        if (!change.acknowledged) {
                            OutlinedTextField(value = acknowledgementDrafts[change.id] ?: "", onValueChange = { acknowledgementDrafts[change.id] = it.take(500) }, label = { Text("Why is this expected or accepted?") }, modifier = Modifier.fillMaxWidth(), minLines = 2)
                            OutlinedButton(onClick = { viewModel.acknowledgeAssetChange(change.id, acknowledgementDrafts[change.id] ?: "") }, enabled = !acknowledgementDrafts[change.id].isNullOrBlank()) { Text("Record this decision") }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun DiscoveryScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, viewModel: CyberGuardViewModel, nav: NavHostController) {
    var scope by rememberSaveable(state.approvedScope) { mutableStateOf(state.approvedScope) }
    var roboShadowIps by rememberSaveable { mutableStateOf("") }
    var confirm by remember { mutableStateOf(false) }
    var showCapabilityAcknowledgement by rememberSaveable { mutableStateOf(false) }
    fun requestScopeApproval() {
        if (ai.cyberguard.mobile.security.CapabilityLimitsAcknowledgement.isRequired(state.hasAcknowledgedCapabilities)) {
            showCapabilityAcknowledgement = true
        } else {
            confirm = true
        }
    }
    val scannerComparison by viewModel.scannerComparison.collectAsStateWithLifecycle()
    val completedSession by viewModel.completedDiscoverySession.collectAsStateWithLifecycle()
    val mdnsAds by viewModel.mdnsAdvertisements.collectAsStateWithLifecycle()
    val ssdpAds by viewModel.ssdpAdvertisements.collectAsStateWithLifecycle()
    LaunchedEffect(completedSession) {
        completedSession?.let { sessionId ->
            viewModel.consumeCompletedDiscoveryNavigation()
            nav.navigate("discovery_results/" + sessionId)
        }
    }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { Text("APPROVED NETWORK CHECK", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { Text("Check this business network", style = MaterialTheme.typography.headlineSmall) }
        item { Text("CyberGuard checks only the private range you approve. It does not inspect other devices' traffic or claim to see every device.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        item {
            val networkContext = remember(state.scanning) { viewModel.localNetworkContext() }
            ElevatedCard(Modifier.fillMaxWidth().testTag("network_context_card")) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text("Your phone is connected to", style = MaterialTheme.typography.titleSmall)
                Text(networkContext.ssid ?: "No business Wi-Fi detected", color = Cyan, style = MaterialTheme.typography.bodyMedium)
                Text("CyberGuard uses this connection only to suggest an address range. It does not prove which other devices are present.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                Text("Technical: network address " + (networkContext.ipAddress ?: "unknown") + " · gateway " + (networkContext.gateway ?: "unknown") + " · DNS " + networkContext.dnsServers.joinToString().ifBlank { "unknown" }, color = SecondaryText, fontFamily = TechnicalFont, style = MaterialTheme.typography.labelSmall)
            } }
        }
        item {
            val suggested = remember(state.scanning) { viewModel.localNetworkContext().suggestedScope }
            Button(
                onClick = { scope = suggested!!; requestScopeApproval() },
                enabled = !state.scanning && suggested != null,
                modifier = Modifier.fillMaxWidth().testTag("quick_scan_button")
            ) { Text(if (state.scanning) "Network check running…" else "Review range and start check") }
            if (suggested == null) Text("Join the business Wi-Fi first; CyberGuard will then suggest the right range automatically.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        }
        item { state.lastScan?.let { ElevatedCard(Modifier.fillMaxWidth()) { Text(it, Modifier.padding(CyberGuardSpacing.card), style = MaterialTheme.typography.bodyMedium) } } }
        item {
            var showAdvanced by rememberSaveable { mutableStateOf(false) }
            TextButton(onClick = { showAdvanced = !showAdvanced }, modifier = Modifier.testTag("advanced_toggle")) { Text(if (showAdvanced) "Hide technical options" else "Technical options for IT professionals") }
            if (showAdvanced) {
                Column(verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
                    Text("Only private /16–/30 ranges are accepted. Checks are rate-limited and limited to approved service ports; no packet capture or vulnerability scan occurs.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)
                    ) {
                        listOf("192.168.1.0/24", "192.168.0.0/24", "10.0.0.0/24").forEach { suggestedScope ->
                            AssistChip(
                                onClick = { scope = suggestedScope },
                                label = { Text(suggestedScope, maxLines = 1) },
                                modifier = Modifier.testTag("subnet_preset_" + suggestedScope.replace("/", "_"))
                            )
                        }
                    }
                    OutlinedTextField(value = scope, onValueChange = { scope = it }, modifier = Modifier.fillMaxWidth().testTag("approved_subnet_input"), label = { Text("Private range approved by the owner or IT provider") }, placeholder = { Text("192.168.1.0/24") }, singleLine = true)
                    Text("This local profile is for " + state.businessName + ". Change the client/site name in Settings before beginning a different assessment.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { requestScopeApproval() }, enabled = !state.scanning, modifier = Modifier.fillMaxWidth()) { Text("Review and approve this range") }
                }
            }
        }
        if (mdnsAds.isNotEmpty()) {
            item { SectionHeader("Advertised devices (mDNS)") }
            item { Text("Self-reported mDNS/DNS-SD advertisements from the local network; they do not prove device identity.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            items(mdnsAds, key = { it.name + it.serviceType + it.host }) { ad ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("mdns_" + ad.name)) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(ad.name, style = MaterialTheme.typography.titleSmall)
                    Text(ad.serviceType.removeSuffix(".") + " · " + (ad.host ?: "address unresolved") + ":" + ad.port, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                } }
            }
        }
        if (ssdpAds.isNotEmpty()) {
            item { SectionHeader("Advertised devices (SSDP/UPnP)") }
            item { Text("Self-reported SSDP/UPnP advertisements; they do not prove device identity. Description URLs are recorded as text only and are never fetched.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            items(ssdpAds, key = { it.host + it.st + (it.usn ?: "") }) { ad ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("ssdp_" + ad.host + "_" + ad.st)) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(ad.st, style = MaterialTheme.typography.titleSmall)
                    Text(ad.host + (ad.server?.let { " · " + it } ?: ""), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                } }
            }
        }
        item { SectionHeader("Scanner comparison") }
        item { Text("Paste RoboShadow's current-scan IPv4 addresses, one per line. Cached or advertised records are not treated as verified devices.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedTextField(value = roboShadowIps, onValueChange = { roboShadowIps = it }, modifier = Modifier.fillMaxWidth().testTag("roboshadow_ip_list"), label = { Text("RoboShadow current IPv4 list") }, minLines = 2) }
        item { OutlinedButton(onClick = { viewModel.compareRoboShadowCurrentIps(roboShadowIps) }, modifier = Modifier.fillMaxWidth()) { Text("Compare current scans") } }
        scannerComparison?.let { comparison -> item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
            Text("Cross-scanner observation comparison", style = MaterialTheme.typography.titleSmall)
            Text(if (comparison.comparable) "Current input is comparable to CyberGuard's completed bounded TCP check." else "Comparison unavailable.", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
            Text(comparison.explanation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            if (comparison.comparable) Text("Both: " + comparison.seenByBoth.size + " · RoboShadow only: " + comparison.onlyRoboShadow.size + " · CyberGuard only: " + comparison.onlyCyberGuard.size, color = Cyan, style = MaterialTheme.typography.bodySmall)
        } } } }
        item { SectionHeader("Recent approved assessments") }
        if (state.assessments.isEmpty()) item { EmptyState("No approved assessments", "Approve a private range to create a local assessment record.") }
        else items(state.assessments.take(5), key = { it.id }) { assessment ->
            ElevatedCard(
                Modifier.fillMaxWidth().testTag("assessment_" + assessment.id).then(
                    if (assessment.discoverySessionId != null) Modifier.clickable { nav.navigate("session/" + assessment.discoverySessionId) } else Modifier
                )
            ) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(assessment.businessName, style = MaterialTheme.typography.titleSmall)
                    Text(assessment.scope, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall)
                    Text(when (assessment.status) {
                        "DISCOVERY_COMPLETED" -> "Check completed and linked to discovery #" + assessment.discoverySessionId
                        "DISCOVERY_FAILED" -> "Check did not complete; no discovery session is linked."
                        else -> "Approved; discovery has not completed yet."
                    }, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        item { SectionHeader("Discovery history") }
        if (state.sessions.isEmpty()) item { EmptyState("No discovery sessions", "Completed and failed authorised checks will be recorded here.") }
        else items(state.sessions.take(5), key = { it.id }) { session ->
            ElevatedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(session.scope, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
                    Text(session.status.name.lowercase().replaceFirstChar { it.titlecase() } + " · " + session.checkedHosts + " candidate IPs · " + session.reachableHosts + " endpoints with a positive TCP response", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(if (session.observationsComplete) "Coverage recorded · " + session.scanPolicy else "Coverage incomplete or legacy session; it is not comparable.", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                    if (session.newAssets > 0 || session.serviceChanges > 0 || session.missingCandidates > 0) Text(session.newAssets.toString() + " new · " + session.serviceChanges + " service changes · " + session.missingCandidates + " missing candidates", color = Amber, style = MaterialTheme.typography.bodySmall)
                    session.error?.let { Text(it, color = Critical, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis) }
                }
            }
        }
        item { NetworkCoverageCard() }
    }
    if (showCapabilityAcknowledgement) AlertDialog(
        onDismissRequest = { showCapabilityAcknowledgement = false },
        title = { Text("Before your first check") },
        text = { Text(ai.cyberguard.mobile.security.CapabilityLimitsAcknowledgement.MESSAGE) },
        confirmButton = {
            TextButton(
                onClick = {
                    viewModel.acknowledgeCapabilityLimits()
                    showCapabilityAcknowledgement = false
                    confirm = true
                },
                modifier = Modifier.testTag("capability_limits_acknowledge")
            ) { Text("I understand") }
        },
        dismissButton = { TextButton(onClick = { showCapabilityAcknowledgement = false }) { Text("Cancel") } }
    )
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Start this approved network check?") },
        text = { Text(ai.cyberguard.mobile.security.PlainEnglishPresenter.consentText(remember(confirm) { viewModel.localNetworkContext().ssid }, scope, state.businessName)) },
        confirmButton = { TextButton(onClick = { confirm = false; viewModel.startDiscovery(scope) }, modifier = Modifier.testTag("consent_approve")) { Text("Start approved check") } },
        dismissButton = { TextButton(onClick = { confirm = false }) { Text("Cancel") } }
    )
}

@Composable private fun DiscoveryResultsScreen(viewModel: CyberGuardViewModel, sessionId: Long?, nav: NavHostController) {
    var loaded by remember(sessionId) { mutableStateOf<DiscoveryResults?>(null) }
    var finished by remember(sessionId) { mutableStateOf(false) }
    LaunchedEffect(sessionId) {
        loaded = sessionId?.let { viewModel.discoveryResults(it) }
        finished = true
    }
    when {
        !finished -> Column(Modifier.padding(CyberGuardSpacing.screen)) {
            IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") }
            Text("Loading recorded evidence…", color = SecondaryText, style = MaterialTheme.typography.bodyMedium)
        }
        loaded == null -> Column(Modifier.padding(CyberGuardSpacing.screen)) {
            IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") }
            EmptyState("Discovery results unavailable", "The referenced session is no longer stored locally.")
        }
        else -> DiscoveryResultsContent(
            results = loaded!!,
            onBack = { nav.popBackStack() },
            onEndpointClick = { endpoint -> endpoint.assetId?.let { nav.navigate("device/" + it) } },
            onAssetChanges = { nav.navigate("asset_changes") },
            onFindings = { nav.navigate("incidents") },
            onAudit = { nav.navigate("audit") },
            onNameDevices = { nav.navigate("name_devices") }
        )
    }
}

@Composable internal fun DiscoveryResultsContent(
    results: DiscoveryResults,
    onBack: () -> Unit,
    onEndpointClick: (EndpointResult) -> Unit,
    onAssetChanges: () -> Unit,
    onFindings: () -> Unit,
    onAudit: () -> Unit,
    onNameDevices: () -> Unit = {}
) {
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm), modifier = Modifier.testTag("discovery_results_list")) {
        item { IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Discovery results") }
        item {
            PlainLanguageEvidenceCard(
                meaning = ai.cyberguard.mobile.security.PlainEnglishPresenter.resultsSummary(results),
                reason = ai.cyberguard.mobile.security.PlainEnglishPresenter.changesSummary(results)
                    ?: "CyberGuard recorded responses only from the approved network range.",
                nextStep = if (results.changeCount > 0 || results.newlyObservedCount > 0) "Review the changes before deciding whether a device belongs to this business." else "Review the recorded devices and repeat the same approved check on a later visit.",
                limitation = ai.cyberguard.mobile.security.PlainEnglishPresenter.coverageNote(results),
                modifier = Modifier.testTag("results_plain_summary"),
                technicalDetail = "Approved range: " + results.scope + "\n" +
                    "Addresses checked: " + results.hostsChecked + "/" + results.candidates + "\n" +
                    "Approved TCP checks: " + results.attemptedProbes + "\n" +
                    "Positive endpoint responses: " + results.endpoints.size
            )
        }
        item { ElevatedCard(Modifier.fillMaxWidth().testTag("discovery_results_summary")) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
            Text(results.scope, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
            Text(
                results.status.name.lowercase() + " · " + results.hostsChecked + "/" + results.candidates + " candidate IPs checked · " +
                    results.attemptedProbes + " bounded TCP checks · " + results.endpoints.size + " endpoint(s) with a positive response",
                color = SecondaryText, style = MaterialTheme.typography.bodySmall
            )
            Text(
                if (results.coverageComplete) "Coverage recorded · comparable with future complete checks" else "Partial or failed check — coverage is incomplete",
                color = if (results.coverageComplete) SecurityGreen else Amber, style = MaterialTheme.typography.labelMedium
            )
            if (results.enumerationTruncated && results.authorisedRangeAddresses != null) {
                Text(
                    "Bounded enumeration checked the first " + results.candidates + " of " + results.authorisedRangeAddresses +
                        " usable addresses in the approved range. No conclusions apply to addresses outside the checked set.",
                    color = Amber, style = MaterialTheme.typography.bodySmall
                )
            }
            Text(results.limitation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        } } }
        if (results.changeCount > 0 || results.newlyObservedCount > 0) {
            item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(results.newlyObservedCount.toString() + " newly observed endpoint(s) · " + results.changeCount + " recorded change(s) since the previous comparable check", style = MaterialTheme.typography.titleSmall)
                TextButton(onClick = onAssetChanges) { Text("Review asset changes") }
            } } }
        }
        item { SectionHeader("Observed endpoints") }
        item { Text("Endpoint responses are evidence recorded during this check. Ownership and security flags show current designations, which may have changed since.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (results.endpoints.isEmpty()) {
            item { EmptyState("No positive endpoint responses", "No approved TCP port responded in this check. This does not prove the network has no connected devices.") }
        } else {
            items(results.endpoints, key = { it.ipAddress }) { endpoint ->
                EndpointResultCard(endpoint) { onEndpointClick(endpoint) }
            }
        }
        item { SectionHeader("Evidence") }
        val needingNaming = results.endpoints.count { it.ownership == OwnershipReviewState.REVIEW_REQUIRED }
        if (needingNaming > 0) {
            item { QuickActionCard("Name your devices", needingNaming.toString() + " device(s) need naming so you recognise them later.", onNameDevices) }
        }
        if (results.mdnsAdvertisements.isNotEmpty()) {
            item { SectionHeader("Advertised devices (mDNS)") }
            item { Text("Self-reported advertisements recorded for this check; not verified identity, never part of TCP scan comparability.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            items(results.mdnsAdvertisements, key = { it.id }) { ad ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("mdns_result_" + ad.id)) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(ad.name, style = MaterialTheme.typography.titleSmall)
                    Text(ad.serviceType.removeSuffix(".") + " · " + (ad.host ?: "address unresolved") + ":" + ad.port, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(ad.sourceMethod, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                } }
            }
        }
        if (results.ssdpAdvertisements.isNotEmpty()) {
            item { SectionHeader("Advertised devices (SSDP/UPnP)") }
            item { Text("Self-reported advertisements recorded for this check; not verified identity. Description URLs are recorded as text only and are never fetched.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            items(results.ssdpAdvertisements, key = { it.id }) { ad ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("ssdp_result_" + ad.id)) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(ad.st, style = MaterialTheme.typography.titleSmall)
                    Text(ad.host + (ad.server?.let { " · " + it } ?: ""), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(ad.sourceMethod, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                } }
            }
        }
        item { QuickActionCard("Related findings", "Open findings linked to this network.", onFindings) }
        item { QuickActionCard("Audit evidence for this check", "Open the append-only audit timeline.", onAudit) }
    }
}

@Composable private fun EndpointResultCard(endpoint: EndpointResult, onClick: () -> Unit) {
    ElevatedCard(Modifier.fillMaxWidth().clickable(onClick = onClick).testTag("endpoint_" + endpoint.ipAddress)) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text(endpoint.ipAddress, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                if (endpoint.newlyObserved) Text("NEW", color = Amber, style = MaterialTheme.typography.labelSmall)
            }
            Text("Observed in this check · responding services: " + endpoint.serviceNames.joinToString().ifBlank { "none approved" }, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                Text("Current ownership: " + when (endpoint.ownership) {
                    OwnershipReviewState.REVIEWED_TRUSTED -> "reviewed · trusted"
                    OwnershipReviewState.REVIEW_REQUIRED -> "review required"
                    OwnershipReviewState.UNRECOGNISED -> "unrecognised"
                    OwnershipReviewState.UNKNOWN -> "unknown"
                }, color = if (endpoint.ownership == OwnershipReviewState.REVIEWED_TRUSTED) Cyan else Amber, style = MaterialTheme.typography.labelMedium)
                Text("Current security flags: " + when (endpoint.attention) {
                    SecurityAttentionState.ACTION_REQUIRED -> "action required"
                    SecurityAttentionState.REVIEW_RECOMMENDED -> "review recommended"
                    SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS -> "no current flagged findings"
                    SecurityAttentionState.INSUFFICIENT_EVIDENCE -> "insufficient evidence"
                }, color = when (endpoint.attention) {
                    SecurityAttentionState.ACTION_REQUIRED -> Critical
                    SecurityAttentionState.REVIEW_RECOMMENDED -> Amber
                    SecurityAttentionState.NO_CURRENT_FLAGGED_FINDINGS -> SecurityGreen
                    SecurityAttentionState.INSUFFICIENT_EVIDENCE -> SecondaryText
                }, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable private fun IncidentsScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, nav: NavHostController, viewModel: CyberGuardViewModel) {
    var severity by rememberSaveable { mutableStateOf<FindingSeverity?>(null) }
    val findings = state.findings.filter { severity == null || it.severity == severity }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { Text("SECURITY REVIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Items that need attention") }
        item { Text("These are recorded observations that need a person to decide what happens next. They are not proof that the business has been compromised.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        if (state.incidents.isNotEmpty()) {
            item { Text("Related evidence groups", style = MaterialTheme.typography.titleSmall, color = SecondaryText) }
            items(state.incidents, key = { it.id }) { incident ->
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                            Text(incident.title, modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                            SeverityBadge(incident.severity)
                        }
                        Text(incident.status.name.lowercase().replace('_', ' '), color = Cyan, style = MaterialTheme.typography.labelMedium)
                        Text("Why this needs review", style = MaterialTheme.typography.labelMedium)
                        Text(incident.interpretation, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                        Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                            TextButton(onClick = { viewModel.openAnalyst(incident.id); nav.navigate("analyst") }) { Text("Review evidence") }
                            if (incident.status != IncidentStatus.INVESTIGATING) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.INVESTIGATING, "Operator began investigation") }) { Text("Start review") }
                            if (incident.status != IncidentStatus.RESOLVED) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.RESOLVED, "Operator resolved incident") }) { Text("Mark resolved") }
                            if (incident.status != IncidentStatus.FALSE_POSITIVE) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.FALSE_POSITIVE, "Classified by operator") }) { Text("Not a security issue") }
                            if (incident.status == IncidentStatus.RESOLVED || incident.status == IncidentStatus.FALSE_POSITIVE) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.INVESTIGATING, "Reopened by operator") }) { Text("Reopen review") }
                        }
                    }
                }
            }
        }
        item { Text("Filter by priority", color = SecondaryText, style = MaterialTheme.typography.labelMedium) }
        item { ScrollableTabRow(selectedTabIndex = (severity?.let { FindingSeverity.entries.indexOf(it) } ?: -1) + 1) { Tab(selected = severity == null, onClick = { severity = null }, text = { Text("All") }); FindingSeverity.entries.forEach { s -> Tab(selected = severity == s, onClick = { severity = s }, text = { Text(s.name) }) } } }
        if (findings.isEmpty()) item { EmptyState("No matching items", "Network observations and imported sensor alerts that need review appear here.") }
        else items(findings, key = { it.id }) { IncidentCard(it) { nav.navigate("finding/" + it.id) } }
    }
}

@Composable private fun AnalystScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val messages by viewModel.analystMessages.collectAsStateWithLifecycle()
    val conversations by viewModel.analystSessions.collectAsStateWithLifecycle()
    var draft by rememberSaveable { mutableStateOf("") }
    var showHistory by rememberSaveable { mutableStateOf(false) }
    val suggestions = listOf("What needs attention first?", "Which devices still need a business owner?", "How much of this site could CyberGuard check?")
    Column(Modifier.fillMaxSize().padding(CyberGuardSpacing.screen).imePadding(), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") }
            Column(Modifier.weight(1f)) {
                Text("Ask about this site", style = MaterialTheme.typography.titleLarge)
                Text("Private review of this phone's saved security records", style = MaterialTheme.typography.bodySmall, color = SecondaryText)
            }
            IconButton(onClick = { viewModel.newAnalystConversation() }) { Icon(Icons.Default.Add, "Start a new review") }
            IconButton(onClick = { viewModel.clearActiveAnalystConversation() }) { Icon(Icons.Default.DeleteSweep, "Clear this review") }
        }
        if (conversations.isNotEmpty()) {
            TextButton(onClick = { showHistory = true }) { Text("Earlier reviews (" + conversations.size + ")") }
        }
        if (messages.isEmpty()) {
            ElevatedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                    Text("Start with a business question", style = MaterialTheme.typography.titleSmall)
                    Text("CyberGuard uses consistent offline rules over saved audit, discovery, and incident records. It does not make up facts or prove that an incident occurred.", style = MaterialTheme.typography.bodySmall, color = SecondaryText)
                    suggestions.forEach { suggestion -> TextButton(onClick = { viewModel.askAnalyst(suggestion) }) { Text(suggestion) } }
                }
            }
        }
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            items(messages, key = { it.id }) { message ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("analyst_message_" + message.role), colors = CardDefaults.elevatedCardColors(containerColor = if (message.role == "user") Elevated else Surface)) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                        Text(if (message.role == "user") "Your question" else "CyberGuard record review", style = MaterialTheme.typography.labelMedium, color = if (message.role == "user") Cyan else SecurityGreen)
                        Text(message.content, style = MaterialTheme.typography.bodyMedium)
                        if (message.evidenceIds.isNotBlank()) {
                            message.evidenceIds.split(",").filter { ":" in it }.forEach { token ->
                                val parsed = EvidenceReference.parse(token)
                                val source = parsed?.type?.token
                                val id = parsed?.recordId
                                if (source != null && id != null) AssistChip(onClick = {
                                    when (source) {
                                        EvidenceType.ASSET.token -> nav.navigate("device/" + id)
                                        EvidenceType.FINDING.token -> nav.navigate("finding/" + id)
                                        EvidenceType.INCIDENT.token -> nav.navigate("incident_record/" + id)
                                        EvidenceType.DISCOVERY_SESSION.token -> nav.navigate("session/" + id)
                                    }
                                }, label = { Text(when (source) { EvidenceType.ASSET.token -> "Observed asset"; EvidenceType.FINDING.token -> "Security finding"; EvidenceType.INCIDENT.token -> "Correlated incident"; else -> "Discovery session" }) })
                            }
                        }
                    }
                }
            }
        }
        if (showHistory) AlertDialog(
            onDismissRequest = { showHistory = false },
            title = { Text("Conversation history") },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                    items(conversations, key = { it.id }) { conversation ->
                        ElevatedCard(Modifier.fillMaxWidth().clickable { viewModel.selectAnalystSession(conversation); showHistory = false }) {
                            Column(Modifier.padding(CyberGuardSpacing.sm)) {
                                Text(conversation.title, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                                Text(java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(conversation.updatedAt)), style = MaterialTheme.typography.bodySmall, color = SecondaryText)
                            }
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showHistory = false }) { Text("Close") } }
        )
        Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs), verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            OutlinedTextField(value = draft, onValueChange = { draft = it }, modifier = Modifier.weight(1f).testTag("analyst_question_input"), placeholder = { Text("Ask about this site's records") }, maxLines = 3)
            IconButton(modifier = Modifier.testTag("analyst_send"), onClick = { viewModel.askAnalyst(draft); draft = "" }, enabled = draft.isNotBlank()) { Icon(Icons.Default.Send, "Send") }
        }
    }
}

@Composable private fun CorrelatedIncidentDetail(incident: IncidentEntity?, nav: NavHostController) {
    if (incident == null) { EmptyState("Incident unavailable", "The referenced incident is no longer stored locally."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("SECURITY REVIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { Text(incident.title, style = MaterialTheme.typography.headlineSmall) }
        item {
            PlainLanguageEvidenceCard(
                meaning = "This evidence group needs review",
                reason = incident.interpretation,
                nextStep = "Review the supporting records with the business owner or IT provider, then record the appropriate status in the security review queue.",
                limitation = "Related alerts do not confirm that a compromise occurred.",
                technicalDetail = "Status: " + incident.status.name.lowercase().replace('_', ' ') + "\n" +
                    "Observed: " + incident.eventCount + " correlated event(s)\n" +
                    "Evidence: " + incident.evidence
            )
        }
    }
}

@Composable private fun DiscoverySessionDetail(session: DiscoverySessionEntity?, nav: NavHostController) {
    if (session == null) { EmptyState("Discovery session unavailable", "The referenced session is no longer stored locally."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("APPROVED CHECK RECORD", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { Text("Network check summary", style = MaterialTheme.typography.headlineSmall) }
        item {
            PlainLanguageEvidenceCard(
                meaning = "This approved check " + session.status.name.lowercase(),
                reason = session.checkedHosts.toString() + " address(es) were checked and " + session.reachableHosts + " responded.",
                nextStep = "Review the recorded devices and any items that need attention before deciding whether another approved check is useful.",
                limitation = session.limitations,
                technicalDetail = "Approved range: " + session.scope + "\n" +
                    "Status: " + session.status.name + "\n" +
                    "Addresses checked: " + session.checkedHosts + "\n" +
                    "Responses: " + session.reachableHosts +
                    (session.error?.let { "\nError: " + it } ?: "")
            )
        }
    }
}

@Composable private fun ReportsScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, onShare: () -> Unit, onShareStructured: () -> Unit, onShareCsv: () -> Unit, onHistory: () -> Unit) {
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { Text("SHARE A CLEAR SUMMARY", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Reports for this business") }
        item { Text("Prepare a plain-language summary for the owner, then choose an Android share destination yourself. CyberGuard never uploads it automatically.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        item { CyberGuardMetricCard("Recorded business devices", state.assets.size.toString(), Cyan, Modifier.fillMaxWidth()) }
        item {
            PrimaryActionCard(
                title = "Prepare a business security report",
                detail = "Includes the approved check scope, recorded devices, review items, and clear limits on what CyberGuard could verify.",
                buttonLabel = "Prepare and share report",
                onClick = onShare
            )
        }
        item { SectionHeader("For IT records") }
        item { Text("CSV and JSONL are structured technical exports for consultants and operator records. They contain recorded assessment, device, and finding rows.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedButton(onClick = onShareCsv, modifier = Modifier.fillMaxWidth()) { Text("Share CSV technical export") } }
        item { OutlinedButton(onClick = onShareStructured, modifier = Modifier.fillMaxWidth().testTag("share_jsonl_export")) { Text("Share JSONL technical export") } }
        item { TextButton(onClick = onHistory, modifier = Modifier.fillMaxWidth()) { Text("View local export preparation record") } }
        item { NetworkCoverageCard() }
    }
}

@Composable private fun ImportedInventoryScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val reconciliation by viewModel.inventoryReconciliation.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("PROVIDER RECORD CHECK", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Compare a provider device list") }
        item { Text("Compare a saved router or access-point export with CyberGuard's local records. A match means the same network address appears in both records; it does not prove device identity or change trust.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        if (reconciliation.matches.isEmpty() && reconciliation.providerOnly.isEmpty()) {
            item { EmptyState("No imported inventory", "Validate and explicitly save a router/AP CSV preview first.") }
        } else {
            item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text("What the two records have in common", style = MaterialTheme.typography.titleSmall)
                Text(
                    reconciliation.matches.size.toString() + " shared address(es) · " +
                        reconciliation.providerOnly.size.toString() + " address(es) only in the provider list · " +
                        reconciliation.handsetOnly.size.toString() + " address(es) only in CyberGuard records",
                    color = SecondaryText,
                    style = MaterialTheme.typography.bodyMedium
                )
                Text("Matches use exact IPv4 equality only. They are address comparisons, never proof that records describe the same device.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            } } }
            if (reconciliation.matches.isNotEmpty()) {
                item { SectionHeader("Matched addresses") }
                items(reconciliation.matches, key = { "match_" + it.row.id }) { match -> ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(match.row.ipAddress, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
                    Text("Provider: " + (match.row.declaredName ?: "unnamed") + " · " + (match.row.declaredStatus ?: "status not supplied") + " · " + match.row.provider + " · CSV row " + match.row.sourceRow, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text("Handset record: " + (match.handsetAsset.userName ?: match.handsetAsset.hostname ?: "unnamed") + " · " + (if (match.handsetAsset.trusted) "marked as yours" else "not marked as yours") + " · last seen " + java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(match.handsetAsset.lastSeen)), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text("A local handset record also uses this IP — an address comparison, not proof of the same device.", color = Amber, style = MaterialTheme.typography.labelSmall)
                } } }
            }
            if (reconciliation.providerOnly.isNotEmpty()) {
                item { SectionHeader("Provider rows with no handset record") }
                items(reconciliation.providerOnly, key = { "prov_" + it.id }) { row -> ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(row.ipAddress, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
                    Text((row.declaredName ?: "Unnamed provider record") + " · " + (row.declaredStatus ?: "status not supplied"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(row.provider + " · batch " + row.batchId.take(8) + " · CSV row " + row.sourceRow, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                    Text("No retained handset record currently uses this IP.", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                } } }
            }
            if (reconciliation.handsetOnly.isNotEmpty()) {
                item { SectionHeader("Handset records with no provider row") }
                item { Text("These addresses appear in retained handset records but not in the imported provider export. The export may be older than the latest check or scoped to a different network segment; it is an address comparison only.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
                items(reconciliation.handsetOnly, key = { "hand_" + it.id }) { asset -> ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(asset.ipAddress, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
                    Text((asset.userName ?: asset.hostname ?: "Unnamed endpoint") + " · " + (if (asset.trusted) "marked as yours" else "not marked as yours"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                } } }
            }
        }
    }
}

@Composable private fun InventoryImportPreviewScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    var provider by rememberSaveable { mutableStateOf("Router/AP CSV") }
    var csv by rememberSaveable { mutableStateOf("") }
    var preview by remember { mutableStateOf<ai.cyberguard.mobile.security.InventoryImportPreview?>(null) }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Preview router/AP inventory") }
        item { Text("Paste a read-only CSV export from a router or access point. This validates the provider-declared rows only; it does not connect to equipment, store credentials, change assets, or prove identity.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedTextField(value = provider, onValueChange = { provider = it.take(80) }, label = { Text("Provider/source label") }, modifier = Modifier.fillMaxWidth(), singleLine = true) }
        item { OutlinedTextField(value = csv, onValueChange = { csv = it.take(100_000) }, label = { Text("CSV inventory") }, placeholder = { Text("IP Address,Device Name,MAC Address,Status") }, modifier = Modifier.fillMaxWidth(), minLines = 6) }
        item { Button(onClick = { preview = ai.cyberguard.mobile.security.InventoryImport.previewCsv(csv, provider.ifBlank { "Router/AP CSV" }) }, enabled = csv.isNotBlank(), modifier = Modifier.fillMaxWidth()) { Text("Validate preview") } }
        preview?.let { result ->
            item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(result.accepted.size.toString() + " accepted row(s) · " + result.rejectedRows.size + " rejected row(s)", style = MaterialTheme.typography.titleSmall)
                Text(result.limitation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                if (result.rejectedRows.isNotEmpty()) Text("Rejected CSV rows: " + result.rejectedRows.joinToString(), color = Amber, style = MaterialTheme.typography.bodySmall)
            } } }
            items(result.accepted.take(50), key = { it.rowNumber }) { row -> ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card)) { Text(row.ipAddress, fontFamily = TechnicalFont); Text((row.declaredName ?: "Unnamed provider record") + " · " + (row.declaredStatus ?: "status not supplied"), color = SecondaryText, style = MaterialTheme.typography.bodySmall) } } }
            item { Button(onClick = { viewModel.saveImportedInventory(result) }, enabled = result.accepted.isNotEmpty(), modifier = Modifier.fillMaxWidth()) { Text("Save " + result.accepted.size + " imported evidence row(s)") } }
            item { TextButton(onClick = { nav.navigate("imported_inventory") }, modifier = Modifier.fillMaxWidth()) { Text("View saved imported inventory") } }
            item { Text("Saving keeps this provider-declared evidence separate from CyberGuard asset observations. It does not change trust, names, or findings.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            if (result.accepted.size > 50) item { Text("Showing the first 50 accepted rows.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

@Composable private fun ExportHistoryScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val events by viewModel.auditEvents.collectAsStateWithLifecycle()
    val exports = events.filter { it.category == AuditEventCategory.REPORT_EXPORTED }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("SHARING RECORD", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Files prepared on this phone") }
        item { Text("These entries show that CyberGuard prepared a report or technical file for you to share. They do not show whether another app sent, stored, or delivered it.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        if (exports.isEmpty()) item { EmptyState("No prepared exports", "Create a report, CSV, or JSONL export to record a local preparation event.") }
        else items(exports, key = { it.id }) { event ->
            ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(event.action, style = MaterialTheme.typography.titleSmall)
                Text(event.evidenceReference ?: event.sourceRecordId ?: "No linked assessment", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                Text(java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(event.eventTime)), color = SecondaryText, style = MaterialTheme.typography.labelSmall)
            } }
        }
    }
}

@Composable private fun FeedbackScreen(
    state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState,
    nav: NavHostController,
    shareFeedback: (String) -> Unit
) {
    var message by rememberSaveable { mutableStateOf("") }
    var includeProfileContext by rememberSaveable { mutableStateOf(false) }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Send product feedback") }
        item { Text("Feedback stays on this device until you deliberately choose an Android share destination. CyberGuard does not upload it.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedTextField(value = message, onValueChange = { message = it.take(2_000) }, label = { Text("What worked, confused you, or needs improvement?") }, modifier = Modifier.fillMaxWidth().testTag("feedback_message"), minLines = 4) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Include client/site profile context")
                    Text("Optional: shares only the saved profile name and operating role. It never includes addresses, assets, findings, scans, or assessment evidence.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = includeProfileContext, onCheckedChange = { includeProfileContext = it }, modifier = Modifier.testTag("feedback_include_profile"))
            }
        } } }
        item { Button(onClick = { shareFeedback(ai.cyberguard.mobile.security.FeedbackBuilder.build(message, includeProfileContext, state.businessName, state.operatorRole)) }, enabled = message.isNotBlank(), modifier = Modifier.fillMaxWidth().testTag("feedback_share")) { Text("Choose how to send feedback") } }
    }
}

@Composable private fun SettingsScreen(
    state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState,
    viewModel: CyberGuardViewModel,
    requestNotificationPermission: () -> Unit,
    onFeedback: () -> Unit
) {
    val monitoring by viewModel.monitoring.collectAsStateWithLifecycle()
    val siteProfiles by viewModel.siteProfiles.collectAsStateWithLifecycle()
    val activeSiteId by viewModel.activeSiteId.collectAsStateWithLifecycle()
    var newSiteName by rememberSaveable { mutableStateOf("") }
    LaunchedEffect(Unit) { viewModel.refreshMonitoringStatus() }
    var name by rememberSaveable(state.businessName) { mutableStateOf(state.businessName) }
    var operatorRole by rememberSaveable(state.operatorRole) { mutableStateOf(state.operatorRole) }
    val context = LocalContext.current
    val notificationSettings = remember(context) { NotificationSettings(context) }
    var alertsEnabled by remember { mutableStateOf(notificationSettings.alertsEnabled) }
    var soundEnabled by remember { mutableStateOf(notificationSettings.soundEnabled) }
    var vibrationEnabled by remember { mutableStateOf(notificationSettings.vibrationEnabled) }
    var quietHoursEnabled by remember { mutableStateOf(notificationSettings.quietHoursEnabled) }
    var quietStartMinutes by remember { mutableStateOf(notificationSettings.quietStartMinutes) }
    var quietEndMinutes by remember { mutableStateOf(notificationSettings.quietEndMinutes) }
    var cooldownMinutes by remember { mutableStateOf((notificationSettings.cooldownMillis / 60_000L).toInt()) }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { Text("WORKSPACE AND SAFETY", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("How you use CyberGuard") }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Your role", style = MaterialTheme.typography.titleSmall)
            Text("This adjusts local report context and wording. It is not a permission level or a security claim.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                listOf("IT consultant / MSP", "Business owner with IT support").forEach { role ->
                    FilterChip(selected = operatorRole == role, onClick = { operatorRole = role; viewModel.saveOperatorRole(role) }, label = { Text(if (role.startsWith("IT consultant")) "Consultant / MSP" else "Owner + IT") })
                }
            }
        } } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Client sites", style = MaterialTheme.typography.titleSmall)
            Text("Choose the business you are working with. Each site keeps its own devices, checks, review items, alerts, and exports. Archiving hides a site from new work; records are never deleted.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Text("Switching sites stops background monitoring until it is deliberately enabled for the newly selected site.", color = Amber, style = MaterialTheme.typography.labelSmall)
            siteProfiles.forEach { site ->
                Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                    RadioButton(selected = site.id == activeSiteId, onClick = { viewModel.switchSite(site.id) }, modifier = Modifier.testTag("site_select_" + site.id))
                    Column(Modifier.weight(1f)) {
                        Text(site.displayName, style = MaterialTheme.typography.bodyMedium)
                        if (site.isLegacy) Text("Preserved original records", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    }
                    if (ai.cyberguard.mobile.security.SiteProfilePolicy.canArchive(site.id, activeSiteId)) {
                        TextButton(onClick = { viewModel.archiveSite(site.id) }, modifier = Modifier.testTag("archive_site_" + site.id)) { Text("Archive") }
                    }
                }
            }
            OutlinedTextField(value = newSiteName, onValueChange = { newSiteName = it }, label = { Text("New business or client site") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
            Button(onClick = { viewModel.createSite(newSiteName); newSiteName = "" }, modifier = Modifier.testTag("create_site_button")) { Text("Create and work on this site") }
        } } }
        item { SectionHeader("Report display name") }
        item { Text("This local label appears in reports. It does not move records between client sites.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Business name shown in reports") }, modifier = Modifier.fillMaxWidth(), singleLine = true) }
        item { Button(onClick = { viewModel.saveBusinessName(name) }, modifier = Modifier.fillMaxWidth()) { Text("Save report display name") } }
        item { OutlinedButton(onClick = onFeedback, modifier = Modifier.fillMaxWidth()) { Text("Help improve CyberGuard") } }
        item { Text("NOTIFICATIONS AND MONITORING", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Review notifications", style = MaterialTheme.typography.titleSmall)
            Text("Alerts open evidence-backed observations in CyberGuard. They are not proof of compromise or complete network visibility.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text("Enable alerts", modifier = Modifier.weight(1f))
                Switch(checked = alertsEnabled, onCheckedChange = { alertsEnabled = it; notificationSettings.setAlertsEnabled(it) })
            }
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text("Sound", modifier = Modifier.weight(1f))
                Switch(checked = soundEnabled, enabled = alertsEnabled, onCheckedChange = { soundEnabled = it; notificationSettings.setSoundEnabled(it) })
            }
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Text("Vibration", modifier = Modifier.weight(1f))
                Switch(checked = vibrationEnabled, enabled = alertsEnabled, onCheckedChange = { vibrationEnabled = it; notificationSettings.setVibrationEnabled(it) })
            }
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Quiet hours")
                    Text("Ordinary alerts are silent from " + formatMinutes(quietStartMinutes) + " to " + formatMinutes(quietEndMinutes) + "; high-priority alerts can still notify.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = quietHoursEnabled, enabled = alertsEnabled, onCheckedChange = { quietHoursEnabled = it; notificationSettings.setQuietHoursEnabled(it) })
            }
            if (quietHoursEnabled && alertsEnabled) {
                Text("Quiet hours start", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    listOf(20, 21, 22, 23).forEach { hour ->
                        FilterChip(selected = quietStartMinutes == hour * 60, onClick = { quietStartMinutes = hour * 60; notificationSettings.setQuietStartMinutes(quietStartMinutes) }, label = { Text(String.format("%02d:00", hour)) })
                    }
                }
                Text("Quiet hours end", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    listOf(6, 7, 8).forEach { hour ->
                        FilterChip(selected = quietEndMinutes == hour * 60, onClick = { quietEndMinutes = hour * 60; notificationSettings.setQuietEndMinutes(quietEndMinutes) }, label = { Text(String.format("%02d:00", hour)) })
                    }
                }
            }
            Text("Repeat-alert cooldown", style = MaterialTheme.typography.labelMedium)
            Text("Do not repeat an alert from the same rule for:", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                listOf(15, 30, 60).forEach { minutes ->
                    FilterChip(selected = cooldownMinutes == minutes, enabled = alertsEnabled, onClick = { cooldownMinutes = minutes; notificationSettings.setCooldownMinutes(minutes.toLong()) }, label = { Text(minutes.toString() + " min") })
                }
            }
            OutlinedButton(onClick = requestNotificationPermission) { Text("Allow device notifications") }
        } } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Advanced monitoring", style = MaterialTheme.typography.titleSmall)
            Text("For an IT operator: use best-effort scheduled checks or an explicitly started dedicated session. Android may defer or stop either mode; neither is continuous monitoring.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Scheduled monitoring", style = MaterialTheme.typography.bodyMedium)
                    Text("WorkManager rechecks the approved scope at best-effort 15-minute intervals.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = monitoring.mode == ai.cyberguard.mobile.monitoring.MonitoringMode.SCHEDULED, onCheckedChange = { viewModel.setScheduledMonitoringEnabled(it) }, modifier = Modifier.testTag("scheduled_monitoring_toggle"))
            }
            Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Dedicated monitoring", style = MaterialTheme.typography.bodyMedium)
                    Text("Foreground session with a persistent notification and Stop action.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = monitoring.mode == ai.cyberguard.mobile.monitoring.MonitoringMode.DEDICATED, onCheckedChange = { viewModel.setDedicatedMonitoringEnabled(it) }, modifier = Modifier.testTag("dedicated_monitoring_toggle"))
            }
            if (monitoring.mode == ai.cyberguard.mobile.monitoring.MonitoringMode.DEDICATED) {
                Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                    listOf(15L, 30L, 60L).forEach { minutes ->
                        FilterChip(
                            selected = viewModel.dedicatedInterval() == minutes,
                            onClick = { viewModel.setDedicatedIntervalMinutes(minutes) },
                            label = { Text(minutes.toString() + " min") }
                        )
                    }
                }
                OutlinedButton(onClick = { viewModel.setDedicatedMonitoringEnabled(false) }, modifier = Modifier.testTag("stop_monitoring_button")) { Text("Stop monitoring") }
            }
            Divider(color = Border)
            Text("Status: " + when (monitoring.engineState) {
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.STOPPED -> "stopped"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.STARTING -> "starting — no completed check yet"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.ACTIVE -> "active"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.DEGRADED -> "degraded — retrying"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.PAUSED -> "paused — waiting for network"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.NETWORK_UNAVAILABLE -> "network unavailable"
                ai.cyberguard.mobile.monitoring.MonitoringEngineState.ERROR -> "error — check failed"
            }, style = MaterialTheme.typography.bodyMedium)
            if (monitoring.lastAttemptAt > 0) Text("Last attempt: " + java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(monitoring.lastAttemptAt)), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            if (monitoring.lastSuccessAt > 0) Text("Last successful check: " + java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(monitoring.lastSuccessAt)), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            else if (monitoring.enabled) Text("No successful check recorded yet.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            viewModel.committedConnectivityDescription()?.let { Text("Last observed network: " + it, color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            monitoring.lastConnectivityEvent?.let { Text("Last connectivity event: " + it, color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
            monitoring.lastFailure?.let { Text(it, color = Critical, style = MaterialTheme.typography.bodySmall) }
        } } }
        item { NetworkCoverageCard() }
    }
}

@Composable private fun GuidedNamingScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, viewModel: CyberGuardViewModel, nav: NavHostController) {
    val needingNaming = state.assets.filter { !it.trusted }
    GuidedNamingContent(
        devices = needingNaming,
        onBack = { nav.popBackStack() },
        onName = { asset, name -> viewModel.nameAsset(asset, name) }
    )
}

@Composable internal fun GuidedNamingContent(
    devices: List<AssetEntity>,
    onBack: () -> Unit,
    onName: (AssetEntity, String) -> Unit
) {
    val drafts = remember { mutableStateMapOf<Long, String>() }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("BUSINESS DEVICE REVIEW", color = Cyan, style = MaterialTheme.typography.labelSmall) }
        item { SectionHeader("Recognise devices for this business") }
        item { Text("Give each expected device a name you will recognise, then record that it belongs here. This helps identify unfamiliar observations later; it does not prove a device is safe.", color = SecondaryText, style = MaterialTheme.typography.bodyMedium) }
        if (devices.isEmpty()) {
            item { EmptyState("No devices waiting for review", "Newly observed devices will appear here so you can decide whether they belong to this business.") }
        } else {
            items(devices, key = { it.id }) { asset ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("naming_" + asset.id)) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                        Text("Device to recognise: " + (asset.hostname ?: asset.ipAddress), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                        Text(
                            listOfNotNull(
                                asset.ipAddress,
                                asset.classification?.removePrefix("Vendor (OUI): ")?.let { "looks like $it equipment" },
                                asset.services.ifBlank { null }?.let { "answers on: $it" }
                            ).joinToString(" · "),
                            color = SecondaryText, style = MaterialTheme.typography.bodySmall
                        )
                        OutlinedTextField(
                            value = drafts[asset.id] ?: "",
                            onValueChange = { drafts[asset.id] = it.take(64) },
                            modifier = Modifier.fillMaxWidth().testTag("naming_input_" + asset.id),
                            placeholder = { Text("e.g. Bar till, office laptop, printer") },
                            singleLine = true
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                            Button(
                                onClick = { onName(asset, drafts[asset.id] ?: "") },
                                enabled = !drafts[asset.id].isNullOrBlank(),
                                modifier = Modifier.testTag("naming_confirm_" + asset.id)
                            ) { Text("Save as a known business device") }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun DeviceDetail(asset: AssetEntity?, viewModel: CyberGuardViewModel, nav: NavHostController) {
    if (asset == null) { EmptyState("Asset unavailable", "This asset may have been removed."); return }
    var trustRationale by rememberSaveable(asset.id) { mutableStateOf("") }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text(asset.userName ?: asset.hostname ?: asset.ipAddress, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold) }
        item {
            PlainLanguageEvidenceCard(
                meaning = if (asset.trusted) "This device is marked as known" else "This device needs an ownership review",
                reason = "CyberGuard recorded a response from this network address during an approved check.",
                nextStep = if (asset.trusted) "Reconfirm this designation during the next visit if the device or its use changes." else "Ask the business owner or IT provider whether this is an expected business device before marking it as known.",
                limitation = "A network response and address do not prove a device’s physical identity or security state.",
                technicalDetail = "Network address: " + asset.ipAddress + "\n" +
                    "Hostname: " + (asset.hostname ?: "not available") + "\n" +
                    "Observed services: " + asset.services.ifBlank { "none of the approved services responded" } + "\n" +
                    "Method: " + asset.discoveryMethod + "\n" +
                    "Identity confidence: " + asset.confidence + "%"
            )
        }
        item { Text("Marking a device as known records an ownership decision. It does not change security evidence or prove the device is safe.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedTextField(value = trustRationale, onValueChange = { trustRationale = it.take(500) }, label = { Text("Why is this device known or not known?") }, modifier = Modifier.fillMaxWidth(), minLines = 2) }
        item { Button(onClick = { viewModel.setTrusted(asset, !asset.trusted, trustRationale) }, enabled = trustRationale.isNotBlank()) { Text(if (asset.trusted) "Remove known-device label" else "Mark as a known business device") } }
    }
}

@Composable private fun IncidentDetail(finding: FindingEntity?, viewModel: CyberGuardViewModel, nav: NavHostController) {
    if (finding == null) { EmptyState("Finding unavailable", "It may have been resolved or removed."); return }
    var rationale by rememberSaveable(finding.id) { mutableStateOf("") }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Row { Text(finding.title, modifier = Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold); SeverityBadge(finding.severity) } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { Text("Observation summary", fontWeight = FontWeight.SemiBold); Text(finding.detail); Text("Evidence: " + finding.evidence.ifBlank { "Local finding record" }, color = SecondaryText, style = MaterialTheme.typography.bodySmall) } } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { Text("Security Analysis", fontWeight = FontWeight.SemiBold, color = Purple); Text("This deterministic analysis recommends validating source evidence and confirming asset ownership before containment or remediation.", color = SecondaryText) } } }
        item { OutlinedTextField(value = rationale, onValueChange = { rationale = it.take(500) }, label = { Text("Finding decision rationale") }, modifier = Modifier.fillMaxWidth(), minLines = 2) }
        item { Button(onClick = { viewModel.setFindingResolved(finding, !finding.resolved, rationale) }, enabled = rationale.isNotBlank()) { Text(if (finding.resolved) "Reopen finding" else "Resolve finding") } }
        item { NetworkCoverageCard() }
    }
}