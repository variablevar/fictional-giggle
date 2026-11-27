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
import ai.cyberguard.mobile.ui.viewmodel.CyberGuardViewModel
import kotlinx.coroutines.launch

private data class Destination(val route: String, val label: String, val icon: androidx.compose.ui.graphics.vector.ImageVector)
private val destinations = listOf(
    Destination("dashboard", "Home", Icons.Default.Home),
    Destination("devices", "Assets", Icons.Default.Devices),
    Destination("discovery", "Scan", Icons.Default.Radar),
    Destination("incidents", "Alerts", Icons.Default.Warning),
    Destination("reports", "Reports", Icons.Default.Assessment)
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable fun CyberGuardApp(viewModel: CyberGuardViewModel, importLogs: () -> Unit, shareReport: (String) -> Unit) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val nav = rememberNavController()
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    LaunchedEffect(state.error) { state.error?.let { scope.launch { snackbar.showSnackbar(it) } } }
    Scaffold(
        topBar = { CenterAlignedTopAppBar(title = { Text("CYBERGUARD AI", fontWeight = FontWeight.Bold, color = Cyan) }, actions = { IconButton(onClick = { viewModel.openAnalyst(); nav.navigate("analyst") }) { Icon(Icons.Default.Chat, "Security Investigation") }; IconButton(onClick = { nav.navigate("settings") { launchSingleTop = true } }) { Icon(Icons.Default.Settings, "Settings") } }) },
        bottomBar = { NavigationBar(containerColor = Surface) { destinations.forEach { item ->
            val selected = nav.currentBackStackEntryAsState().value?.destination?.route == item.route
            NavigationBarItem(selected = selected, alwaysShowLabel = false, onClick = { nav.navigate(item.route) { launchSingleTop = true; popUpTo("dashboard") { saveState = true }; restoreState = true } }, icon = { Icon(item.icon, item.label, modifier = Modifier.size(CyberGuardSpacing.icon)) }, label = { Text(item.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) })
        } } },
        snackbarHost = { SnackbarHost(snackbar) }
    ) { padding ->
        NavHost(navController = nav, startDestination = "dashboard", modifier = Modifier.padding(padding)) {
            composable("dashboard") { val monitoring by viewModel.monitoring.collectAsStateWithLifecycle(); val online by viewModel.currentlyObservedIps.collectAsStateWithLifecycle(); LaunchedEffect(Unit) { viewModel.refreshMonitoringStatus() }; DashboardScreen(state, nav, importLogs, monitoring.lastConnectivityEvent, if (monitoring.enabled) monitoring.engineState.name.lowercase().replace('_', ' ') + " (" + monitoring.mode.name.lowercase() + ")" else null, online.size, onShare = { scope.launch { shareReport(viewModel.report()) } }) }
            composable("devices") { val online by viewModel.currentlyObservedIps.collectAsStateWithLifecycle(); DevicesScreen(state, nav, online) }
            composable("asset_changes") { AssetChangesScreen(viewModel, nav) }
            composable("posture") { PostureScreen(viewModel, nav) }
            composable("smart_alerts") { SmartAlertsScreen(viewModel, nav) }
            composable("audit") { AuditScreen(viewModel, nav) }
            composable("discovery") { DiscoveryScreen(state, viewModel, nav) }
            composable("discovery_results/{id}") { entry -> DiscoveryResultsScreen(viewModel, entry.arguments?.getString("id")?.toLongOrNull(), nav) }
            composable("incidents") { IncidentsScreen(state, nav, viewModel) }
            composable("reports") { ReportsScreen(state, onShare = { scope.launch { shareReport(viewModel.report()) } }) }
            composable("settings") { SettingsScreen(state, viewModel) }
            composable("analyst") { AnalystScreen(viewModel, nav) }
            composable("name_devices") { GuidedNamingScreen(state, viewModel, nav) }
            composable("device/{id}") { entry -> DeviceDetail(state.assets.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, viewModel, nav) }
            composable("finding/{id}") { entry -> IncidentDetail(state.findings.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, nav) }
            composable("incident_record/{id}") { entry -> CorrelatedIncidentDetail(state.incidents.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, nav) }
            composable("session/{id}") { entry -> DiscoverySessionDetail(state.sessions.firstOrNull { it.id == entry.arguments?.getString("id")?.toLongOrNull() }, nav) }
        }
    }
}

@Composable private fun DashboardScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, nav: NavHostController, importLogs: () -> Unit, connectivity: String?, engine: String?, onlineCount: Int, onShare: () -> Unit) {
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { Text(state.businessName, color = SecondaryText, style = MaterialTheme.typography.titleSmall) }
        item { MonitoringStatusCard(state.scanning, state.lastScan, connectivity, engine) }
        item { SectionHeader("Security overview") }
        item { Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            CyberGuardMetricCard("Online in latest check", onlineCount.toString(), Cyan, Modifier.weight(1f)) { nav.navigate("devices") }
            CyberGuardMetricCard("New devices", state.findings.count { it.type == FindingType.NEW_DEVICE }.toString(), Amber, Modifier.weight(1f)) { nav.navigate("incidents") }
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
        item { SectionHeader("Quick actions") }
        item { QuickActionCard("Start authorised discovery", "Review the approved private subnet before probing.", { nav.navigate("discovery") }) }
        item { QuickActionCard("Import Suricata EVE JSONL", "Select an authorised local sensor export.", importLogs) }
        item { QuickActionCard("Generate security report", "Create a local report and share through Android.", onShare) }
        item { SectionHeader("Recent findings", "View all") { nav.navigate("incidents") } }
        item { ActivityTimeline(state.findings) { nav.navigate("finding/" + it.id) } }
        item { NetworkCoverageCard() }
    }
}

@Composable private fun DevicesScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, nav: NavHostController, onlineIps: Set<String>) {
    var filter by rememberSaveable { mutableStateOf("All") }
    val choices = listOf("All", ai.cyberguard.mobile.security.AssetInventoryFilter.ONLINE, "Trusted", "Review", "Recent", "Not observed")
    val filtered = ai.cyberguard.mobile.security.AssetInventoryFilter.apply(filter, state.assets, onlineIps)
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { SectionHeader("Asset inventory") }
        item { Text("All recorded observations are retained for record-keeping. \"Online\" shows only endpoints that responded in the latest completed check.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        item { OutlinedButton(onClick = { nav.navigate("asset_changes") }, modifier = Modifier.fillMaxWidth()) { Text("View asset changes") } }
        if (state.assets.any { !it.trusted }) {
            item { OutlinedButton(onClick = { nav.navigate("name_devices") }, modifier = Modifier.fillMaxWidth().testTag("name_devices_entry")) { Text("Name your devices (" + state.assets.count { !it.trusted } + " to name)") } }
        }
        item { ScrollableTabRow(selectedTabIndex = choices.indexOf(filter)) { choices.forEachIndexed { index, title -> Tab(selected = filter == title, onClick = { filter = title }, text = { Text(title) }) } } }
        if (filtered.isEmpty()) item { EmptyState("No matching assets", "Assets appear after an approved discovery run.") }
        else items(filtered, key = { it.id }) { DeviceStatusCard(it) { nav.navigate("device/" + it.id) } }
    }
}

@Composable private fun AuditScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val events by viewModel.auditEvents.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Security audit") }
        item { Text("Append-only local record of supported observations and operator actions. Local database integrity is not proof against full device compromise.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (events.isEmpty()) item { EmptyState("No audit events", "New discovery completions and supported operator actions are recorded here.") }
        else items(events, key = { it.id }) { event ->
            ElevatedCard(Modifier.fillMaxWidth().testTag("audit_event_" + event.id)) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(event.category.name.replace('_', ' '), style = MaterialTheme.typography.titleSmall)
                    Text(event.summary, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text(event.evidenceReference ?: event.sourceRecordId ?: "No source reference", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}

@Composable private fun SmartAlertsScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val alerts by viewModel.smartAlerts.collectAsStateWithLifecycle()
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Security alerts") }
        item { Text("Alerts are evidence-backed observations. They do not establish compromise or prove an endpoint is unsafe.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (alerts.isEmpty()) item { EmptyState("No security alerts", "No evidence-backed alert decisions are stored locally.") }
        else items(alerts, key = { it.id }) { alert ->
            ElevatedCard(Modifier.fillMaxWidth().testTag("smart_alert_" + alert.id)) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                    Text(alert.title, style = MaterialTheme.typography.titleSmall)
                    Text(alert.severity.name, color = if (alert.severity == SmartAlertSeverity.HIGH) Critical else Amber)
                    Text(alert.detail, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                    Text("Evidence: " + alert.evidenceReference, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                    if (!alert.acknowledged) OutlinedButton(onClick = { viewModel.acknowledgeSmartAlert(alert.id) }) { Text("Acknowledge") }
                }
            }
        }
    }
}

@Composable private fun PostureScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val history by viewModel.postureSnapshots.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { if (posture == null) viewModel.refreshPosture() }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Security posture") }
        item { Text("Evidence-based posture assessment — not a certification, proof of safety, or probability of attack.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        posture?.let { assessment ->
            item { ElevatedCard(Modifier.fillMaxWidth().testTag("posture_summary")) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                Text(assessment.assessedScore?.let { "Assessed score: " + it + "/100" } ?: "Insufficient evidence", style = MaterialTheme.typography.headlineSmall)
                Text("Assessment coverage: " + assessment.coveragePercent + "% · " + assessment.unknownCount + " unknown · " + assessment.attentionCount + " need attention", color = SecondaryText)
                Text("Policy " + assessment.policyVersion + " · weights: Asset visibility 20%, monitoring 25%, findings 20%, incidents 15%, business controls 20%.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                Button(onClick = { viewModel.refreshPosture() }, modifier = Modifier.fillMaxWidth()) { Text("Run assessment") }
            } } }
            item { SectionHeader("Priority actions") }
            if (assessment.recommendations.isEmpty()) item { EmptyState("No priority actions", "This does not establish that the business is secure; review coverage limitations.") }
            else items(assessment.recommendations, key = { it.controlId }) { recommendation ->
                ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card)) {
                    Text(recommendation.controlId + " · " + recommendation.reason, style = MaterialTheme.typography.titleSmall)
                    Text(recommendation.action, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                } }
            }
            item { SectionHeader("Controls") }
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
    val filtered = changes.filter { change ->
        when (filter) {
            "Newly observed" -> change.category == AssetChangeCategory.NEW_OBSERVATION
            "Not observed" -> change.category == AssetChangeCategory.ENDPOINT_NOT_OBSERVED
            "Service" -> change.category == AssetChangeCategory.SERVICE_OBSERVED || change.category == AssetChangeCategory.SERVICE_NOT_OBSERVED
            "Reobserved" -> change.category == AssetChangeCategory.ENDPOINT_REOBSERVED
            "Unacknowledged" -> !change.acknowledged
            else -> true
        }
    }
    LazyColumn(
        contentPadding = PaddingValues(CyberGuardSpacing.screen),
        verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)
    ) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { SectionHeader("Asset changes") }
        item {
            Text(
                "CyberGuard compares authorised TCP observations. A device or port not responding does not prove it is offline or secure.",
                color = SecondaryText,
                style = MaterialTheme.typography.bodySmall
            )
        }
        item {
            ScrollableTabRow(selectedTabIndex = listOf("All", "Newly observed", "Not observed", "Service", "Reobserved", "Unacknowledged").indexOf(filter)) {
                listOf("All", "Newly observed", "Not observed", "Service", "Reobserved", "Unacknowledged").forEach { title ->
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
                        Text(change.category.name.lowercase().replace('_', ' '), style = MaterialTheme.typography.titleSmall)
                        Text(change.ipAddress, fontFamily = TechnicalFont)
                        if (change.port >= 0) Text("Approved TCP port " + change.port, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                        Text(change.explanation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                        Text("Current check #" + change.currentSessionId + " · baseline #" + change.baselineSessionId, color = SecondaryText, style = MaterialTheme.typography.labelSmall)
                        if (!change.acknowledged) OutlinedButton(onClick = { viewModel.acknowledgeAssetChange(change.id) }) { Text("Acknowledge") }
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
    val scannerComparison by viewModel.scannerComparison.collectAsStateWithLifecycle()
    val completedSession by viewModel.completedDiscoverySession.collectAsStateWithLifecycle()
    val mdnsAds by viewModel.mdnsAdvertisements.collectAsStateWithLifecycle()
    LaunchedEffect(completedSession) {
        completedSession?.let { sessionId ->
            viewModel.consumeCompletedDiscoveryNavigation()
            nav.navigate("discovery_results/" + sessionId)
        }
    }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { SectionHeader("Check your network") }
        item {
            val networkContext = remember(state.scanning) { viewModel.localNetworkContext() }
            ElevatedCard(Modifier.fillMaxWidth().testTag("network_context_card")) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text("This device's network", style = MaterialTheme.typography.titleSmall)
                Text("Wi-Fi: " + (networkContext.ssid ?: "not connected") + " · IP: " + (networkContext.ipAddress ?: "unknown"), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                Text("Gateway: " + (networkContext.gateway ?: "unknown") + " · DNS: " + networkContext.dnsServers.joinToString().ifBlank { "unknown" }, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
                Text("Evidence about this handset's attachment only; it does not enumerate other LAN clients.", color = SecondaryText, style = MaterialTheme.typography.labelSmall)
            } }
        }
        item {
            val suggested = remember(state.scanning) { viewModel.localNetworkContext().suggestedScope }
            Button(
                onClick = { scope = suggested!!; confirm = true },
                enabled = !state.scanning && suggested != null,
                modifier = Modifier.fillMaxWidth().testTag("quick_scan_button")
            ) { Text(if (state.scanning) "Check running…" else "Check my business network") }
            if (suggested == null) Text("Join the business Wi-Fi first; CyberGuard will then suggest the right range automatically.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        }
        item { state.lastScan?.let { ElevatedCard(Modifier.fillMaxWidth()) { Text(it, Modifier.padding(CyberGuardSpacing.card), style = MaterialTheme.typography.bodyMedium) } } }
        item {
            var showAdvanced by rememberSaveable { mutableStateOf(false) }
            TextButton(onClick = { showAdvanced = !showAdvanced }, modifier = Modifier.testTag("advanced_toggle")) { Text(if (showAdvanced) "Hide advanced options" else "Advanced: choose a specific range") }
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
                    OutlinedTextField(value = scope, onValueChange = { scope = it }, modifier = Modifier.fillMaxWidth().testTag("approved_subnet_input"), label = { Text("Approved private range") }, placeholder = { Text("192.168.1.0/24") }, singleLine = true)
                    OutlinedButton(onClick = { confirm = true }, enabled = !state.scanning, modifier = Modifier.fillMaxWidth()) { Text("Approve and check this range") }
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
    if (confirm) AlertDialog(
        onDismissRequest = { confirm = false },
        title = { Text("Allow this check?") },
        text = { Text(ai.cyberguard.mobile.security.PlainEnglishPresenter.consentText(remember(confirm) { viewModel.localNetworkContext().ssid })) },
        confirmButton = { TextButton(onClick = { confirm = false; viewModel.startDiscovery(scope) }, modifier = Modifier.testTag("consent_approve")) { Text("Allow") } },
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
        item { ElevatedCard(Modifier.fillMaxWidth().testTag("results_plain_summary")) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
            Text(ai.cyberguard.mobile.security.PlainEnglishPresenter.resultsSummary(results), style = MaterialTheme.typography.titleSmall)
            ai.cyberguard.mobile.security.PlainEnglishPresenter.changesSummary(results)?.let { Text(it, color = Amber, style = MaterialTheme.typography.bodyMedium) }
            Text(ai.cyberguard.mobile.security.PlainEnglishPresenter.coverageNote(results), color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        } } }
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
        item { SectionHeader("Investigation queue") }
        if (state.incidents.isNotEmpty()) {
            item { Text("Correlated incidents", style = MaterialTheme.typography.titleSmall, color = SecondaryText) }
            items(state.incidents, key = { it.id }) { incident ->
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                            Text(incident.title, modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                            SeverityBadge(incident.severity)
                        }
                        Text(incident.status.name.lowercase().replace('_', ' '), color = Cyan, style = MaterialTheme.typography.labelMedium)
                        Text(incident.interpretation, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                        Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                            TextButton(onClick = { viewModel.openAnalyst(incident.id); nav.navigate("analyst") }) { Text("Investigate evidence") }
                            if (incident.status != IncidentStatus.INVESTIGATING) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.INVESTIGATING, "Operator began investigation") }) { Text("Investigate") }
                            if (incident.status != IncidentStatus.RESOLVED) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.RESOLVED, "Operator resolved incident") }) { Text("Resolve") }
                            if (incident.status != IncidentStatus.FALSE_POSITIVE) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.FALSE_POSITIVE, "Classified by operator") }) { Text("False positive") }
                            if (incident.status == IncidentStatus.RESOLVED || incident.status == IncidentStatus.FALSE_POSITIVE) TextButton(onClick = { viewModel.updateIncidentStatus(incident, IncidentStatus.INVESTIGATING, "Reopened by operator") }) { Text("Reopen") }
                        }
                    }
                }
            }
        }
        item { ScrollableTabRow(selectedTabIndex = (severity?.let { FindingSeverity.entries.indexOf(it) } ?: -1) + 1) { Tab(selected = severity == null, onClick = { severity = null }, text = { Text("All") }); FindingSeverity.entries.forEach { s -> Tab(selected = severity == s, onClick = { severity = s }, text = { Text(s.name) }) } } }
        if (findings.isEmpty()) item { EmptyState("No matching findings", "Imported sensor alerts and discovery changes appear here.") }
        else items(findings, key = { it.id }) { IncidentCard(it) { nav.navigate("finding/" + it.id) } }
    }
}

@Composable private fun AnalystScreen(viewModel: CyberGuardViewModel, nav: NavHostController) {
    val messages by viewModel.analystMessages.collectAsStateWithLifecycle()
    val conversations by viewModel.analystSessions.collectAsStateWithLifecycle()
    var draft by rememberSaveable { mutableStateOf("") }
    var showHistory by rememberSaveable { mutableStateOf(false) }
    val suggestions = listOf("What security findings do we have?", "Which devices need ownership review?", "What is our monitoring coverage?")
    Column(Modifier.fillMaxSize().padding(CyberGuardSpacing.screen).imePadding(), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") }
            Column(Modifier.weight(1f)) {
                Text("Security Investigation", style = MaterialTheme.typography.titleLarge)
                Text("Deterministic offline analysis · local records only", style = MaterialTheme.typography.bodySmall, color = SecondaryText)
            }
            IconButton(onClick = { viewModel.newAnalystConversation() }) { Icon(Icons.Default.Add, "New conversation") }
            IconButton(onClick = { viewModel.clearActiveAnalystConversation() }) { Icon(Icons.Default.DeleteSweep, "Clear messages") }
        }
        if (conversations.isNotEmpty()) {
            TextButton(onClick = { showHistory = true }) { Text("Conversation history (" + conversations.size + ")") }
        }
        if (messages.isEmpty()) {
            ElevatedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                    Text("Ask about evidence already stored on this phone.", style = MaterialTheme.typography.titleSmall)
                    Text("Answers are produced by deterministic rules over local audit, discovery and incident records — never by a generative model.", style = MaterialTheme.typography.bodySmall, color = SecondaryText)
                    suggestions.forEach { suggestion -> TextButton(onClick = { viewModel.askAnalyst(suggestion) }) { Text(suggestion) } }
                }
            }
        }
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            items(messages, key = { it.id }) { message ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("analyst_message_" + message.role), colors = CardDefaults.elevatedCardColors(containerColor = if (message.role == "user") Elevated else Surface)) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                        Text(if (message.role == "user") "You" else "CyberGuard Analyst", style = MaterialTheme.typography.labelMedium, color = if (message.role == "user") Cyan else SecurityGreen)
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
            OutlinedTextField(value = draft, onValueChange = { draft = it }, modifier = Modifier.weight(1f).testTag("analyst_question_input"), placeholder = { Text("Ask about local security observations") }, maxLines = 3)
            IconButton(modifier = Modifier.testTag("analyst_send"), onClick = { viewModel.askAnalyst(draft); draft = "" }, enabled = draft.isNotBlank()) { Icon(Icons.Default.Send, "Send") }
        }
    }
}

@Composable private fun CorrelatedIncidentDetail(incident: IncidentEntity?, nav: NavHostController) {
    if (incident == null) { EmptyState("Incident unavailable", "The referenced incident is no longer stored locally."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text(incident.title, style = MaterialTheme.typography.headlineSmall) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Status: " + incident.status.name.lowercase().replace('_', ' '), color = Cyan)
            Text("Observed: " + incident.eventCount + " correlated event(s)", style = MaterialTheme.typography.bodyMedium)
            Text("Evidence: " + incident.evidence, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall)
            Text("Interpretation: " + incident.interpretation, style = MaterialTheme.typography.bodySmall)
            Text("Limitation: Correlated alerts do not confirm a compromise.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        } } }
    }
}

@Composable private fun DiscoverySessionDetail(session: DiscoverySessionEntity?, nav: NavHostController) {
    if (session == null) { EmptyState("Discovery session unavailable", "The referenced session is no longer stored locally."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text("Discovery session", style = MaterialTheme.typography.headlineSmall) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text(session.scope, fontFamily = TechnicalFont, style = MaterialTheme.typography.titleSmall)
            Text(session.status.name.lowercase() + " · " + session.checkedHosts + " checked · " + session.reachableHosts + " reachable", style = MaterialTheme.typography.bodyMedium)
            Text(session.limitations, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            session.error?.let { Text(it, color = Critical, style = MaterialTheme.typography.bodySmall) }
        } } }
    }
}

@Composable private fun ReportsScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, onShare: () -> Unit) {
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { SectionHeader("Local reports") }
        item { Text("Reports use only device inventory, recorded findings, and imported IDS events stored locally on this phone.", color = SecondaryText) }
        item { CyberGuardMetricCard("Report scope", state.assets.size.toString() + " assets", Cyan, Modifier.fillMaxWidth()) }
        item { Button(onClick = onShare, modifier = Modifier.fillMaxWidth()) { Icon(Icons.Default.Share, null); Spacer(Modifier.width(CyberGuardSpacing.xs)); Text("Generate and share report") } }
        item { NetworkCoverageCard() }
    }
}

@Composable private fun SettingsScreen(state: ai.cyberguard.mobile.ui.viewmodel.SecurityUiState, viewModel: CyberGuardViewModel) {
    val monitoring by viewModel.monitoring.collectAsStateWithLifecycle()
    LaunchedEffect(Unit) { viewModel.refreshMonitoringStatus() }
    var name by rememberSaveable(state.businessName) { mutableStateOf(state.businessName) }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.md)) {
        item { SectionHeader("Settings") }
        item { OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Business name") }, modifier = Modifier.fillMaxWidth(), singleLine = true) }
        item { Button(onClick = { viewModel.saveBusinessName(name) }) { Text("Save business profile") } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Monitoring", style = MaterialTheme.typography.titleSmall)
            Text("Best-effort scheduled checks or an explicitly started dedicated session. Neither is guaranteed continuous monitoring; Android may defer or stop work.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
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
        item { SectionHeader("Name your devices") }
        item { Text("Naming a device means \"this is mine\". It helps CyberGuard tell you when something unfamiliar appears later. It does not prove a device is safe.", color = SecondaryText, style = MaterialTheme.typography.bodySmall) }
        if (devices.isEmpty()) {
            item { EmptyState("Everything is named", "New devices that appear later will show up here for naming.") }
        } else {
            items(devices, key = { it.id }) { asset ->
                ElevatedCard(Modifier.fillMaxWidth().testTag("naming_" + asset.id)) {
                    Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
                        Text(asset.hostname ?: asset.ipAddress, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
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
                            ) { Text("This is mine") }
                        }
                    }
                }
            }
        }
    }
}

@Composable private fun DeviceDetail(asset: AssetEntity?, viewModel: CyberGuardViewModel, nav: NavHostController) {
    if (asset == null) { EmptyState("Asset unavailable", "This asset may have been removed."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Text(asset.userName ?: asset.hostname ?: asset.ipAddress, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold) }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
            Text("Observed IP: " + asset.ipAddress); Text("Hostname: " + (asset.hostname ?: "Not available")); Text("Reachable services: " + asset.services.ifBlank { "None observed" }); Text("Discovery method: " + asset.discoveryMethod); Text("Identity confidence: " + asset.confidence + "%")
            Text("Observed facts do not establish persistent physical identity.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        } } }
        item { Button(onClick = { viewModel.setTrusted(asset, !asset.trusted) }) { Text(if (asset.trusted) "Remove trusted designation" else "Mark as trusted") } }
    }
}

@Composable private fun IncidentDetail(finding: FindingEntity?, nav: NavHostController) {
    if (finding == null) { EmptyState("Finding unavailable", "It may have been resolved or removed."); return }
    LazyColumn(contentPadding = PaddingValues(CyberGuardSpacing.screen), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { IconButton(onClick = { nav.popBackStack() }) { Icon(Icons.Default.ArrowBack, "Back") } }
        item { Row { Text(finding.title, modifier = Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold); SeverityBadge(finding.severity) } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { Text("Observation summary", fontWeight = FontWeight.SemiBold); Text(finding.detail); Text("Evidence: " + finding.evidence.ifBlank { "Local finding record" }, color = SecondaryText, style = MaterialTheme.typography.bodySmall) } } }
        item { ElevatedCard(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { Text("Security Analysis", fontWeight = FontWeight.SemiBold, color = Purple); Text("This deterministic analysis recommends validating source evidence and confirming asset ownership before containment or remediation.", color = SecondaryText) } } }
        item { NetworkCoverageCard() }
    }
}