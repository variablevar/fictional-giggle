package ai.cyberguard.mobile.ui.components

import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateIntAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowForward
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import ai.cyberguard.mobile.data.*
import ai.cyberguard.mobile.ui.theme.*

private val CardShape = RoundedCornerShape(CyberGuardSpacing.radius)
private val SmallShape = RoundedCornerShape(CyberGuardSpacing.smallRadius)

@Composable fun SectionHeader(title: String, action: String? = null, onAction: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth().padding(top = CyberGuardSpacing.xs), verticalAlignment = Alignment.CenterVertically) {
        Text(title, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
        if (action != null && onAction != null) TextButton(onClick = onAction, contentPadding = PaddingValues(horizontal = CyberGuardSpacing.xs)) { Text(action, style = MaterialTheme.typography.labelLarge) }
    }
}

@Composable fun CyberGuardMetricCard(label: String, value: String, accent: Color, modifier: Modifier = Modifier, onClick: (() -> Unit)? = null) {
    val numeric = value.toIntOrNull()
    val displayed by animateIntAsState(targetValue = numeric ?: 0, animationSpec = tween(300), label = "metric")
    ElevatedCard(
        modifier = modifier.heightIn(min = 124.dp).then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated),
        elevation = CardDefaults.elevatedCardElevation(defaultElevation = 0.dp)
    ) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.SpaceBetween) {
            Text(label, color = SecondaryText, style = MaterialTheme.typography.labelMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text(if (numeric != null) displayed.toString() else value, color = accent, style = MaterialTheme.typography.displaySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable fun MonitoringStatusCard(scanning: Boolean, detail: String?, connectivity: String? = null, engine: String? = null) {
    ElevatedCard(Modifier.fillMaxWidth(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated)) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(color = (if (scanning) Amber else SecurityGreen).copy(alpha = .16f), shape = SmallShape) {
                    Text(if (scanning) "OBSERVING" else "READY", color = if (scanning) Amber else SecurityGreen, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
                }
                Spacer(Modifier.width(CyberGuardSpacing.xs))
                Text("Monitoring status", style = MaterialTheme.typography.titleSmall)
            }
            Text(detail ?: "No successful observation yet. Authorise a private scope to start.", style = MaterialTheme.typography.bodyMedium, color = SecondaryText, maxLines = 3, overflow = TextOverflow.Ellipsis)
            engine?.let { Text("Monitoring: " + it, style = MaterialTheme.typography.bodySmall, color = Cyan, maxLines = 2, overflow = TextOverflow.Ellipsis) }
            connectivity?.let { Text("Last connectivity event: " + it, style = MaterialTheme.typography.bodySmall, color = Amber, maxLines = 2, overflow = TextOverflow.Ellipsis) }
            Divider(color = Border)
            Text("Mode: approved bounded TCP checks · Sensor: imported EVE logs", style = MaterialTheme.typography.bodySmall, color = SecondaryText)
        }
    }
}

@Composable fun SeverityBadge(severity: FindingSeverity) {
    val color = when (severity) { FindingSeverity.CRITICAL, FindingSeverity.HIGH -> Critical; FindingSeverity.MEDIUM -> Amber; FindingSeverity.LOW -> Cyan; FindingSeverity.INFO -> SecurityGreen }
    Surface(color = color.copy(alpha = .16f), shape = RoundedCornerShape(50)) {
        Text(severity.name.lowercase().replaceFirstChar { it.titlecase() }, color = color, style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
    }
}

@Composable fun IncidentCard(finding: FindingEntity, onClick: () -> Unit) {
    ElevatedCard(Modifier.fillMaxWidth().clickable(onClick = onClick).animateContentSize(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated)) {
        Row(Modifier.padding(CyberGuardSpacing.card), horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm), verticalAlignment = Alignment.Top) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(finding.title, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(finding.detail, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis)
            }
            SeverityBadge(finding.severity)
        }
    }
}

@Composable fun DeviceStatusCard(asset: AssetEntity, onClick: () -> Unit) {
    ElevatedCard(Modifier.fillMaxWidth().clickable(onClick = onClick), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated)) {
        Row(Modifier.padding(CyberGuardSpacing.card), horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(asset.userName ?: asset.hostname ?: asset.ipAddress, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(asset.ipAddress, color = Cyan, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(asset.services.ifBlank { "No approved services reached" }, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            if (asset.trusted) AssistChip(onClick = onClick, label = { Text("Trusted") }) else SeverityText(asset.status)
        }
    }
}

@Composable private fun SeverityText(status: AssetStatus) = Text(status.name.lowercase().replace('_', ' '), color = if (status == AssetStatus.REACHABLE) SecurityGreen else Amber, style = MaterialTheme.typography.labelMedium)

@Composable fun EmptyState(title: String, detail: String) {
    ElevatedCard(Modifier.fillMaxWidth(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Surface)) {
        Column(Modifier.fillMaxWidth().padding(CyberGuardSpacing.lg), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(detail, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 4, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable fun NetworkCoverageCard() {
    ElevatedCard(Modifier.fillMaxWidth(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Surface)) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Text("Monitoring coverage", style = MaterialTheme.typography.titleSmall)
            Text("Observations come from bounded, approved TCP checks and imported IDS records. Android cannot passively inspect other LAN devices' traffic.", color = SecondaryText, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable fun PrimaryActionCard(title: String, detail: String, buttonLabel: String, onClick: () -> Unit) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.elevatedCardColors(containerColor = Elevated),
        elevation = CardDefaults.elevatedCardElevation(defaultElevation = 0.dp)
    ) {
        Column(
            Modifier.padding(CyberGuardSpacing.lg),
            verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)
        ) {
            Text(title, style = MaterialTheme.typography.headlineSmall)
            Text(detail, color = SecondaryText, style = MaterialTheme.typography.bodyMedium)
            Button(onClick = onClick, modifier = Modifier.fillMaxWidth()) {
                Text(buttonLabel)
                Spacer(Modifier.width(CyberGuardSpacing.xs))
                Icon(Icons.Default.ArrowForward, contentDescription = null)
            }
        }
    }
}

@Composable fun PlainLanguageEvidenceCard(
    meaning: String,
    reason: String,
    nextStep: String,
    limitation: String,
    modifier: Modifier = Modifier,
    technicalDetail: String? = null
) {
    var expanded by androidx.compose.runtime.remember { androidx.compose.runtime.mutableStateOf(false) }
    ElevatedCard(modifier.fillMaxWidth(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated)) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) {
            Row(horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Info, contentDescription = null, tint = Cyan, modifier = Modifier.size(CyberGuardSpacing.icon))
                Text(meaning, style = MaterialTheme.typography.titleSmall)
            }
            Text(reason, color = SecondaryText, style = MaterialTheme.typography.bodyMedium)
            Text(nextStep, style = MaterialTheme.typography.bodyMedium)
            Text(limitation, color = SecondaryText, style = MaterialTheme.typography.bodySmall)
            technicalDetail?.let { detail ->
                TextButton(onClick = { expanded = !expanded }, contentPadding = PaddingValues()) {
                    Text(if (expanded) "Hide technical details" else "Technical details")
                }
                if (expanded) Text(detail, color = Cyan, fontFamily = TechnicalFont, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable fun QuickActionCard(title: String, subtitle: String, onClick: () -> Unit) {
    OutlinedCard(
        Modifier.fillMaxWidth().clickable(onClick = onClick),
        shape = CardShape,
        colors = CardDefaults.outlinedCardColors(containerColor = Surface)
    ) {
        Row(
            Modifier.padding(CyberGuardSpacing.card),
            horizontalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xxs)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(subtitle, color = SecondaryText, style = MaterialTheme.typography.bodySmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
            }
            Icon(Icons.Default.ArrowForward, contentDescription = title, tint = SecondaryText)
        }
    }
}

@Composable fun ActivityTimeline(findings: List<FindingEntity>, onClick: (FindingEntity) -> Unit) {
    if (findings.isEmpty()) EmptyState("No recent activity", "Discovery changes and imported IDS observations will appear here.")
    else Column(verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.xs)) { findings.take(4).forEach { IncidentCard(it) { onClick(it) } } }
}

@Composable fun SecurityTrendChart(findings: List<FindingEntity>) {
    val counts = FindingSeverity.entries.associateWith { severity -> findings.count { it.severity == severity } }
    ElevatedCard(Modifier.fillMaxWidth(), shape = CardShape, colors = CardDefaults.elevatedCardColors(containerColor = Elevated)) {
        Column(Modifier.padding(CyberGuardSpacing.card), verticalArrangement = Arrangement.spacedBy(CyberGuardSpacing.sm)) {
            Text("Findings by severity", style = MaterialTheme.typography.titleSmall)
            FindingSeverity.entries.reversed().forEach { severity ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SeverityBadge(severity); Spacer(Modifier.width(CyberGuardSpacing.sm))
                    LinearProgressIndicator(progress = { (counts[severity] ?: 0).coerceAtMost(10) / 10f }, modifier = Modifier.weight(1f).height(6.dp), color = when(severity) { FindingSeverity.CRITICAL, FindingSeverity.HIGH -> Critical; FindingSeverity.MEDIUM -> Amber; FindingSeverity.LOW -> Cyan; FindingSeverity.INFO -> SecurityGreen }, trackColor = Navy)
                    Text((counts[severity] ?: 0).toString(), style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(start = CyberGuardSpacing.xs))
                }
            }
        }
    }
}