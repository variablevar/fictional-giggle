package ai.cyberguard.mobile

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import ai.cyberguard.mobile.ui.navigation.CyberGuardApp
import ai.cyberguard.mobile.ui.theme.CyberGuardTheme
import ai.cyberguard.mobile.ui.viewmodel.CyberGuardViewModel

class MainActivity : ComponentActivity() {
    private val viewModel: CyberGuardViewModel by viewModels()
    private var openSmartAlertId by mutableStateOf<Long?>(null)
    private var openSmartAlertNonce by mutableStateOf(0)
    private val importDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(viewModel::importEvents)
    }
    private val requestNotificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        ai.cyberguard.mobile.monitoring.ConnectivityEventMonitor.start(this)
        handleNotificationIntent(intent)
        setContent {
            CyberGuardTheme {
                CyberGuardApp(
                    viewModel = viewModel,
                    importLogs = { importDocument.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    shareReport = ::shareReport,
                    shareStructuredExport = ::shareStructuredExport,
                    shareCsvExport = ::shareCsvExport,
                    shareFeedback = ::shareFeedback,
                    openSmartAlertId = openSmartAlertId,
                    openSmartAlertNonce = openSmartAlertNonce,
                    requestNotificationPermission = {
                        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                            requestNotificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleNotificationIntent(intent)
    }

    private fun handleNotificationIntent(intent: Intent?) {
        intent?.getLongExtra(ai.cyberguard.mobile.monitoring.AlertNotifier.EXTRA_SMART_ALERT_ID, -1L)
            ?.takeIf { it > 0L }
            ?.let { alertId ->
                openSmartAlertId = alertId
                openSmartAlertNonce += 1
            }
    }

    private fun shareReport(report: String) = shareText(
        subject = "CyberGuard AI local report",
        chooserTitle = "Share CyberGuard report",
        text = report
    )

    private fun shareCsvExport(export: String) = shareText(
        subject = "CyberGuard AI structured CSV export",
        chooserTitle = "Share structured CSV export",
        text = export
    )

    private fun shareStructuredExport(export: String) = shareText(
        subject = "CyberGuard AI structured JSONL export",
        chooserTitle = "Share structured JSONL export",
        text = export
    )

    private fun shareFeedback(feedback: String) = shareText(
        subject = "CyberGuard AI product feedback",
        chooserTitle = "Choose how to send feedback",
        text = feedback
    )

    private fun shareText(subject: String, chooserTitle: String, text: String) {
        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, text)
        }, chooserTitle))
    }
}