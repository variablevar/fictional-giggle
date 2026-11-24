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
import ai.cyberguard.mobile.ui.navigation.CyberGuardApp
import ai.cyberguard.mobile.ui.theme.CyberGuardTheme
import ai.cyberguard.mobile.ui.viewmodel.CyberGuardViewModel

class MainActivity : ComponentActivity() {
    private val viewModel: CyberGuardViewModel by viewModels()
    private val importDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(viewModel::importEvents)
    }
    private val importModelDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri?.let(viewModel::importLocalModel)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        ai.cyberguard.mobile.monitoring.ConnectivityEventMonitor.start(this)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 101)
        }
        setContent {
            CyberGuardTheme {
                CyberGuardApp(
                    viewModel = viewModel,
                    importLogs = { importDocument.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    importModel = { importModelDocument.launch(arrayOf("application/octet-stream", "application/gguf", "*/*")) },
                    shareReport = ::shareReport
                )
            }
        }
    }

    private fun shareReport(report: String) {
        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "CyberGuard AI local report")
            putExtra(Intent.EXTRA_TEXT, report)
        }, "Share CyberGuard report"))
    }
}