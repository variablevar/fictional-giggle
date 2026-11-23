package ai.cyberguard.mobile.monitoring

import android.Manifest
import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

object FindingNotifier {
    private const val channelId = "security_findings"
    @SuppressLint("MissingPermission")
    fun notify(context: Context, title: String, detail: String) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(channelId, "Security findings", NotificationManager.IMPORTANCE_DEFAULT))
        manager.notify((System.currentTimeMillis() and 0xfffffff).toInt(), NotificationCompat.Builder(context, channelId)
            .setSmallIcon(android.R.drawable.stat_notify_error).setContentTitle(title).setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail)).setAutoCancel(true).build())
    }
}