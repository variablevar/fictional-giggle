package ai.cyberguard.mobile.monitoring

import android.app.NotificationManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DedicatedMonitoringServiceTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val store get() = MonitoringStatusStore(context)
    private val scans = AtomicInteger(0)
    private lateinit var savedPrefs: Map<String, *>

    @Before fun setUp() {
        val prefs = context.getSharedPreferences("cg_local_events", android.content.Context.MODE_PRIVATE)
        savedPrefs = prefs.all.toMap()
        scans.set(0)
        DedicatedMonitoringService.scanRunner = { scans.incrementAndGet(); Unit }
        DedicatedMonitoringService.intervalOverrideMillis = 300L
    }

    @After fun tearDown() = runBlocking {
        context.startService(DedicatedMonitoringService.stopIntent(context))
        withTimeout(5_000L) {
            while (MonitoringStatusStore(context).engineState != MonitoringEngineState.STOPPED) delay(50L)
        }
        val prefs = context.getSharedPreferences("cg_local_events", android.content.Context.MODE_PRIVATE)
        val editor = prefs.edit()
        savedPrefs.forEach { (key, value) ->
            when (value) {
                is String -> editor.putString(key, value)
                is Long -> editor.putLong(key, value)
                is Int -> editor.putInt(key, value)
                is Boolean -> editor.putBoolean(key, value)
                is Float -> editor.putFloat(key, value)
                null -> editor.remove(key)
            }
        }
        editor.apply()
        Unit
    }

    @Test fun dedicatedSessionStartsScansAndStopsCleanly() = runBlocking {
        context.startForegroundService(DedicatedMonitoringService.startIntent(context, 15L))

        withTimeout(10_000L) { while (scans.get() == 0) delay(50L) }
        withTimeout(10_000L) {
            while (MonitoringStatusStore(context).engineState != MonitoringEngineState.ACTIVE) delay(50L)
        }
        assertEquals(MonitoringMode.DEDICATED, store.mode)
        assertTrue(store.lastSuccessAt > 0)

        val manager = context.getSystemService(NotificationManager::class.java)
        assertNotNull(manager.getNotificationChannel(DedicatedMonitoringService.CHANNEL_ID))

        context.startService(DedicatedMonitoringService.stopIntent(context))
        withTimeout(5_000L) {
            while (MonitoringStatusStore(context).engineState != MonitoringEngineState.STOPPED) delay(50L)
        }
        assertEquals(MonitoringMode.NONE, store.mode)
    }
}
