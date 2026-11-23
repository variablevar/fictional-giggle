package ai.cyberguard.mobile.telemetry

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import ai.cyberguard.mobile.data.TelemetrySourceEntity
import java.net.URL
import javax.net.ssl.HttpsURLConnection

data class TelemetryHealth(val connected: Boolean, val detail: String, val lastSuccessAt: Long? = null)
data class TelemetryFetchResult(val lines: List<String>, val health: TelemetryHealth)

interface TelemetryConnector {
    suspend fun connect(endpoint: String, pairingToken: String): TelemetryHealth
    suspend fun disconnect()
    suspend fun testConnection(): TelemetryHealth
    suspend fun fetchEvents(limit: Int = 500): TelemetryFetchResult
    suspend fun getHealth(): TelemetryHealth
}

/** HTTPS polling connector for an explicitly paired Suricata collector. It never opens a LAN listener. */
class SuricataHttpsConnector(context: Context) : TelemetryConnector {
    private val preferences = EncryptedSharedPreferences.create(
        context, "telemetry_secrets",
        MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    override suspend fun connect(endpoint: String, pairingToken: String): TelemetryHealth {
        val url = runCatching { URL(endpoint) }.getOrNull()
            ?: return TelemetryHealth(false, "Endpoint is not a valid URL.")
        if (url.protocol != "https") return TelemetryHealth(false, "Only HTTPS collector endpoints are accepted.")
        if (pairingToken.isBlank()) return TelemetryHealth(false, "A pairing token is required.")
        preferences.edit().putString("endpoint", endpoint).putString("token", pairingToken).apply()
        return testConnection()
    }

    override suspend fun disconnect() {
        preferences.edit().clear().apply()
    }

    override suspend fun testConnection(): TelemetryHealth {
        val endpoint = preferences.getString("endpoint", null) ?: return TelemetryHealth(false, "No paired telemetry source.")
        return request(endpoint, false).second
    }

    override suspend fun fetchEvents(limit: Int): TelemetryFetchResult {
        val endpoint = preferences.getString("endpoint", null) ?: return TelemetryFetchResult(emptyList(), TelemetryHealth(false, "No paired telemetry source."))
        val (body, health) = request(endpoint + if (endpoint.contains("?")) "&limit=${limit.coerceIn(1, 500)}" else "?limit=${limit.coerceIn(1, 500)}", true)
        return TelemetryFetchResult(body.lineSequence().filter { it.isNotBlank() }.take(500).toList(), health)
    }

    override suspend fun getHealth(): TelemetryHealth = testConnection()

    private fun request(endpoint: String, readBody: Boolean): Pair<String, TelemetryHealth> = try {
        val connection = (URL(endpoint).openConnection() as HttpsURLConnection).apply {
            connectTimeout = 8_000
            readTimeout = 12_000
            requestMethod = "GET"
            setRequestProperty("Authorization", "Bearer " + preferences.getString("token", ""))
            setRequestProperty("Accept", "application/x-ndjson, application/json")
        }
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                "" to TelemetryHealth(false, "Collector returned HTTP $code")
            } else {
                val content = if (readBody) connection.inputStream.bufferedReader().use { reader -> reader.readText() } else ""
                content to TelemetryHealth(true, "HTTPS collector reachable", System.currentTimeMillis())
            }
        } finally {
            connection.disconnect()
        }
    } catch (e: Exception) {
        "" to TelemetryHealth(false, "Collector connection failed: ${e.javaClass.simpleName}")
    }
}