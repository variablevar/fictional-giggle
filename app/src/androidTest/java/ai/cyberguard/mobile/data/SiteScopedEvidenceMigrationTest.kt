package ai.cyberguard.mobile.data

import androidx.room.testing.MigrationTestHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SiteScopedEvidenceMigrationTest {
    @get:Rule val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SecurityDatabase::class.java,
        emptyList(),
        FrameworkSQLiteOpenHelperFactory()
    )

    @Test fun migrate15To16PreservesEvidenceAndScopesItToTheLegacySite() {
        val name = "migration_15_16.db"
        helper.createDatabase(name, 15).apply {
            execSQL("INSERT INTO site_profiles (id, displayName, createdAt, updatedAt, isLegacy) VALUES (2, 'Second site', 1, 1, 0)")
            execSQL("INSERT INTO security_events (dedupeKey, sourceTimestamp, signatureId, signature, severity, sourceIp, destinationIp, sensor, rawReference, eventType, sourcePort, destinationPort, protocol, originalPriority) VALUES ('dedupe-1', '2026-01-01T00:00:00Z', '42', 'Test rule', 'HIGH', '10.0.0.2', '10.0.0.3', 'fixture', 'fixture', 'alert', 1234, 443, 'TCP', 2)")
            execSQL("INSERT INTO incidents (correlationKey, severity, title, eventCount, firstSeen, lastSeen, evidence, interpretation, confidence, recommendedAction, status, notes) VALUES ('42|10.0.0.2:1234|10.0.0.3:443', 'HIGH', 'Test rule', 1, 1, 2, '1', 'Unverified fixture', 'Low', 'Review', 'NEW', '')")
            execSQL("INSERT INTO incident_history (incidentId, fromStatus, toStatus, note, changedAt) VALUES (1, NULL, 'NEW', 'Created', 1)")
            execSQL("INSERT INTO smart_alerts (ruleId, category, severity, title, detail, evidenceReference, endpointIp, createdAt, acknowledged, notifiedAt) VALUES ('new_endpoint_v1', 'NEW_ENDPOINT', 'WARNING', 'New endpoint', 'Review', 'asset_change:1', '10.0.0.2', 1, 0, NULL)")
            execSQL("INSERT INTO security_posture_snapshots (assessedAt, policyVersion, assessedScore, coveragePercent, passCount, attentionCount, unknownCount, staleCount, categorySummary) VALUES (1, 'v1', 50, 100, 8, 4, 4, 0, 'summary')")
            close()
        }
        val db = helper.runMigrationsAndValidate(name, 16, true, SecurityDatabase.migration15To16)

        db.query("SELECT siteId, dedupeKey FROM security_events").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
            assertEquals("dedupe-1", it.getString(1))
        }
        db.query("SELECT siteId FROM incidents").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
        }
        db.query("SELECT siteId FROM incident_history").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
        }
        db.query("SELECT siteId FROM smart_alerts").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
        }
        db.query("SELECT siteId, assessedScore FROM security_posture_snapshots").use {
            assertTrue(it.moveToFirst())
            assertEquals(1, it.getLong(0))
            assertEquals(50, it.getInt(1))
        }

        // The same imported evidence dedupe key is independent per site.
        db.execSQL("INSERT INTO security_events (siteId, dedupeKey, sourceTimestamp, signatureId, signature, severity, sourceIp, destinationIp, sensor, rawReference, eventType, sourcePort, destinationPort, protocol, originalPriority) VALUES (2, 'dedupe-1', '2026-01-01T00:00:00Z', '42', 'Test rule', 'HIGH', '10.0.0.2', '10.0.0.3', 'fixture', 'fixture', 'alert', 1234, 443, 'TCP', 2)")
        db.execSQL("INSERT OR IGNORE INTO security_events (siteId, dedupeKey, sourceTimestamp, signatureId, signature, severity, sourceIp, destinationIp, sensor, rawReference, eventType, sourcePort, destinationPort, protocol, originalPriority) VALUES (1, 'dedupe-1', '2026-01-01T00:00:00Z', '42', 'Test rule', 'HIGH', '10.0.0.2', '10.0.0.3', 'fixture', 'fixture', 'alert', 1234, 443, 'TCP', 2)")
        db.query("SELECT COUNT(*) FROM security_events WHERE dedupeKey = 'dedupe-1'").use {
            assertTrue(it.moveToFirst())
            assertEquals(2, it.getInt(0))
        }
        db.close()
    }
}
