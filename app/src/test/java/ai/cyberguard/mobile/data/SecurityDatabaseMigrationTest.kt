package ai.cyberguard.mobile.data

import androidx.sqlite.db.SupportSQLiteDatabase
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityDatabaseMigrationTest {
    @Test
    fun migration4To5PreservesHistoricMessagesWithDeterministicOrigin() {
        val statements = mutableListOf<String>()
        val database = Proxy.newProxyInstance(
            SupportSQLiteDatabase::class.java.classLoader,
            arrayOf(SupportSQLiteDatabase::class.java)
        ) { _, method, arguments ->
            if (method.name == "execSQL") {
                statements += arguments?.firstOrNull() as String
            }
            null
        } as SupportSQLiteDatabase

        SecurityDatabase.migration4To5.migrate(database)

        assertEquals(1, statements.size)
        assertTrue(statements.single().contains("ALTER TABLE analyst_messages ADD COLUMN origin"))
        assertTrue(statements.single().contains("DEFAULT 'DETERMINISTIC'"))
        assertFalse(statements.single().contains("DROP TABLE"))
    }
}
