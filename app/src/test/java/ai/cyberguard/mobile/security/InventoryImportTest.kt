package ai.cyberguard.mobile.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class InventoryImportTest {
    @Test fun previewsDeclaredRowsWithoutClaimingIdentity() {
        val preview = InventoryImport.previewCsv("IP Address,Device Name,MAC Address,Status\n192.168.1.10,\"Bar till, front\",00:11:22:33:44:55,online\nnot-an-ip,Unknown,,", "Router CSV")
        assertEquals(1, preview.accepted.size)
        assertEquals("Bar till, front", preview.accepted.single().declaredName)
        assertEquals(listOf(3), preview.rejectedRows)
        assertTrue(preview.limitation.contains("does not prove device identity"))
    }

    @Test fun rejectsFilesWithoutAnAddressColumn() {
        val preview = InventoryImport.previewCsv("Name,Status\nPrinter,online", "AP CSV")
        assertTrue(preview.accepted.isEmpty())
        assertEquals(listOf(2), preview.rejectedRows)
    }
}
