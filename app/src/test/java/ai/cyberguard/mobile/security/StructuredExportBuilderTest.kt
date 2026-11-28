package ai.cyberguard.mobile.security

import ai.cyberguard.mobile.data.AssessmentSessionEntity
import ai.cyberguard.mobile.data.ImportedInventoryEntity
import org.junit.Assert.assertTrue
import org.junit.Test

class StructuredExportBuilderTest {
 @Test fun includesAssessmentBoundaryAndLimitation() {
  val jsonl = StructuredExportBuilder.jsonl(AssessmentSessionEntity(id=1,businessName="Site",scope="192.168.1.0/24",approvedAt=1), emptyList(), emptyList())
  assertTrue(jsonl.contains("192.168.1.0/24"))
  assertTrue(jsonl.contains("not complete network visibility"))
 }
 @Test fun importedInventoryStaysASeparateRecordInBothFormats() {
  val row = ImportedInventoryEntity(batchId="batch-1", provider="Router CSV", sourceRow=2, ipAddress="192.168.1.10", declaredName="Bar till", importedAt=1)
  val jsonl = StructuredExportBuilder.jsonl(null, emptyList(), emptyList(), listOf(row))
  val csv = StructuredExportBuilder.csv(null, emptyList(), emptyList(), listOf(row))
  assertTrue(jsonl.contains("\"record_type\":\"imported_inventory\""))
  assertTrue(jsonl.contains("not identity proof"))
  assertTrue(csv.contains("\"imported_inventory\""))
  assertTrue(csv.contains("not identity proof"))
 }
 @Test fun csvQuotesValuesAndIncludesLimitation() {
  val csv = StructuredExportBuilder.csv(AssessmentSessionEntity(id=1,businessName="Site",scope="192.168.1.0/24",approvedAt=1), emptyList(), emptyList())
  assertTrue(csv.contains("\"192.168.1.0/24\""))
  assertTrue(csv.contains("not complete network visibility"))
 }
}
