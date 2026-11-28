package ai.cyberguard.mobile.security

/**
 * Bounded local retention. The append-only audit ledger, findings, incidents,
 * imported inventory, site profiles, and discovery-session summaries are never
 * pruned — they are the assessment record. Only bulk per-probe rows (TCP
 * observations, mDNS advertisements) from completed sessions and acknowledged
 * smart alerts expire, keeping the database sized for a low-RAM handset.
 */
object EvidenceRetentionPolicy {
    const val RETENTION_MILLIS: Long = 30L * 24 * 60 * 60 * 1000

    fun cutoffEpochMillis(now: Long): Long = now - RETENTION_MILLIS
}
