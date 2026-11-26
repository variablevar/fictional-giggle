package ai.cyberguard.mobile.ui.viewmodel

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AnalystRequestCoordinatorTest {
    private var now = 1_000L

    private fun coordinator() = AnalystRequestCoordinator(
        clock = { ++now }
    )

    @Test
    fun successfulAdmissionCreatesUniqueRequestId() {
        val coordinator = coordinator()

        val first = coordinator.tryStart(conversationId = 4, provider = "deterministic")
        assertNotNull(first)
        assertTrue(coordinator.finish(first!!, AnalystExecutionStage.COMPLETED))

        val second = coordinator.tryStart(conversationId = 4, provider = "deterministic")
        assertNotNull(second)
        assertNotEquals(first, second)
        assertEquals(4L, coordinator.current.value.conversationId)
        assertTrue(coordinator.current.value.startedAt > 0)
    }

    @Test
    fun secondAdmissionRejectedWhileActive() {
        val coordinator = coordinator()
        val first = coordinator.tryStart(7, "provider")

        assertNotNull(first)
        assertNull(coordinator.tryStart(8, "other"))
        assertEquals(first, coordinator.current.value.requestId)
        assertEquals(7L, coordinator.current.value.conversationId)
    }

    @Test
    fun concurrentAdmissionAllowsExactlyOneWinner() {
        val coordinator = coordinator()
        val executor = Executors.newFixedThreadPool(8)
        val ready = CountDownLatch(8)
        val start = CountDownLatch(1)
        try {
            val futures = (1..8).map { conversationId ->
                executor.submit<String?> {
                    ready.countDown()
                    start.await(2, TimeUnit.SECONDS)
                    coordinator.tryStart(conversationId.toLong(), "provider")
                }
            }

            assertTrue(ready.await(2, TimeUnit.SECONDS))
            start.countDown()
            val winners = futures.mapNotNull { it.get(2, TimeUnit.SECONDS) }

            assertEquals(1, winners.size)
            assertEquals(winners.single(), coordinator.current.value.requestId)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun transitionRequiresMatchingRequestId() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(1, "provider")!!

        assertFalse(coordinator.transition("other-request", AnalystExecutionStage.GENERATING))
        assertEquals(AnalystExecutionStage.RETRIEVING_EVIDENCE, coordinator.current.value.stage)
        assertTrue(coordinator.transition(requestId, AnalystExecutionStage.GENERATING))
        assertEquals(AnalystExecutionStage.GENERATING, coordinator.current.value.stage)
    }

    @Test
    fun successfulLifecycleReachesCompleted() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(2, "provider")!!

        assertTrue(coordinator.transition(requestId, AnalystExecutionStage.GENERATING))
        assertTrue(coordinator.transition(requestId, AnalystExecutionStage.PERSISTING))
        assertTrue(coordinator.finish(requestId, AnalystExecutionStage.COMPLETED))

        assertEquals(AnalystExecutionStage.COMPLETED, coordinator.current.value.stage)
        assertNotNull(coordinator.current.value.completedAt)
        assertTrue(coordinator.current.value.completedAt!! >= coordinator.current.value.startedAt)
    }

    @Test
    fun failureBecomesTerminal() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(3, "provider")!!

        assertTrue(coordinator.finish(requestId, AnalystExecutionStage.FAILED, "retrieval failed"))
        assertEquals(AnalystExecutionStage.FAILED, coordinator.current.value.stage)
        assertEquals("retrieval failed", coordinator.current.value.error)
        assertNotNull(coordinator.current.value.completedAt)
    }

    @Test
    fun cancellationBecomesTerminal() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(3, "provider")!!

        assertTrue(coordinator.finish(requestId, AnalystExecutionStage.CANCELLED, "cancelled"))
        assertEquals(AnalystExecutionStage.CANCELLED, coordinator.current.value.stage)
        assertEquals("cancelled", coordinator.current.value.error)
    }

    @Test
    fun terminalStateCannotBeOverwritten() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(5, "provider")!!

        assertTrue(coordinator.finish(requestId, AnalystExecutionStage.CANCELLED, "cancelled"))
        assertFalse(coordinator.transition(requestId, AnalystExecutionStage.GENERATING))
        assertFalse(coordinator.finish(requestId, AnalystExecutionStage.FAILED, "late failure"))
        assertEquals(AnalystExecutionStage.CANCELLED, coordinator.current.value.stage)
        assertEquals("cancelled", coordinator.current.value.error)
    }

    @Test
    fun staleRequestCannotOverwriteNewRequest() {
        val coordinator = coordinator()
        val oldRequest = coordinator.tryStart(6, "provider")!!
        assertTrue(coordinator.finish(oldRequest, AnalystExecutionStage.COMPLETED))

        val currentRequest = coordinator.tryStart(9, "provider")!!
        assertFalse(coordinator.finish(oldRequest, AnalystExecutionStage.FAILED, "stale"))
        assertEquals(currentRequest, coordinator.current.value.requestId)
        assertEquals(AnalystExecutionStage.RETRIEVING_EVIDENCE, coordinator.current.value.stage)
    }

    @Test
    fun rejectedAdmissionPreservesActiveMetadata() {
        val coordinator = coordinator()
        val requestId = coordinator.tryStart(12, "deterministic")!!
        val active = coordinator.current.value

        assertNull(coordinator.tryStart(13, "deterministic"))
        assertEquals(active, coordinator.current.value)
        assertEquals(requestId, coordinator.current.value.requestId)
        assertEquals("deterministic", coordinator.current.value.provider)
    }
}
