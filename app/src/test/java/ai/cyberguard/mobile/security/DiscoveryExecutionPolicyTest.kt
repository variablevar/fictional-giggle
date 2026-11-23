package ai.cyberguard.mobile.security

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiscoveryExecutionPolicyTest {
    @Test fun maximumHostConcurrencyIsFour() = runBlocking {
        val active = AtomicInteger()
        val maximum = AtomicInteger()
        val result = DiscoveryExecutionPolicy.mapHosts((1..24).map { "host-" + it }) {
            val now = active.incrementAndGet()
            maximum.updateAndGet { maxOf(it, now) }
            delay(10)
            active.decrementAndGet()
            it
        }

        assertEquals(24, result.size)
        assertTrue(maximum.get() <= DiscoveryExecutionPolicy.maxConcurrentHosts)
    }

    @Test fun coordinatorRejectsOverlappingScan() {
        assertTrue(DiscoveryScanCoordinator.tryAcquire())
        try {
            assertFalse(DiscoveryScanCoordinator.tryAcquire())
        } finally {
            DiscoveryScanCoordinator.release()
        }
    }

    @Test fun cancellationStopsOutstandingHostWork() = runBlocking {
        val started = AtomicInteger()
        val cancelled = runCatching {
            withTimeout(40) {
                DiscoveryExecutionPolicy.mapHosts((1..32).map { "host-" + it }) {
                    started.incrementAndGet()
                    delay(500)
                    it
                }
            }
        }.isFailure

        assertTrue(cancelled)
        assertTrue(started.get() <= DiscoveryExecutionPolicy.maxConcurrentHosts)
    }

    @Test fun batchedExecutionPreservesInputOrderDespiteCompletionOrder() = runBlocking {
        val output = DiscoveryExecutionPolicy.mapHosts(listOf("slow", "fast", "middle")) { host ->
            delay(if (host == "slow") 30 else 1)
            host
        }
        assertEquals(listOf("slow", "fast", "middle"), output)
    }
}
