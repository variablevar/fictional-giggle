package ai.cyberguard.mobile.security

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

internal object DiscoveryExecutionPolicy {
    const val maxConcurrentHosts = 4
    const val hostBatchSize = 16

    suspend fun <T> mapHosts(
        hosts: List<String>,
        dispatcher: CoroutineDispatcher = Dispatchers.IO,
        probeHost: suspend (String) -> T
    ): List<T> = coroutineScope {
        val semaphore = Semaphore(maxConcurrentHosts)
        hosts.chunked(hostBatchSize).flatMap { batch ->
            batch.map { host ->
                async(dispatcher) { semaphore.withPermit { probeHost(host) } }
            }.awaitAll()
        }
    }
}

internal object DiscoveryScanCoordinator {
    private val mutex = Mutex()
    fun tryAcquire(): Boolean = mutex.tryLock()
    fun release() = mutex.unlock()
}
