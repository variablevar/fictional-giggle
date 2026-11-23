package ai.cyberguard.mobile.ui.viewmodel

import ai.cyberguard.mobile.data.AnalystResponseOrigin
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Serialises Analyst request admission and prevents stale request coroutines from changing
 * another request's visible lifecycle state. It deliberately owns no message persistence.
 */
internal class AnalystRequestCoordinator(
    private val clock: () -> Long = System::currentTimeMillis,
    private val requestIdFactory: () -> String = { UUID.randomUUID().toString() }
) {
    private val mutableCurrent = MutableStateFlow(AnalystRequestState())
    val current: StateFlow<AnalystRequestState> = mutableCurrent.asStateFlow()

    fun tryStart(conversationId: Long?, provider: String): String? {
        if (conversationId == null) return null

        while (true) {
            val previous = mutableCurrent.value
            if (previous.stage in activeStages) return null

            val requestId = requestIdFactory()
            val started = AnalystRequestState(
                requestId = requestId,
                conversationId = conversationId,
                stage = AnalystExecutionStage.RETRIEVING_EVIDENCE,
                startedAt = clock(),
                provider = provider
            )
            if (mutableCurrent.compareAndSet(previous, started)) return requestId
        }
    }

    fun transition(requestId: String, stage: AnalystExecutionStage): Boolean {
        if (stage in terminalStages) return false

        while (true) {
            val previous = mutableCurrent.value
            if (previous.requestId != requestId || previous.stage in terminalStages) return false
            if (!isForwardTransition(previous.stage, stage)) return false

            if (mutableCurrent.compareAndSet(previous, previous.copy(stage = stage))) return true
        }
    }

    fun recordResponseOrigin(
        requestId: String,
        origin: AnalystResponseOrigin
    ): Boolean {
        while (true) {
            val previous = mutableCurrent.value
            if (previous.requestId != requestId || previous.stage in terminalStages) return false
            if (mutableCurrent.compareAndSet(previous, previous.copy(responseOrigin = origin))) return true
        }
    }

    fun finish(
        requestId: String,
        terminalStage: AnalystExecutionStage,
        error: String? = null
    ): Boolean {
        if (terminalStage !in terminalStages) return false

        while (true) {
            val previous = mutableCurrent.value
            if (previous.requestId != requestId || previous.stage in terminalStages) return false

            val finished = previous.copy(
                stage = terminalStage,
                completedAt = clock(),
                error = error
            )
            if (mutableCurrent.compareAndSet(previous, finished)) return true
        }
    }

    private fun isForwardTransition(
        from: AnalystExecutionStage,
        to: AnalystExecutionStage
    ): Boolean = when (from) {
        AnalystExecutionStage.RETRIEVING_EVIDENCE -> to == AnalystExecutionStage.GENERATING
        AnalystExecutionStage.GENERATING -> to == AnalystExecutionStage.PERSISTING
        else -> false
    }

    private companion object {
        val activeStages = setOf(
            AnalystExecutionStage.RETRIEVING_EVIDENCE,
            AnalystExecutionStage.GENERATING,
            AnalystExecutionStage.PERSISTING
        )
        val terminalStages = setOf(
            AnalystExecutionStage.COMPLETED,
            AnalystExecutionStage.FAILED,
            AnalystExecutionStage.CANCELLED
        )
    }
}
