package ai.cyberguard.mobile.security.analyst

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * ARM64 llama.cpp runtime. Native availability is not inferred from a GGUF file: load() must
 * succeed before callers can select Local AI.
 */
class JniLocalLlmRuntime {
    private var loaded = false

    companion object {
        private val nativeAvailable: Boolean = runCatching {
            System.loadLibrary("cyberguard_llm")
            true
        }.getOrDefault(false)
    }

    suspend fun load(modelPath: String, contextTokens: Int = 512, threads: Int = 2): Result<Unit> =
        withContext(Dispatchers.Default) {
            if (!nativeAvailable) return@withContext Result.failure(IllegalStateException("Native llama.cpp library is unavailable"))
            if (!File(modelPath).isFile) return@withContext Result.failure(IllegalArgumentException("Model file is unavailable"))
            if (nativeLoad(modelPath, contextTokens, threads)) {
                loaded = true
                Result.success(Unit)
            } else Result.failure(IllegalStateException("llama.cpp could not load this GGUF model"))
        }

    suspend fun generate(prompt: String, maxTokens: Int = 128): Result<String> = withContext(Dispatchers.Default) {
        if (!loaded) return@withContext Result.failure(IllegalStateException("No local model is loaded"))
        runCatching { nativeGenerate(prompt.take(6_000), maxTokens.coerceIn(1, 256)) }
            .mapCatching { text -> if (text.isBlank()) error("Generation produced no text") else text }
    }

    suspend fun generateAntares(prompt: String, maxTokens: Int = 96): Result<String> {
        val chat = "<|start_of_role|>user<|end_of_role|>\\n" + prompt +
            "<|end_of_text|>\\n<|start_of_role|>assistant<|end_of_role|>\\n"
        return generate(chat, maxTokens)
    }

    fun cancel() { if (nativeAvailable) nativeCancel() }

    fun unload() {
        if (nativeAvailable && loaded) nativeUnload()
        loaded = false
    }

    fun status(): String = if (nativeAvailable) nativeStatus() else "native_library_unavailable"

    private external fun nativeLoad(path: String, contextTokens: Int, threads: Int): Boolean
    private external fun nativeGenerate(prompt: String, maxTokens: Int): String
    private external fun nativeCancel()
    private external fun nativeUnload()
    private external fun nativeStatus(): String
}

/** Provider used only after JniLocalLlmRuntime.load succeeds; failures return deterministic fallback. */
class JniLlmInferenceProvider(private val runtime: JniLocalLlmRuntime) : LlmInferenceProvider {
    override val availability: String get() = runtime.status()
    override val isLocal: Boolean = true
    override suspend fun infer(prompt: String): String? = runtime.generateAntares(prompt, maxTokens = 96).getOrNull()
}
