package ai.cyberguard.mobile.security.analyst

import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class NativeLlmSmokeTest {
    @Test fun antaresModelGeneratesAndUnloads() = runBlocking {
        val model = File("/data/local/tmp/cyberguard-antares-q8.gguf")
        assertTrue("Test model is missing from device", model.isFile)

        val runtime = JniLocalLlmRuntime()
        val loadStarted = System.nanoTime()
        val loaded = runtime.load(model.absolutePath, contextTokens = 512, threads = 2)
        val loadMs = (System.nanoTime() - loadStarted) / 1_000_000
        assertTrue("Native load failed: ${loaded.exceptionOrNull()?.message}", loaded.isSuccess)

        val generationStarted = System.nanoTime()
        val response = runtime.generate(
            "<|start_of_role|>user<|end_of_role|>\\nWhat is 2 + 2? Answer with only the number.<|end_of_text|>\\n<|start_of_role|>assistant<|end_of_role|>\\n",
            maxTokens = 16
        )
        val generationMs = (System.nanoTime() - generationStarted) / 1_000_000
        runtime.unload()

        assertTrue("Native generation failed: ${response.exceptionOrNull()?.message}", response.isSuccess)
        assertTrue("Native generation was empty", response.getOrThrow().isNotBlank())
        android.util.Log.i("CyberGuardNative", "loadMs=$loadMs generationMs=$generationMs output=${response.getOrThrow()}")
        Unit
    }
}
