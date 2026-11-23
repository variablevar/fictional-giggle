package ai.cyberguard.mobile.security.analyst

import android.content.Context
import android.net.Uri
import android.os.Build
import java.io.File
import java.security.MessageDigest

/**
 * Stores an operator-supplied GGUF model in app-private storage and records an integrity hash.
 * This deliberately does not execute or parse model-provided instructions. A native runtime must
 * be integrated separately before an imported model can produce text.
 */
data class LocalModelState(
    val supportedAbi: Boolean,
    val modelName: String? = null,
    val sizeBytes: Long = 0,
    val sha256: String? = null,
    val runtimeAvailable: Boolean = false,
    val message: String
)

class LocalModelManager(private val context: Context) {
    private val prefs = context.getSharedPreferences("cg_local_model", Context.MODE_PRIVATE)
    private val directory = File(context.filesDir, "models")
    private val destination = File(directory, "cyberguard-local.gguf")

    fun state(): LocalModelState {
        val supported = Build.SUPPORTED_ABIS.any { it == "arm64-v8a" }
        val exists = destination.isFile && destination.length() > 0L
        return LocalModelState(
            supportedAbi = supported,
            modelName = if (exists) prefs.getString("name", destination.name) else null,
            sizeBytes = if (exists) destination.length() else 0,
            sha256 = if (exists) prefs.getString("sha256", null) else null,
            runtimeAvailable = false,
            message = when {
                !supported -> "This device ABI is not supported for the planned ARM64 local runtime."
                !exists -> "No local model is installed. Rule-based analysis remains active."
                else -> "Model file verified and stored locally. Native inference runtime is not bundled in this build, so rule-based analysis remains active."
            }
        )
    }

    /** Copies a user-selected GGUF file to private storage and returns its verified state. */
    fun importModel(uri: Uri): LocalModelState {
        directory.mkdirs()
        val temporary = File(directory, "importing.gguf")
        context.contentResolver.openInputStream(uri)?.use { input ->
            temporary.outputStream().use { output ->
                input.copyTo(output, bufferSize = 64 * 1024)
            }
        } ?: error("Unable to read the selected model")
        if (temporary.length() < 16L) {
            temporary.delete()
            error("The selected file is too small to be a GGUF model")
        }
        val magic = temporary.inputStream().use { input ->
            ByteArray(4).also(input::read).decodeToString()
        }
        if (magic != "GGUF") {
            temporary.delete()
            error("Only verified GGUF model files are supported")
        }
        if (destination.exists()) destination.delete()
        if (!temporary.renameTo(destination)) {
            temporary.copyTo(destination, overwrite = true)
            temporary.delete()
        }
        val hash = destination.inputStream().use { input ->
            val digest = MessageDigest.getInstance("SHA-256")
            val bytes = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(bytes)
                if (read < 0) break
                digest.update(bytes, 0, read)
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        }
        prefs.edit().putString("name", uri.lastPathSegment?.substringAfterLast('/') ?: destination.name)
            .putString("sha256", hash).apply()
        return state()
    }

    fun installedModelPath(): String? = destination.takeIf { it.isFile && it.length() > 0L }?.absolutePath

    fun removeModel(): LocalModelState {
        destination.delete()
        prefs.edit().clear().apply()
        return state()
    }
}
