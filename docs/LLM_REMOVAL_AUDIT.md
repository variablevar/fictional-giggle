# CyberGuard AI — LLM Removal Audit (2026-11-24)

Owner decision: remove all LLM functionality. Supersedes the previous "LLM paused" rule. Controlled removal, not a rebuild. Executed on branch `remove-llm` from `e8b28c4`.

## Baseline before removal

- APK `app-debug.apk`: **31,645,609 bytes (~30.2 MiB)**
- Packaged native libs: `libcyberguard_llm.so` (60 KB), `libllama.so` (9.0 MB), `libggml*.so` (3.2 MB) — all inference-only
- JVM tests: 102 passed · Device tests: 23 (22 passed, 1 known Antares timeout)
- Room schema v10 (unchanged by this removal — see §4)

## Inventory classification

| Reference | Classification | Action |
|---|---|---|
| `app/src/main/cpp/` (llama_jni.cpp, CMakeLists.txt) | REMOVE | deleted |
| `third_party/llama.cpp` git submodule + `.gitmodules` | REMOVE | `git rm` submodule |
| `app/build.gradle.kts` externalNativeBuild, ndkVersion, abiFilters, CMake version | REMOVE | removed from build config |
| `security/analyst/JniLocalLlmRuntime.kt` (+JniLlmInferenceProvider) | REMOVE | deleted |
| `security/analyst/LocalModelManager.kt` (GGUF import/storage) | REMOVE | deleted; user-stored model file in app-private storage is left untouched on device (no destructive data action) |
| `AnalystEngine.kt`: LlmInferenceProvider, BoundedPromptBuilder, EvidenceBoundedAnalyst, ModelOutputPolicy, NotInstalledLlmProvider, AnalystAnswerOutcome | REMOVE | removed from file |
| `AnalystEngine.kt`: intents, evidence model, QuestionClassifier, LocalEvidenceRetriever, DeterministicAnalyst, BoundedResponseValidator | PRESERVE_DETERMINISTIC | kept; ViewModel calls them directly |
| `security/analyst/RoomAnalystRepository.kt` | PRESERVE_DETERMINISTIC | kept (read-only context builder) |
| `ui/viewmodel/AnalystRequestCoordinator.kt` | PRESERVE_DETERMINISTIC | kept (request lifecycle only, no inference) |
| ViewModel: LocalModelManager/JniLocalLlmRuntime/llmProvider/import/activate/unload/removeLocalModel/localModel flow | REMOVE | removed |
| MainActivity importModelDocument, CyberGuardApp importModel param | REMOVE | removed |
| Settings "Local AI model" card | REMOVE | removed |
| Analyst screen/route | PRESERVE_DETERMINISTIC | kept, renamed "Security Investigation"; deterministic only |
| `AntaresAnalystEndToEndTest`, `NativeLlmSmokeTest` | REMOVE (inference-only tests) | deleted — removes the known frozen Antares failure with its feature |
| `AnalystEngineTest` LLM-provider cases (fake Antares provider, ANTARES_LOCAL/FALLBACK origins) | REMOVE | removed from file |
| `AnalystEngineTest` deterministic cases + `AnalystRequestCoordinatorTest` | PRESERVE_DETERMINISTIC | kept; provider label "antares" → "deterministic" |
| Room: `analyst_sessions`, `analyst_messages`, `AnalystResponseOrigin` (incl. ANTARES_LOCAL, FALLBACK) | PRESERVE_HISTORICAL_DATA | kept untouched; historical records remain readable; no schema change |
| `AnalystExecutionStage`, `AnalystRequestState` | PRESERVE_DETERMINISTIC | kept |
| `fixtures/sample-eve.jsonl`, docs/architecture.md, README.md | PRESERVE with edits | docs updated to deterministic-only description |
| `docs/native-llama-integration.md` | REMOVE | deleted (documents removed feature) |
| `AssetChangeDetectorTest.endpointReobservedUsesHistoryNotIdentityInference` | UNRELATED (word "inference" only) | untouched |

## Database compatibility decision

No schema change. Version stays 10. Historical `analyst_*` rows and all `AnalystResponseOrigin` enum values remain stored and readable via the unchanged TypeConverter. New messages are always `DETERMINISTIC`. A future schema cleanup, if ever wanted, is a separate explicitly migrated change.
