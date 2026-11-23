#include <jni.h>
#include <algorithm>
#include <atomic>
#include <mutex>
#include <string>
#include <vector>
#include "llama.h"

namespace {
std::mutex runtime_mutex;
llama_model * model = nullptr;
std::atomic_bool cancelled = false;
int configured_context = 512;
int configured_threads = 2;

void close_runtime() {
    if (model) { llama_model_free(model); model = nullptr; }
}

void set_batch(llama_batch_ext * batch, const llama_token * tokens, int count, llama_pos position) {
    llama_batch_ext_clear(batch);
    for (int i = 0; i < count; ++i) {
        const int index = llama_batch_ext_add_token(batch, 0, tokens[i]);
        const llama_pos current = position + i;
        llama_batch_ext_set_pos(batch, index, &current);
    }
    llama_batch_ext_set_output_logits(batch, count - 1, true);
}

std::string token_piece(const llama_vocab * vocab, llama_token token) {
    std::vector<char> buffer(256);
    int size = llama_token_to_piece(vocab, token, buffer.data(), buffer.size(), 0, true);
    if (size < 0) {
        buffer.resize(-size);
        size = llama_token_to_piece(vocab, token, buffer.data(), buffer.size(), 0, true);
    }
    return size > 0 ? std::string(buffer.data(), size) : std::string();
}
}

extern "C" JNIEXPORT jboolean JNICALL
Java_ai_cyberguard_mobile_security_analyst_JniLocalLlmRuntime_nativeLoad(
        JNIEnv * env, jobject, jstring path, jint context_tokens, jint threads) {
    std::lock_guard<std::mutex> lock(runtime_mutex);
    close_runtime();
    const char * model_path = env->GetStringUTFChars(path, nullptr);
    llama_backend_init();
    auto parameters = llama_model_default_params();
    model = llama_model_load_from_file(model_path, parameters);
    env->ReleaseStringUTFChars(path, model_path);
    if (!model) return JNI_FALSE;
    configured_context = std::clamp(static_cast<int>(context_tokens), 128, 2048);
    configured_threads = std::clamp(static_cast<int>(threads), 1, 4);
    cancelled = false;
    return JNI_TRUE;
}

extern "C" JNIEXPORT jstring JNICALL
Java_ai_cyberguard_mobile_security_analyst_JniLocalLlmRuntime_nativeGenerate(
        JNIEnv * env, jobject, jstring prompt_java, jint requested_tokens) {
    std::lock_guard<std::mutex> lock(runtime_mutex);
    if (!model) return env->NewStringUTF("");
    cancelled = false;
    const char * raw_prompt = env->GetStringUTFChars(prompt_java, nullptr);
    std::string prompt(raw_prompt);
    env->ReleaseStringUTFChars(prompt_java, raw_prompt);

    const llama_vocab * vocab = llama_model_get_vocab(model);
    const int prompt_count = -llama_tokenize(vocab, prompt.c_str(), prompt.size(), nullptr, 0, true, true);
    const int max_tokens = std::clamp(static_cast<int>(requested_tokens), 1, 256);
    if (prompt_count <= 0 || prompt_count + max_tokens > configured_context) return env->NewStringUTF("");

    std::vector<llama_token> prompt_tokens(prompt_count);
    if (llama_tokenize(vocab, prompt.c_str(), prompt.size(), prompt_tokens.data(), prompt_tokens.size(), true, true) < 0) {
        return env->NewStringUTF("");
    }

    auto context_params = llama_context_default_params();
    context_params.n_ctx = configured_context;
    context_params.n_batch = std::min(prompt_count, 256);
    context_params.n_threads = configured_threads;
    context_params.n_threads_batch = configured_threads;
    llama_context * context = llama_init_from_model(model, context_params);
    if (!context) return env->NewStringUTF("");

    auto sampler_params = llama_sampler_chain_default_params();
    llama_sampler * sampler = llama_sampler_chain_init(sampler_params);
    llama_sampler_chain_add(sampler, llama_sampler_init_greedy());
    llama_batch_ext * batch = llama_batch_ext_init(context);
    set_batch(batch, prompt_tokens.data(), prompt_count, 0);

    std::string output;
    int position = 0;
    int count = prompt_count;
    for (int generated = 0; generated < max_tokens && !cancelled; ++generated) {
        if (llama_process(context, LLAMA_PROCESS_TYPE_DECODE, batch) != 0) break;
        position += count;
        const llama_token token = llama_sampler_sample(sampler, context, -1);
        if (llama_vocab_is_eog(vocab, token)) break;
        output += token_piece(vocab, token);
        set_batch(batch, &token, 1, position);
        count = 1;
    }

    llama_batch_ext_free(batch);
    llama_sampler_free(sampler);
    llama_free(context);
    return env->NewStringUTF(output.c_str());
}

extern "C" JNIEXPORT void JNICALL
Java_ai_cyberguard_mobile_security_analyst_JniLocalLlmRuntime_nativeCancel(JNIEnv *, jobject) {
    cancelled = true;
}

extern "C" JNIEXPORT void JNICALL
Java_ai_cyberguard_mobile_security_analyst_JniLocalLlmRuntime_nativeUnload(JNIEnv *, jobject) {
    std::lock_guard<std::mutex> lock(runtime_mutex);
    close_runtime();
    llama_backend_free();
}

extern "C" JNIEXPORT jstring JNICALL
Java_ai_cyberguard_mobile_security_analyst_JniLocalLlmRuntime_nativeStatus(JNIEnv * env, jobject) {
    std::lock_guard<std::mutex> lock(runtime_mutex);
    return env->NewStringUTF(model ? "loaded" : "not_loaded");
}
