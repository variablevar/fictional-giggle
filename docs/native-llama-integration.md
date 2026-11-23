# Native llama.cpp integration status

CyberGuard is intentionally **not** advertising Local AI as available in the current APK.

## Verified inputs

- Official upstream: `https://github.com/ggerganov/llama.cpp.git`
- Verified inspected commit: `e574a17b062be51b98e239ccd3d3743e3d902333`
- Upstream licence: MIT, copyright 2023–2026 the ggml authors.
- Connected development device: Sony SOG06, Android 14, `arm64-v8a`, 11,338,380 KB total RAM and 4,985,680 KB available at measurement.

## Current blocker

The development host has neither an Android NDK directory nor an Android CMake directory, and no Android `sdkmanager` executable was found:

- `/home/gt/Android/Sdk/ndk` — missing
- `/home/gt/Android/Sdk/cmake` — missing
- `/home/gt/Android/Sdk/cmdline-tools/latest/bin/sdkmanager` — missing

The Sony SOG06 remains connected (`QV771XJSCK`, ARM64), but JNI sources cannot be compiled, packaged, or tested without those host components. No model binary was supplied. No inference claim or benchmark is valid.

## Reproducible completion steps

1. Install Android NDK 27.2.12479018 and CMake 3.22.1 using Android Studio SDK Manager.
2. Clone the official source into `third_party/llama.cpp` and checkout `e574a17b062be51b98e239ccd3d3743e3d902333`.
3. Enable `externalNativeBuild.cmake` in `app/build.gradle.kts`, point it at `app/src/main/cpp/CMakeLists.txt`, and set `abiFilters += "arm64-v8a"`.
4. Finish the native tokenisation/decode/sampling loop against that exact upstream API, including cancellation checks between decode steps.
5. Add a Kotlin runtime wrapper that loads `libcyberguard_llm.so` only after a validated model is selected. It must retain the current deterministic fallback when load or generation fails.
6. Import a developer-supplied, licence-reviewed instruction GGUF model. Record the upstream model source, exact revision, quantisation and trusted checksum before testing.
7. Build, install without clearing data, and measure actual model load time, time-to-first-token, generation rate, memory, thermal state and repeated-request stability.

## Low-cost deployment guidance

A 2 GB phone should remain deterministic-only. A 3 GB device is not a safe target for a 0.5B GGUF model alongside monitoring workloads. A 4 GB ARM64 device may be evaluated only with a small Q4 model and conservative context/output limits. A 6 GB device is the minimum practical evaluation tier; actual measured memory pressure and thermal behaviour must determine support.
