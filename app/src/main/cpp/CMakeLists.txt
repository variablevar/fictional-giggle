cmake_minimum_required(VERSION 3.22.1)
project(cyberguard_llm LANGUAGES C CXX)

# Reproducible source requirement:
# git clone https://github.com/ggerganov/llama.cpp.git third_party/llama.cpp
# git -C third_party/llama.cpp checkout e574a17b062be51b98e239ccd3d3743e3d902333
set(LLAMA_CPP_DIR "${CMAKE_CURRENT_LIST_DIR}/../../../../third_party/llama.cpp")
if (NOT EXISTS "${LLAMA_CPP_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "Pinned official llama.cpp source is required at ${LLAMA_CPP_DIR}")
endif()

set(LLAMA_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(LLAMA_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
add_subdirectory("${LLAMA_CPP_DIR}" llama-build)

add_library(cyberguard_llm SHARED llama_jni.cpp)
target_compile_features(cyberguard_llm PRIVATE cxx_std_17)
target_compile_options(cyberguard_llm PRIVATE -fexceptions -frtti)
target_link_libraries(cyberguard_llm PRIVATE llama android log)
