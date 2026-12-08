cmake_minimum_required(VERSION 3.16)
project(cor_harmony LANGUAGES CXX)

set(COR_HARMONY_NATIVE_ARCHIVE "$ENV{COR_HARMONY_NATIVE_ARCHIVE}")
if(NOT IS_ABSOLUTE "${COR_HARMONY_NATIVE_ARCHIVE}" OR NOT EXISTS "${COR_HARMONY_NATIVE_ARCHIVE}")
  message(FATAL_ERROR "Build the HarmonyOS Rust archive and set COR_HARMONY_NATIVE_ARCHIVE to its absolute path")
endif()

add_library(cor_harmony_profile STATIC IMPORTED)
set_target_properties(cor_harmony_profile PROPERTIES IMPORTED_LOCATION "${COR_HARMONY_NATIVE_ARCHIVE}")

add_library(cor_harmony SHARED profile_bridge.cpp vpn_bridge.cpp)
target_compile_features(cor_harmony PRIVATE cxx_std_17)
target_compile_options(cor_harmony PRIVATE -fvisibility=hidden)
target_link_libraries(cor_harmony PRIVATE cor_harmony_profile libace_napi.z.so time_service_ndk dl m)
target_link_options(cor_harmony PRIVATE -Wl,--exclude-libs,ALL -Wl,--no-undefined)
