cmake_minimum_required(VERSION 3.24)
project(xenuine_unpacker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_executable(xenuine-unpacker
    src/main.cpp
    src/pe_utils.cpp
    src/zlib_inflate.cpp
    src/scanner.cpp
    src/crc32_forge.cpp
    src/mhv_neutralizer.cpp
    src/protector_neutralizer.cpp
    src/process_bridge.cpp
    src/iat_rebuilder.cpp
    src/pe_rebuilder.cpp
    src/unpacker.cpp
)

target_include_directories(xenuine-unpacker PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(xenuine-unpacker PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
    _CRT_SECURE_NO_WARNINGS
)

target_link_libraries(xenuine-unpacker PRIVATE
    psapi
    imagehlp
)

if(MSVC)
    target_compile_options(xenuine-unpacker PRIVATE
        /W4
        /WX
        /EHsc
        /permissive-
        /Zc:__cplusplus
    )
    target_link_options(xenuine-unpacker PRIVATE /RELEASE)
endif()
