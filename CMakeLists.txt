# 3P Compressor - CMake build for Linux, macOS and Windows (MSVC or MinGW).
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build -j
#   cmake --install build              (optional: p3cli, libp3, p3.h, libp3.pc)
#
# Windows also builds KCP-Studio.exe (desktop app) and 3P-Shell.exe (Explorer right-click menu).
cmake_minimum_required(VERSION 3.16)
project(3PCompressor VERSION 18.48.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The AVX2 parts (LPC audio filter, CRC-32) are chosen at run time, so the default build runs on any x86-64 CPU.
# P3_ENABLE_AVX2 compiles everything for AVX2 (slightly faster Max mode; the program then needs an AVX2 CPU).
option(P3_ENABLE_AVX2 "Compile for AVX2 CPUs only (same .3p output)" OFF)
option(P3_BUILD_SHARED "Build libp3 as a shared library as well as a static one" ON)

find_package(Threads REQUIRED)
add_library(engine3p INTERFACE)                                   # header-only engine
target_include_directories(engine3p INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/engine)
target_link_libraries(engine3p INTERFACE Threads::Threads)

function(p3_configure_target tgt)
    if(MSVC)
        target_compile_options(${tgt} PRIVATE /W4 /EHsc /utf-8)
        if(P3_ENABLE_AVX2)
            target_compile_options(${tgt} PRIVATE /arch:AVX2)
        endif()
    else()
        target_compile_options(${tgt} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra>)
        if(P3_ENABLE_AVX2 AND (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64"))
            target_compile_options(${tgt} PRIVATE -mavx2)
        endif()
    endif()
endfunction()

add_executable(p3cli cli/p3cli.cpp)
target_link_libraries(p3cli PRIVATE engine3p)
p3_configure_target(p3cli)

if(WIN32)
    set(P3_WINDEFS UNICODE _UNICODE NOMINMAX _WIN32_WINNT=0x0601 WINVER=0x0601)
    add_executable(KCP-Studio WIN32 windows/gui/gui_studio.cpp)
    target_compile_definitions(KCP-Studio PRIVATE ${P3_WINDEFS})
    target_link_libraries(KCP-Studio PRIVATE engine3p gdiplus comdlg32 shell32 ole32 uuid gdi32 user32 advapi32 comctl32)
    p3_configure_target(KCP-Studio)
    add_executable(3P-Shell WIN32 windows/shell/p3shell.cpp windows/shell/p3shell.rc)
    target_compile_definitions(3P-Shell PRIVATE ${P3_WINDEFS})
    target_link_libraries(3P-Shell PRIVATE engine3p comctl32 shell32 advapi32 ole32 user32 gdi32)
    if(NOT MSVC)
        target_link_options(KCP-Studio PRIVATE -municode)
        target_link_options(3P-Shell PRIVATE -municode)
    endif()
    p3_configure_target(3P-Shell)
endif()

# ---- libp3: the C library (include/p3.h). Only the p3_* functions are exported.
add_library(p3_static STATIC lib/p3capi.cpp)
set_target_properties(p3_static PROPERTIES OUTPUT_NAME p3 POSITION_INDEPENDENT_CODE ON CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(p3_static PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
target_link_libraries(p3_static PRIVATE engine3p PUBLIC Threads::Threads)
p3_configure_target(p3_static)
if(P3_BUILD_SHARED)
    add_library(p3_shared SHARED lib/p3capi.cpp)
    set_target_properties(p3_shared PROPERTIES OUTPUT_NAME p3 VERSION 1.0.0 SOVERSION 1 CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(p3_shared PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:include>)
    target_compile_definitions(p3_shared PRIVATE P3_BUILD_DLL)
    target_link_libraries(p3_shared PRIVATE engine3p)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(p3_shared PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/lib/libp3.map)
    endif()
    p3_configure_target(p3_shared)
endif()

include(GNUInstallDirs)
install(TARGETS p3cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS p3_static ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
if(P3_BUILD_SHARED)
    install(TARGETS p3_shared LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()
install(FILES include/p3.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
configure_file(lib/libp3.pc.in ${CMAKE_CURRENT_BINARY_DIR}/libp3.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/libp3.pc DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
