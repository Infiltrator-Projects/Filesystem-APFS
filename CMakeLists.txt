# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" FILESYSTEM_VERSION LIMIT_COUNT 1)
project(FilesystemAPFS VERSION ${FILESYSTEM_VERSION} LANGUAGES C)
include(CTest)
include(FetchContent)
find_package(OpenSSL REQUIRED)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
  GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
  GIT_TAG 2ae380271b60df3b68f12fec36ec495ef4c0abb9)
FetchContent_MakeAvailable(infiltratr_common)
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h"
  "#define LD_VERSION \"${PROJECT_VERSION}\"\n")

add_library(apfs-driver SHARED
  native/apfs_probe.c
  native/apfs_native.c
  native/apfs_v2_reader.c
  module/apfs_v2_probe.c)
set_target_properties(apfs-driver PROPERTIES
  PREFIX "" OUTPUT_NAME "APFS" SUFFIX ".so"
  C_VISIBILITY_PRESET hidden)
target_compile_definitions(apfs-driver PRIVATE
  _GNU_SOURCE _FILE_OFFSET_BITS=64 IFS_APFS_V2_PRODUCTION=1)
target_include_directories(apfs-driver PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/native"
  "${CMAKE_CURRENT_SOURCE_DIR}/compat"
  "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(apfs-driver PRIVATE
  -Wall -Wextra -Wpedantic -Werror -ffunction-sections -fdata-sections)
target_link_options(apfs-driver PRIVATE
  -Wl,-z,defs -Wl,--gc-sections
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
# One standalone Common V2 ELF. Boot supplies a read-only host at run time.
target_sources(apfs-driver PRIVATE module/standalone.c
  "${infiltratr_common_SOURCE_DIR}/src/arithmetic.c")
set_source_files_properties(module/standalone.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(apfs-driver PROPERTIES NO_SONAME TRUE)
target_include_directories(apfs-driver PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(apfs-driver PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
# GCC training and sanitizer runs use compiler instrumentation. Never install
# those temporary objects. The final profile-use build must pass the ELF audit.
if("${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_RELEASE} ${CMAKE_SHARED_LINKER_FLAGS}" MATCHES "-f(profile-generate|sanitize)")
  set(IFS_TEST_INSTRUMENTED TRUE)
  target_link_options(apfs-driver PRIVATE -Wl,-Bsymbolic)
  install(CODE [[message(FATAL_ERROR "Instrumented test output cannot be installed")]])
else()
  target_link_options(apfs-driver PRIVATE
    -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
    -nostdlib -Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,nopack-relative-relocs,-z,max-page-size=4096 -Wl,--gc-sections)
  add_custom_command(TARGET apfs-driver POST_BUILD
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check-single-driver.sh" "$<TARGET_FILE:apfs-driver>"
    VERBATIM)
endif()

if(BUILD_TESTING)
  add_executable(apfs-offline tests/test_offline.c)
  target_include_directories(apfs-offline PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(apfs-offline PRIVATE ${CMAKE_DL_LIBS})
  target_compile_options(apfs-offline PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME apfs-file-transactions COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/offline.sh" "$<TARGET_FILE:apfs-offline>" "$<TARGET_FILE:apfs-driver>")
  add_executable(apfs-native-format-test tests/test_format.c)
  target_include_directories(apfs-native-format-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(apfs-native-format-test PRIVATE ${CMAKE_DL_LIBS})
  target_compile_options(apfs-native-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME apfs-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_media.sh" "$<TARGET_FILE:apfs-native-format-test>" "$<TARGET_FILE:apfs-driver>")
  add_executable(apfs-container-media tests/test_container_media.c)
  target_include_directories(apfs-container-media PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(apfs-container-media PRIVATE -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(apfs-container-media PRIVATE ${CMAKE_DL_LIBS})
  find_program(APFS_TEST_MKAPFS mkapfs)
  find_program(APFS_TEST_APFSCK apfsck)
  if(APFS_TEST_MKAPFS AND APFS_TEST_APFSCK)
    add_test(NAME apfs-independently-formatted-container
      COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/container-media.sh"
        "$<TARGET_FILE:apfs-container-media>" "$<TARGET_FILE:apfs-driver>")
  endif()
  # Do NOT install/link this library into the production APFS provider.
  add_library(apfs-legacy-test-support SHARED
    native/apfs_native.c
    native/apfs_worker.c
    module/apfs_module.c
    compat/legacy_services.c
    fixtures/apfs_codec.c
    compat/fixture_bridge.c)
  set_source_files_properties(native/apfs_worker.c PROPERTIES
    COMPILE_DEFINITIONS "main=ifs_apfs_worker_main")
  target_compile_definitions(apfs-legacy-test-support PRIVATE
    _GNU_SOURCE _FILE_OFFSET_BITS=64)
  target_include_directories(apfs-legacy-test-support PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${CMAKE_CURRENT_SOURCE_DIR}/compat"
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/include"
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(apfs-legacy-test-support PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(apfs-legacy-test-support PRIVATE
    InfiltratrCommon::Common OpenSSL::Crypto)

  add_executable(apfs-firmware-v2-namespace-test
    tests/test_apfs_v2_namespace.c
    native/apfs_probe.c
    native/apfs_v2_reader.c)
  target_include_directories(apfs-firmware-v2-namespace-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(apfs-firmware-v2-namespace-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(apfs-firmware-v2-namespace-test PRIVATE apfs-driver ${CMAKE_DL_LIBS})
  add_test(NAME apfs-freestanding-v2-namespace
    COMMAND apfs-firmware-v2-namespace-test)
  add_test(NAME apfs-dlopen-standalone-v2-namespace
    COMMAND apfs-firmware-v2-namespace-test "$<TARGET_FILE:apfs-driver>")

  add_executable(apfs-v2-probe-test tests/test_apfs_v2_probe.c)
  target_include_directories(apfs-v2-probe-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(apfs-v2-probe-test PRIVATE
    apfs-driver InfiltratrCommon::Common)
  target_compile_options(apfs-v2-probe-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME apfs-native-v2-probe COMMAND apfs-v2-probe-test)

  # Construct disposable APFS media with the historical test-only formatter,
  # then exercise ONLY the production Common V2 .so for probe/mount/query.
  # Never link the formatter or its V1 fixture ABI into installed APFS.so.
  add_executable(apfs-v2-realmedia-test tests/test_apfs_v2_realmedia.c)
  target_include_directories(apfs-v2-realmedia-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/include"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(apfs-v2-realmedia-test PRIVATE
    apfs-driver apfs-legacy-test-support InfiltratrCommon::Common)
  target_compile_options(apfs-v2-realmedia-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME apfs-real-v2-checkpoint-feature-policy
    COMMAND apfs-v2-realmedia-test)

  add_executable(apfs-legacy-compat-test tests/test_apfs_module.c)
  target_include_directories(apfs-legacy-compat-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include")
  target_link_libraries(apfs-legacy-compat-test PRIVATE apfs-legacy-test-support)
  add_test(NAME apfs-v1-archive-regression COMMAND apfs-legacy-compat-test)

  add_executable(apfs-original-native-test tests/test_apfs_native.c)
  target_include_directories(apfs-original-native-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_definitions(apfs-original-native-test PRIVATE
    _GNU_SOURCE _FILE_OFFSET_BITS=64)
  target_link_libraries(apfs-original-native-test PRIVATE
    apfs-legacy-test-support OpenSSL::Crypto)
  add_test(NAME apfs-original-native COMMAND apfs-original-native-test)

  add_test(NAME apfs-production-v2-exports
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_v2_exports.sh"
            "$<TARGET_FILE:apfs-driver>")
endif()

install(TARGETS apfs-driver LIBRARY DESTINATION /System/Libraries/Filesystems)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/APFS.pdf"
  DESTINATION /System/Resources/Manuals/Filesystems RENAME "APFS.pdf")
