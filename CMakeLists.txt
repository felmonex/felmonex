cmake_minimum_required(VERSION 3.20)
project(felmonex VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_SKIP_RPATH TRUE)

if(NOT WIN32)
    add_compile_definitions(_GNU_SOURCE)
endif()

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-g3 -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fsanitize-address-use-after-scope)
    add_link_options(-fsanitize=address,undefined)
else()
    add_compile_definitions(_FORTIFY_SOURCE=3)
    add_compile_options(-O2 -fstack-protector-strong -fstack-clash-protection -fPIE -fno-plt -fcf-protection=full)
    add_link_options(-pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code -Wl,--as-needed)
endif()

set(FMX_STRICT_FLAGS
    -Wall -Wextra -Werror -pedantic -Wshadow -Wformat=2 -Wformat-security
    -Wnull-dereference -Wundef -Wpointer-arith -Wwrite-strings -Wstack-protector
    -Wconversion -Wcast-qual -Wstrict-prototypes -Wmissing-prototypes -Wvla
)

include_directories(include external)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)

add_library(cjson STATIC external/cJSON.c)

add_library(fmx_core STATIC
    src/core/fmx_core.c
    src/core/fmx_net_raw.c
    src/core/fmx_epoll.c
    src/core/fmx_watchdog.c
)
target_compile_options(fmx_core PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_core PRIVATE Threads::Threads rt)

add_library(fmx_security STATIC
    src/security/fmx_hardening.c
    src/security/fmx_license.c
    src/security/fmx_audit_chain.c
)
target_compile_options(fmx_security PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_security PRIVATE fmx_core OpenSSL::Crypto Threads::Threads)

add_library(fmx_governance STATIC
    src/governance/fmx_shm.c
    src/governance/fmx_scope.c
    src/governance/fmx_policy.c
)
target_compile_options(fmx_governance PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_governance PRIVATE fmx_core cjson m Threads::Threads rt)

add_library(fmx_net STATIC
    src/net/fmx_http.c
    src/net/fmx_webui.c
)
target_compile_options(fmx_net PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_net PRIVATE fmx_ai fmx_tools fmx_governance cjson CURL::libcurl)

add_library(fmx_ai STATIC
    src/ai/fmx_neural.c
    src/ai/fmx_skills.c
    src/ai/fmx_llm.c
    src/ai/fmx_agent.c
    src/ai/fmx_swarm.c
)
target_compile_options(fmx_ai PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_ai PRIVATE fmx_core fmx_governance fmx_net cjson m Threads::Threads)

add_library(fmx_tools STATIC
    src/tools/fmx_tools_registry.c
    src/tools/fmx_scan.c
    src/tools/fmx_web.c
    src/tools/fmx_crypto_net.c
    src/tools/fmx_osint_vuls.c
    src/tools/fmx_report.c
)
target_compile_options(fmx_tools PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(fmx_tools PRIVATE fmx_core fmx_governance fmx_net cjson OpenSSL::SSL OpenSSL::Crypto CURL::libcurl m)

add_executable(felmonex src/main.c)
target_compile_options(felmonex PRIVATE ${FMX_STRICT_FLAGS})
target_link_libraries(felmonex PRIVATE fmx_net fmx_tools fmx_ai fmx_security fmx_governance fmx_core)

enable_testing()
add_executable(test_core tests/test_core.c)
target_compile_options(test_core PRIVATE ${FMX_STRICT_FLAGS} -UNDEBUG)
target_link_libraries(test_core PRIVATE fmx_core)
add_test(NAME core COMMAND test_core)

add_executable(test_security tests/test_security.c)
target_compile_options(test_security PRIVATE ${FMX_STRICT_FLAGS} -UNDEBUG)
target_link_libraries(test_security PRIVATE fmx_security)
add_test(NAME security COMMAND test_security)

add_executable(test_governance tests/test_governance.c)
target_compile_options(test_governance PRIVATE ${FMX_STRICT_FLAGS} -UNDEBUG)
target_link_libraries(test_governance PRIVATE fmx_governance)
add_test(NAME governance COMMAND test_governance)

add_executable(test_ai tests/test_ai.c)
target_compile_options(test_ai PRIVATE ${FMX_STRICT_FLAGS} -UNDEBUG)
target_link_libraries(test_ai PRIVATE fmx_ai)
add_test(NAME ai COMMAND test_ai)

add_executable(test_tools tests/test_tools.c)
target_compile_options(test_tools PRIVATE ${FMX_STRICT_FLAGS} -UNDEBUG)
target_link_libraries(test_tools PRIVATE fmx_tools fmx_ai)
add_test(NAME tools COMMAND test_tools)

install(TARGETS felmonex RUNTIME DESTINATION bin)

option(FMX_BUILD_FUZZ "Build libFuzzer harnesses (requires Clang)" OFF)
if(FMX_BUILD_FUZZ)
    add_executable(fuzz_cve_json fuzz/fuzz_cve_json.c)
    target_compile_options(fuzz_cve_json PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_cve_json PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_cve_json PRIVATE cjson)

    add_executable(fuzz_scope_host fuzz/fuzz_scope_host.c)
    target_compile_options(fuzz_scope_host PRIVATE -g -O1 -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_scope_host PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(fuzz_scope_host PRIVATE fmx_governance fmx_core)
endif()

install(DIRECTORY data/ DESTINATION share/felmonex/data)
