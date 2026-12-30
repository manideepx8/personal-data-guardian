cmake_minimum_required(VERSION 3.16)
project(PersonalDataGuardian VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

if(MINGW)
    add_link_options(-static-libgcc -static-libstdc++ -static)
endif()

option(PDG_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(PDG_ENABLE_SANITIZERS AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# Core backend library (4 header modules + HTTP server)
add_library(guardian_backend STATIC
    backend/api/http_server.cpp
)
target_include_directories(guardian_backend PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/backend
)
if(WIN32)
    target_link_libraries(guardian_backend PUBLIC ws2_32 bcrypt)
endif()

# Main local server executable
add_executable(pdg_server backend/main.cpp)
target_link_libraries(pdg_server PRIVATE guardian_backend)

# Automated test suite
enable_testing()
add_executable(test_privacy_scenarios tests/test_privacy_scenarios.cpp)
target_link_libraries(test_privacy_scenarios PRIVATE guardian_backend)
add_test(NAME test_privacy_scenarios COMMAND test_privacy_scenarios)

add_executable(test_owner_auth tests/test_owner_auth.cpp)
target_link_libraries(test_owner_auth PRIVATE guardian_backend)
add_test(NAME test_owner_auth COMMAND test_owner_auth)
