cmake_minimum_required(VERSION 3.20)
project(wpad LANGUAGES CXX)

add_library(supplicant STATIC
        src/aes.cpp
        src/eapol.cpp
        src/handshake.cpp
        src/p256.cpp
        src/random.cpp
        src/sae.cpp
        src/sha256.cpp
        src/wpa2.cpp)
target_include_directories(supplicant PUBLIC src include)
target_compile_features(supplicant PUBLIC cxx_std_20)
target_compile_options(supplicant PRIVATE -Wall -Wextra -Werror -pedantic)

add_executable(supplicant_unit tests/wpa2_test.cpp)
target_link_libraries(supplicant_unit PRIVATE supplicant)
target_compile_options(supplicant_unit PRIVATE -Wall -Wextra -Werror -pedantic)

enable_testing()
add_test(NAME supplicant_unit COMMAND supplicant_unit)

add_library(wpad_core STATIC
        src/ap.cpp
        src/config.cpp
        src/connect.cpp
        src/daemon.cpp
        src/netlink.cpp
        src/requests.cpp
        src/selection.cpp)
target_link_libraries(wpad_core PUBLIC supplicant)
target_include_directories(wpad_core PUBLIC src include)
target_compile_options(wpad_core PRIVATE -Wall -Wextra -Werror -pedantic)

add_executable(wpad src/main.cpp tests/dbus_stub.cpp)
target_link_libraries(wpad PRIVATE wpad_core)
target_compile_options(wpad PRIVATE -Wall -Wextra -Werror -pedantic)

add_executable(requests_unit tests/requests_test.cpp)
target_link_libraries(requests_unit PRIVATE wpad_core)
target_compile_options(requests_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME requests_unit COMMAND requests_unit)

add_executable(control_unit tests/daemon_test.cpp)
target_link_libraries(control_unit PRIVATE wpad_core)
target_compile_options(control_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME control_unit COMMAND control_unit)

add_executable(config_unit tests/config_test.cpp)
target_link_libraries(config_unit PRIVATE wpad_core)
target_compile_options(config_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME config_unit COMMAND config_unit)

add_executable(sha256_unit tests/sha256_test.cpp)
target_link_libraries(sha256_unit PRIVATE supplicant)
target_compile_options(sha256_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sha256_unit COMMAND sha256_unit)

add_executable(p256_unit tests/p256_test.cpp)
target_link_libraries(p256_unit PRIVATE supplicant)
target_compile_options(p256_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME p256_unit COMMAND p256_unit)

add_executable(sae_unit tests/sae_test.cpp)
target_link_libraries(sae_unit PRIVATE supplicant)
target_compile_options(sae_unit PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sae_unit COMMAND sae_unit)
