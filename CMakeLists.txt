cmake_minimum_required(VERSION 3.20)
project(wpad LANGUAGES CXX)

add_library(supplicant STATIC
        src/aes.cpp
        src/eapol.cpp
        src/handshake.cpp
        src/wpa2.cpp)
target_include_directories(supplicant PUBLIC src include)
target_compile_features(supplicant PUBLIC cxx_std_20)
target_compile_options(supplicant PRIVATE -Wall -Wextra -Werror -pedantic)

add_executable(supplicant_unit tests/wpa2_test.cpp)
target_link_libraries(supplicant_unit PRIVATE supplicant)
target_compile_options(supplicant_unit PRIVATE -Wall -Wextra -Werror -pedantic)

enable_testing()
add_test(NAME supplicant_unit COMMAND supplicant_unit)
