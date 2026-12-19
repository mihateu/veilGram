cmake_minimum_required(VERSION 3.16)
project(vpn_socks5_tests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()
find_package(Threads REQUIRED)

set(VOIP_TEST_SANITIZER_FLAGS
    -Wall
    -Wextra
    -Werror
    -O1
    -g
    -fno-omit-frame-pointer
    -fsanitize=address,undefined
)

# Standalone POSIX C++17 library: zero WebRTC headers allowed in include path
add_library(vpn_socks5_transport STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/../VpnSocks5Transport.cpp
)
target_include_directories(vpn_socks5_transport PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)
target_compile_options(vpn_socks5_transport PRIVATE ${VOIP_TEST_SANITIZER_FLAGS})
target_link_libraries(vpn_socks5_transport PUBLIC Threads::Threads)

# WebRTC SocketServer wrapper + test executable compiled against mock_webrtc headers
add_executable(vpn_socks5_test
    ${CMAKE_CURRENT_SOURCE_DIR}/vpn_socks5_test.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../VpnSocks5SocketServer.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/mock_webrtc/mock_webrtc_posix.cpp
)
target_include_directories(vpn_socks5_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/mock_webrtc
    ${CMAKE_CURRENT_SOURCE_DIR}/common
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)
target_compile_options(vpn_socks5_test PRIVATE ${VOIP_TEST_SANITIZER_FLAGS})
target_link_options(vpn_socks5_test PRIVATE -fsanitize=address,undefined)
target_link_libraries(vpn_socks5_test PRIVATE
    vpn_socks5_transport
    Threads::Threads
)

add_test(NAME vpn_socks5_test COMMAND vpn_socks5_test)
