cmake_minimum_required(VERSION 3.16)
project(ssh_parser_engine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(ssh_parser_lib STATIC
    src/ssh_parser.cpp
)
target_include_directories(ssh_parser_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_options(ssh_parser_lib PRIVATE
    -Wall -Wextra -Wpedantic
)

add_executable(ssh_parser
    src/main.cpp
)
target_link_libraries(ssh_parser PRIVATE ssh_parser_lib)
target_compile_options(ssh_parser PRIVATE
    -Wall -Wextra -Wpedantic
)

enable_testing()

add_executable(test_ssh_parser
    tests/test_ssh_parser.cpp
)
target_link_libraries(test_ssh_parser PRIVATE ssh_parser_lib)
target_compile_options(test_ssh_parser PRIVATE
    -Wall -Wextra -Wpedantic
)

add_test(NAME SshParserUnitTests COMMAND test_ssh_parser)
