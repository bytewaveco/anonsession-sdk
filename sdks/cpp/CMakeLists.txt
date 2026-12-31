cmake_minimum_required(VERSION 3.20)

project(
  anonsession
  VERSION 0.3.2
  DESCRIPTION "Official AnonSession C++20 SDK"
  HOMEPAGE_URL "https://anonsession.com"
  LANGUAGES CXX
)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(FetchContent)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(ANONSESSION_TOP_LEVEL ON)
else()
  set(ANONSESSION_TOP_LEVEL OFF)
endif()
option(ANONSESSION_BUILD_TESTS "Build the AnonSession C++ SDK test suite" ${ANONSESSION_TOP_LEVEL})

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
  set(ANONSESSION_FETCHED_NLOHMANN_JSON ON)
  set(JSON_BuildTests OFF CACHE INTERNAL "")
  set(JSON_Install ON CACHE INTERNAL "")
  if(NOT DEFINED CMAKE_POLICY_VERSION_MINIMUM)
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
  endif()
  FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE
  )
  FetchContent_MakeAvailable(nlohmann_json)
endif()

add_library(
  anonsession
  src/error.cpp
  src/types.cpp
  src/policy.cpp
  src/pow.cpp
  src/http.cpp
  src/webhook.cpp
  src/jwks.cpp
  src/client.cpp
  src/server.cpp
)
add_library(anonsession::anonsession ALIAS anonsession)

target_compile_features(anonsession PUBLIC cxx_std_20)
set_target_properties(
  anonsession
  PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

target_include_directories(
  anonsession
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(
  anonsession
  PUBLIC
    nlohmann_json::nlohmann_json
  PRIVATE
    OpenSSL::Crypto
    CURL::libcurl
    Threads::Threads
)

if(MSVC)
  target_compile_options(anonsession PRIVATE /W4 /permissive-)
else()
  target_compile_options(anonsession PRIVATE -Wall -Wextra -Wpedantic)
endif()

install(
  TARGETS anonsession
  EXPORT anonsessionTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(
  DIRECTORY include/anonsession
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(
  EXPORT anonsessionTargets
  FILE anonsessionTargets.cmake
  NAMESPACE anonsession::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/anonsession
)

configure_package_config_file(
  cmake/anonsessionConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/anonsessionConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/anonsession
)

write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/anonsessionConfigVersion.cmake
  VERSION ${PROJECT_VERSION}
  COMPATIBILITY SameMajorVersion
)

install(
  FILES
    ${CMAKE_CURRENT_BINARY_DIR}/anonsessionConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/anonsessionConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/anonsession
)

if(ANONSESSION_BUILD_TESTS)
  include(CTest)
  if(BUILD_TESTING)
    set(ANONSESSION_TEST_SOURCES
      test_policy
      test_pow
      test_webhook
      test_jwks
      test_http
      test_client
      test_server
    )

    foreach(test_name IN LISTS ANONSESSION_TEST_SOURCES)
      add_executable(${test_name} tests/${test_name}.cpp)
      target_compile_features(${test_name} PRIVATE cxx_std_20)
      set_target_properties(
        ${test_name}
        PROPERTIES
          CXX_STANDARD 20
          CXX_STANDARD_REQUIRED ON
          CXX_EXTENSIONS OFF
      )
      target_link_libraries(
        ${test_name}
        PRIVATE
          anonsession::anonsession
          OpenSSL::Crypto
          Threads::Threads
      )
      if(MSVC)
        target_compile_options(${test_name} PRIVATE /W4 /permissive-)
      else()
        target_compile_options(${test_name} PRIVATE -Wall -Wextra -Wpedantic)
      endif()
      add_test(NAME ${test_name} COMMAND ${test_name})
    endforeach()
  endif()
endif()
