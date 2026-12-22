cmake_minimum_required(VERSION 3.16)
project(audiohub_shared_license LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(AUDIOHUB_USE_TWEETNACL "Enable TweetNaCl Ed25519 verification" OFF)
option(AUDIOHUB_BUILD_TESTS "Build unit tests" ON)

add_library(audiohub_license STATIC
  src/Sha256.cpp
  src/Base64Url.cpp
  src/MachineId.cpp
  src/LicenseValidator.cpp
)

target_include_directories(audiohub_license
  PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(AUDIOHUB_USE_TWEETNACL)
  enable_language(C)
  target_sources(audiohub_license PRIVATE third_party/tweetnacl.c)
  target_compile_definitions(audiohub_license PUBLIC AUDIOHUB_USE_TWEETNACL=1)
endif()

if(APPLE)
  target_link_libraries(audiohub_license PUBLIC "-framework CoreFoundation" "-framework IOKit")
elseif(WIN32)
  target_link_libraries(audiohub_license PUBLIC advapi32)
endif()

if(AUDIOHUB_BUILD_TESTS)
  enable_testing()
  add_executable(license_validator_test tests/license_validator_test.cpp)
  target_link_libraries(license_validator_test PRIVATE audiohub_license)
  add_test(NAME license_validator_test COMMAND license_validator_test)
endif()
