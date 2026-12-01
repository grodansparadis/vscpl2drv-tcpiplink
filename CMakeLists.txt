# CMakeLists.txt
#
# Build instructions for VSCP Works.
#
# Copyright (c) 2000-2025 Åke Hedman, the VSCP Project
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
# 
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
# 
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# VSCP_PATH - set to path to local vscp repository. Default is "../vscp". Set with
# -DVSCP_PATH="path"
#

cmake_minimum_required(VERSION 3.5)

# Function to parse version from version.h
function(parse_version_from_header VERSION_FILE)
    file(READ "${VERSION_FILE}" VERSION_CONTENT)
    
    # Extract MAJOR_VERSION
    string(REGEX MATCH "#define MAJOR_VERSION[ \t]+([0-9]+)" _ "${VERSION_CONTENT}")
    set(MAJOR_VERSION ${CMAKE_MATCH_1} PARENT_SCOPE)
    
    # Extract MINOR_VERSION  
    string(REGEX MATCH "#define MINOR_VERSION[ \t]+([0-9]+)" _ "${VERSION_CONTENT}")
    set(MINOR_VERSION ${CMAKE_MATCH_1} PARENT_SCOPE)
    
    # Extract RELEASE_VERSION (using as PATCH_VERSION)
    string(REGEX MATCH "#define RELEASE_VERSION[ \t]+([0-9]+)" _ "${VERSION_CONTENT}")
    set(PATCH_VERSION ${CMAKE_MATCH_1} PARENT_SCOPE)
    
    # Extract BUILD_VERSION
    string(REGEX MATCH "#define BUILD_VERSION[ \t]+([0-9]+)" _ "${VERSION_CONTENT}")
    set(BUILD_VERSION ${CMAKE_MATCH_1} PARENT_SCOPE)
    
    # Extract DISPLAY_VERSION string
    string(REGEX MATCH "#define DISPLAY_VERSION[ \t]+\"([^\"]+)\"" _ "${VERSION_CONTENT}")
    set(DISPLAY_VERSION ${CMAKE_MATCH_1} PARENT_SCOPE)
    
    message(STATUS "Parsed version from ${VERSION_FILE}: ${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}.${BUILD_VERSION}")
endfunction()

# Parse version from src/version.h
parse_version_from_header("${CMAKE_SOURCE_DIR}/src/version.h")

# Set version for project declaration
set(PROJECT_VERSION_FOR_CMAKE "${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}")

project(vscpl2drv-tcpiplink LANGUAGES CXX C VERSION ${PROJECT_VERSION_FOR_CMAKE})
set(PACKAGE_AUTHOR "Ake Hedman, the VSCP Project")

# Version settings (now parsed from version.h, but allow override via command line)
if(NOT DEFINED MAJOR_VERSION OR MAJOR_VERSION STREQUAL "")
    SET(MAJOR_VERSION "15")
endif()
if(NOT DEFINED MINOR_VERSION OR MINOR_VERSION STREQUAL "")
    SET(MINOR_VERSION "0")
endif()
if(NOT DEFINED PATCH_VERSION OR PATCH_VERSION STREQUAL "")
    SET(PATCH_VERSION "0")
endif()

# Set additional version variables
set(VERSION_STRING "${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}")
if(DEFINED BUILD_VERSION AND NOT BUILD_VERSION STREQUAL "")
    set(VERSION_STRING_FULL "${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}.${BUILD_VERSION}")
else()
    set(VERSION_STRING_FULL "${VERSION_STRING}")
endif()

# Use DISPLAY_VERSION if available, otherwise construct from components
if(DEFINED DISPLAY_VERSION AND NOT DISPLAY_VERSION STREQUAL "")
    set(PROJECT_VERSION "${DISPLAY_VERSION}")
else()
    set(PROJECT_VERSION "${VERSION_STRING_FULL}")
endif()

message(STATUS "Project version: ${PROJECT_VERSION}")
message(STATUS "Version components: MAJOR=${MAJOR_VERSION} MINOR=${MINOR_VERSION} PATCH=${PATCH_VERSION} BUILD=${BUILD_VERSION}")

# Prevent abi warnings in nlohmann
SET(GCC_VSCP_COMPILE_FLAGS "-Wno-psabi")
# Profiling
#SET(GCC_VSCP_LINK_FLAGS    "-lgcov")

SET(CPACK_PACKAGE_DESCRIPTION "VSCP driver for tcp/ip link protocol")
SET(CPACK_PACKAGE_DESCRIPTION_SUMMARY "VSCP level II Driver that export an interface for the VSCP tcp/ip link protocol")
SET(CPACK_PACKAGE_VENDOR "the VSCP Project")
SET(CPACK_PACKAGE_CONTACT "akhe@vscp.org")
SET(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")

if(NOT DEFINED APP_LOW_NAME)
set(APP_LOW_NAME "vscpl2drv-tcpiplink")
endif()

if(NOT DEFINED APP_NAME)
set(APP_NAME "VSCPL2DEV-WEBSOCKET")
endif()

if(NOT DEFINED APP_URL)
set(APP_URL "https://github.com/grodansparadis/vscpl2drv-tcpiplink")
endif()

if(NOT DEFINED APP_VERSION)
set(APP_VERSION "${VERSION_STRING}")
endif()

# Man build and install
if(NOT DEFINED WIN32)
    add_subdirectory(man)
endif()

option(USE_SSL "Use SSL" TRUE)

## --- C++11 build flags ---
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

# Build locations
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

option(BUILD_SHARED_LIBS "Build using shared libraries" ON)

# Default location for VSCP level II drivers
set(VSCP_LEVEL2_DRV_DIR /var/lib/vscp/drivers/level2/)

# Generate position-independent code (-fPIC on UNIX)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# --- System Libraries ---
include(GNUInstallDirs)

# --- Path to vscp --- 
if (NOT DEFINED VSCP_PATH)
set (VSCP_PATH "${PROJECT_SOURCE_DIR}/../vscp/")
endif()

IF(WIN32)
	add_definitions(-D_CRT_SECURE_NO_WARNINGS)
    add_definitions(-DWIN32_LEAN_AND_MEANS)
    add_definitions(-DOPENSSL_API_1_1)
    add_definitions(-D_POSIX_C_SOURCE)    
    add_definitions(-DVCPKG_TARGET_TRIPLET=x64-windows)
    set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS ON)
    set(LIBS_SYSTEM ws2_32)
ELSEIF(UNIX)
    set(LIBS_SYSTEM c stdc++)
ENDIF()

#   ===========================  cpack  ===========================
IF(EXISTS "${CMAKE_ROOT}/Modules/CPack.cmake")
  INCLUDE(InstallRequiredSystemLibraries)

  IF(WIN32)
  SET(CPACK_SET_DESTDIR OFF)
  ELSE()
  SET(CPACK_SET_DESTDIR ON)
  SET(CPACK_PACKAGING_INSTALL_PREFIX "/var/lib/vscp/drivers")
  ENDIF()

  IF(WIN32)
  SET(CPACK_GENERATOR "NSIS" "ZIP")
  ELSE()
  SET(CPACK_GENERATOR "DEB" "RPM" "TGZ" "ZIP")
  ENDIF()
  
  set(CPACK_PACKAGE_NAME ${APP_LOW_NAME})
  set(CPACK_PACKAGE_INSTALL_REGISTRY_KEY ${APP_NAME})


  SET(CPACK_PACKAGE_VERSION_MAJOR "${MAJOR_VERSION}")
  SET(CPACK_PACKAGE_VERSION_MINOR "${MINOR_VERSION}")
  SET(CPACK_PACKAGE_VERSION_PATCH "${PATCH_VERSION}")
  SET(CPACK_PACKAGE_FILE_NAME "${CMAKE_PROJECT_NAME}_${MAJOR_VERSION}.${MINOR_VERSION}.${CPACK_PACKAGE_VERSION_PATCH}")
  SET(CPACK_SOURCE_PACKAGE_FILE_NAME "${CMAKE_PROJECT_NAME}_${MAJOR_VERSION}.${MINOR_VERSION}.${CPACK_PACKAGE_VERSION_PATCH}")
#  SET(CPACK_IGNORE_FILES "\\.psd$;/CVS/;/\\.svn/;/\\.git/;\\.swp$;/CMakeLists.txt.user;\\.#;/#;\\.tar.gz$;/CMakeFiles/;CMakeCache.txt;\\.qm$;/build/;\\.diff$;.DS_Store'")
#  set(CPACK_SOURCE_IGNORE_FILES ${CPACK_IGNORE_FILES})

  SET(CPACK_NSIS_INSTALLED_ICON_NAME "${APP_LOW_NAME}.ico")
  SET(CPACK_NSIS_HELP_LINK ${APP_URL})
  SET(CPACK_NSIS_URL_INFO_ABOUT ${APP_URL})

  IF(NOT DEFINED WIN32)
    # The runtime libraries the driver is linked with (libssl, libexpat, libcurl ...)
    SET(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    SET(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
    SET(CPACK_DEBIAN_PACKAGE_SECTION "network")
    SET(CPACK_DEBIAN_ARCHITECTURE ${CMAKE_SYSTEM_PROCESSOR})
  ENDIF()

  SET(CPACK_COMPONENTS_ALL Libraries ApplicationData)

  # Configure file with custom definitions for NSIS.
  IF(WIN32)
    configure_file(
      ${PROJECT_SOURCE_DIR}/resources/nsis/NSIS.definitions.nsh.in
      ${CMAKE_CURRENT_BINARY_DIR}/resources/nsis/NSIS.definitions.nsh
    )
  ENDIF(WIN32)

  # Load packaging facilities.
  INCLUDE(CPack)
 
ENDIF(EXISTS "${CMAKE_ROOT}/Modules/CPack.cmake")

set(CMAKE_INCLUDE_CURRENT_DIR ON)

# pthreads
set (THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

#openssl
find_package(OpenSSL REQUIRED)

# expat (XML) and curl, used by the VSCP helper sources
find_package(EXPAT REQUIRED)
find_package(CURL REQUIRED)

# Windows Libs
IF(WIN32)
  #find_package(pthreads REQUIRED)

  # Expat C library
  find_package(expat CONFIG REQUIRED)
ELSE(WIN32)

ENDIF(WIN32)

# Set sockettcp build flags
string(FIND "${OPENSSL_VERSION}" "1.1." SSL_VER_POS)
IF(${SSL_VER_POS})
    add_definitions(-DOPENSSL_API_1_0)
ELSE()
    add_definitions(-DOPENSSL_API_1_1)
ENDIF()

# Misc defines
#add_definitions(-DDEBUG_TRACE)

set(RESOURCE_FILES
        README.md
        forms/index.html)

# Add files to library
add_library(vscpl2drv-tcpiplink
  ${CMAKE_SOURCE_DIR}/src/vscpl2drv-tcpiplink.h
  ${CMAKE_SOURCE_DIR}/src/vscpl2drv-tcpiplink.cpp
  ${CMAKE_SOURCE_DIR}/src/tcpiplink.h
  ${CMAKE_SOURCE_DIR}/src/tcpiplink.cpp
  third_party/Mustache/mustache.hpp
  third_party/spdlog/include
  third_party/vscp/src/vscp/common/vscp.h
  third_party/vscp/src/vscp/common/vscpremotetcpif.h
  third_party/vscp/src/vscp/common/vscpremotetcpif.cpp
  third_party/vscp/src/vscp/common/vscpdatetime.h
  third_party/vscp/src/vscp/common/vscpdatetime.cpp
  third_party/vscp/src/vscp/common/guid.h
  third_party/vscp/src/vscp/common/guid.cpp
  third_party/vscp/src/vscp/common/mdf.h
  third_party/vscp/src/vscp/common/mdf.cpp
  third_party/vscp/src/vscp/common/vscphelper.h
  third_party/vscp/src/vscp/common/vscphelper.cpp
  third_party/vscp/src/vscp/common/vscphelperlogging.cpp
  third_party/vscp/src/vscp/common/hlo.cpp
  third_party/vscp/src/vscp/common/vscphelperlogging-forward.cpp
  third_party/vscp/src/common/vscphelper-common.cpp
  third_party/vscp/src/vscp/common/canal.h
  third_party/vscp/src/common/vscpbase64.h
  third_party/vscp/src/common/vscpbase64.c
  third_party/vscp/src/common/vscp-aes.h
  third_party/vscp/src/common/vscp-aes.c
  third_party/vscp/src/common/crc.h
  third_party/vscp/src/common/crc.c
  third_party/vscp/src/common/crc8.h
  third_party/vscp/src/common/crc8.c
  third_party/vscp/src/common/vscpmd5.h
  third_party/vscp/src/common/vscpmd5.c
) 

if (WIN32)    
  find_package(pthreads REQUIRED)
  find_path(PTHREAD_INCLUDE_DIR pthread.h)

  include_directories( PUBLIC src/
    third_party/vscp/src/vscp/common/  
    third_party/vscp/src/common
    third_party/vscp/src/common/third_party
    third_party/json/include
    third_party/spdlog/include
    third_party/Mustache
    third_party/maddy/include/
    ${PThreads4W_INCLUDE_DIR}
    ${CMAKE_BINARY_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${LOCAL_WIN_INCLUDE}
    ${LOCAL_SYSLOG_INCLUDE} )
else()
  include_directories( PUBLIC src/
    third_party/vscp/src/vscp/common/  
    third_party/vscp/src/common
    third_party/vscp/src/common/third_party
    third_party/json/include
    third_party/spdlog/include
    third_party/Mustache
    third_party/maddy/include/
    ${CMAKE_BINARY_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${LOCAL_SYSLOG_INCLUDE} )
endif()   

IF(WIN32)
  target_link_libraries(vscpl2drv-tcpiplink PRIVATE     
    PThreads4W::PThreads4W_CXXEXC
    OpenSSL::SSL 
    OpenSSL::Crypto
    OpenSSL::SSL OpenSSL::Crypto
    expat::expat)    
ELSE()
  target_link_libraries(vscpl2drv-tcpiplink PRIVATE     
    m
    dl
    z
    Threads::Threads
    OpenSSL::SSL 
    OpenSSL::Crypto
    EXPAT::EXPAT
    CURL::libcurl)
ENDIF()

# Install
IF(WIN32)
  # Runtime files
  install(TARGETS vscpl2drv-tcpiplink
          RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
  )
  # Dependencies
  file(GLOB deps_files "${CMAKE_BINARY_DIR}/Release/*.dll")
  install(FILES ${deps_files} DESTINATION ${CMAKE_INSTALL_BINDIR})
  # LICENSE
  install(FILES "${CMAKE_BINARY_DIR}/../LICENSE" DESTINATION "${CMAKE_INSTALL_BINDIR}/..")
  # README
  install(FILES "${CMAKE_BINARY_DIR}/../README.md" DESTINATION "${CMAKE_INSTALL_BINDIR}/..")
ELSE()
  install(TARGETS vscpl2drv-tcpiplink
          LIBRARY DESTINATION ${CMAKE_INSTALL_FULL_}${VSCP_LEVEL2_DRV_DIR}
          RUNTIME DESTINATION ${CMAKE_INSTALL_MANDIR}            
          RESOURCE DESTINATION ${CMAKE_INSTALL_FULL_}/var/lib/vscp/vscpd) 
  install(FILES ${CMAKE_SOURCE_DIR}/resources/linux/tcpiplink.json
          DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/vscpl2drv-tcpiplink/")      
ENDIF()
