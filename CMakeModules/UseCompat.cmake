# - Use compat library providing various functions and macros that may be missing on some systems
# Once done this will define
#
# nccompat - OBJECT library with the compat functions
#
# Linking nccompat adds the "compat.h" include directory.
#
# Author Michal Vasko <mvasko@cesnet.cz>
#  Copyright (c) 2021 - 2023 CESNET, z.s.p.o.
#
# This source code is licensed under BSD 3-Clause License (the "License").
# You may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://opensource.org/licenses/BSD-3-Clause
#
include(CheckSymbolExists)
include(CheckIncludeFile)
include(TestBigEndian)

macro(USE_COMPAT)
    # compatibility checks
    list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_POSIX_C_SOURCE=200809L)
    list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
    list(APPEND CMAKE_REQUIRED_DEFINITIONS -D__BSD_VISIBLE=1)

    check_symbol_exists(_POSIX_TIMERS "unistd.h" HAVE_CLOCK)
    if(NOT HAVE_CLOCK)
        message(FATAL_ERROR "Missing support for clock_gettime() and similar functions!")
    endif()

    set(CMAKE_THREAD_PREFER_PTHREAD TRUE)
    find_package(Threads REQUIRED)
    if(CMAKE_THREAD_LIBS_INIT)
        list(APPEND CMAKE_REQUIRED_LIBRARIES ${CMAKE_THREAD_LIBS_INIT})
    endif()

    check_symbol_exists(pthread_mutex_timedlock "pthread.h" HAVE_PTHREAD_MUTEX_TIMEDLOCK)
    check_symbol_exists(pthread_mutex_clocklock "pthread.h" HAVE_PTHREAD_MUTEX_CLOCKLOCK)
    check_symbol_exists(pthread_rwlock_timedrdlock "pthread.h" HAVE_PTHREAD_RWLOCK_TIMEDRDLOCK)
    check_symbol_exists(pthread_rwlock_clockrdlock "pthread.h" HAVE_PTHREAD_RWLOCK_CLOCKRDLOCK)
    check_symbol_exists(pthread_rwlock_timedwrlock "pthread.h" HAVE_PTHREAD_RWLOCK_TIMEDWRLOCK)
    check_symbol_exists(pthread_rwlock_clockwrlock "pthread.h" HAVE_PTHREAD_RWLOCK_CLOCKWRLOCK)
    check_symbol_exists(pthread_cond_clockwait "pthread.h" HAVE_PTHREAD_COND_CLOCKWAIT)
    if(HAVE_PTHREAD_MUTEX_CLOCKLOCK)
        # can use CLOCK_MONOTONIC only if we have pthread_mutex_clocklock()
        check_symbol_exists(_POSIX_MONOTONIC_CLOCK "unistd.h" HAVE_CLOCK_MONOTONIC)
    endif()
    if(HAVE_CLOCK_MONOTONIC)
        set(COMPAT_CLOCK_ID "CLOCK_MONOTONIC")
    else()
        set(COMPAT_CLOCK_ID "CLOCK_REALTIME")
    endif()

    check_symbol_exists(vdprintf "stdio.h;stdarg.h" HAVE_VDPRINTF)
    check_symbol_exists(asprintf "stdio.h" HAVE_ASPRINTF)
    check_symbol_exists(vasprintf "stdio.h" HAVE_VASPRINTF)
    check_symbol_exists(getline "stdio.h" HAVE_GETLINE)

    check_symbol_exists(strndup "string.h" HAVE_STRNDUP)
    check_symbol_exists(strnstr "string.h" HAVE_STRNSTR)
    check_symbol_exists(strdupa "string.h" HAVE_STRDUPA)
    check_symbol_exists(strchrnul "string.h" HAVE_STRCHRNUL)

    check_symbol_exists(get_current_dir_name "unistd.h" HAVE_GET_CURRENT_DIR_NAME)

    check_function_exists(timegm HAVE_TIMEGM)

    check_include_file("alloca.h" HAVE_ALLOCA_H)

    # crypt
    check_include_file("crypt.h" HAVE_CRYPT_H)

    if(${CMAKE_SYSTEM_NAME} MATCHES "QNX")
        list(APPEND CMAKE_REQUIRED_LIBRARIES -llogin)
    elseif(NOT APPLE)
        list(APPEND CMAKE_REQUIRED_LIBRARIES -lcrypt)
    endif()
    if(HAVE_CRYPT_H)
        check_symbol_exists(crypt_r "crypt.h" HAVE_CRYPT_R)
    else()
        check_symbol_exists(crypt_r "unistd.h" HAVE_CRYPT_R)
    endif()

    # unsock_get_uid
    check_symbol_exists(SO_PEERCRED "sys/socket.h" HAVE_SO_PEERCRED)
    if(NOT HAVE_SO_PEERCRED)
        if(${CMAKE_SYSTEM_NAME} MATCHES "QNX")
            target_link_libraries(nc_deps INTERFACE -lsocket)
            string(APPEND PC_LIBS_PRIVATE " -lsocket")
            list(APPEND CMAKE_REQUIRED_LIBRARIES socket)
            list(REMOVE_ITEM CMAKE_REQUIRED_LIBRARIES pthread)
            list(APPEND CMAKE_REQUIRED_DEFINITIONS -D_QNX_SOURCE)
        endif()
        check_symbol_exists(getpeereid "sys/types.h;unistd.h" HAVE_GETPEEREID)
        list(REMOVE_ITEM CMAKE_REQUIRED_DEFINITIONS -D_QNX_SOURCE)
    endif()

    test_big_endian(IS_BIG_ENDIAN)

    check_include_file("stdatomic.h" HAVE_STDATOMIC)

    list(REMOVE_ITEM CMAKE_REQUIRED_DEFINITIONS -D_POSIX_C_SOURCE=200809L)
    list(REMOVE_ITEM CMAKE_REQUIRED_DEFINITIONS -D_GNU_SOURCE)
    list(REMOVE_ITEM CMAKE_REQUIRED_DEFINITIONS -D__BSD_VISIBLE=1)
    if(CMAKE_THREAD_LIBS_INIT)
        list(REMOVE_ITEM CMAKE_REQUIRED_LIBRARIES ${CMAKE_THREAD_LIBS_INIT})
    endif()

    # compat.h
    configure_file(${PROJECT_SOURCE_DIR}/compat/compat.h.in ${PROJECT_BINARY_DIR}/compat/compat.h @ONLY)

    # compat functions, hidden by the global -fvisibility=hidden so that a shared library does not export them
    add_library(nccompat OBJECT ${PROJECT_SOURCE_DIR}/compat/compat.c)
    target_include_directories(nccompat PUBLIC ${PROJECT_BINARY_DIR}/compat)
    set_target_properties(nccompat PROPERTIES POSITION_INDEPENDENT_CODE ON)

    # the compat functions call pthread functions
    target_link_libraries(nccompat PUBLIC Threads::Threads)
endmacro()
