#ifndef TEST_MOCKS_H_
#define TEST_MOCKS_H_

//
// FILE            mocks.h
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The functions that a unit test can replace (corBase corUnitTest.h, COR_MOCK) - one line each, the makefile reads them
//
#include <pthread.h>                                  // pthread_t
#include <stdio.h>                                    // FILE
#include <stdlib.h>                                   // size_t
#include <sys/socket.h>                               // socklen_t, struct sockaddr
#include <time.h>                                     // struct timespec, clockid_t

#include "corBase/corUnitTest.h"                      // COR_MOCK

#include "../../src/coap.h"                           // CoapMessage

COR_MOCK(void*, malloc, (size_t size), (size))
COR_MOCK(void*, calloc, (size_t n, size_t size), (n, size))
COR_MOCK(char*, strdup, (const char* s), (s))
COR_MOCK(size_t, fread, (void* buf, size_t size, size_t n, FILE* fP), (buf, size, n, fP))
COR_MOCK(int, pthread_create, (pthread_t* tidP, const pthread_attr_t* attrP, void* (*func)(void*), void* arg), (tidP, attrP, func, arg))
COR_MOCK(int, clock_gettime, (clockid_t clock, struct timespec* tsP), (clock, tsP))
COR_MOCK(int, socket, (int domain, int type, int protocol), (domain, type, protocol))
COR_MOCK(int, setsockopt, (int fd, int level, int name, const void* valueP, socklen_t len), (fd, level, name, valueP, len))
COR_MOCK(int, bind, (int fd, const struct sockaddr* aP, socklen_t len), (fd, aP, len))
COR_MOCK(ssize_t, sendto, (int fd, const void* buf, size_t len, int flags, const struct sockaddr* aP, socklen_t aLen), (fd, buf, len, flags, aP, aLen))
COR_MOCK(int, coapBuild, (CoapMessage* mP, unsigned char* buf, int size), (mP, buf, size))

#endif  // TEST_MOCKS_H_
