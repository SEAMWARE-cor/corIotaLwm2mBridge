#ifndef TEST_LWM2MTEST_H_
#define TEST_LWM2MTEST_H_

//
// FILE            lwm2mTest.h
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// What the unit tests share: the plugin registered and started as the broker does it, and an LwM2M client - a UDP socket
// that says what the test tells it to, and what it is sent as one line of text
//
#include "corBase/corUnitTest.h"                      // COR_TEST, COR_CHECK*
#include "corBridge/BridgeDriver.h"                   // BridgeDriver
#include "corBridge/bridgeTestBroker.h"               // testBroker, testBrokerSaid, testBrokerAwait

#include "../../src/coap.h"                           // CoapMessage, COAP_*

extern BridgeDriver  driver;                          // the plugin's, once driverStart is called
extern int           serverPort;                      // the LwM2M server's, a free one, once driverStart is called

extern int           driverInit(const char* config);  // bridgeRegister, and init with a file that holds config (NULL: no file); %d: serverPort
extern void          driverStart(void);               // ... on serverPort, and it is up

//
// The client. clientGot: the next datagram the server sends - "" when there is none within ms - as
//
//   CON 0.01 /3303/0/5700 observe=0 accept=0
//   ACK 2.01 location=/rd/1
//   CON 0.03 /3311/0/5850 format=0 'on'
//
// and what it was parsed to in 'got' - its token and its message id are what an answer needs
//
extern CoapMessage   got;

extern int           clientOpen(void);
extern void          clientSend(int fd, const void* bytes, int len);
extern void          clientSay(int fd, int type, int code, int mid, const char* token, int tokenLen, const char* path, const char* query, const char* payload);
extern void          clientAnswer(int fd, int type, int code, const char* payload);     // to 'got': its token; an ACK its message id too
extern const char*   clientGot(int fd, int ms);
extern void          clientRegister(int fd, const char* ep);                            // POST /rd?ep=<ep>&lt=60, answered 2.01
extern void          clientObserved(int fd, const char* ep, const char* path);          // registered, the observation answered with 1; its token in observeToken

extern unsigned char observeToken[8];

extern void          clockForward(double seconds);    // CLOCK_MONOTONIC, from now on

#endif  // TEST_LWM2MTEST_H_
