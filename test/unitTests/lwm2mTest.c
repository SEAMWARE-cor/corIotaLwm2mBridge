//
// FILE            lwm2mTest.c
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
#include <arpa/inet.h>                                // htons, htonl
#include <netinet/in.h>                               // sockaddr_in, sockaddr_in6
#include <poll.h>                                     // poll
#include <stdio.h>                                    // snprintf, fopen, fprintf, remove
#include <stdlib.h>                                   // mkstemp
#include <string.h>                                   // memcpy, memset, strlen
#include <sys/socket.h>                               // socket, bind, connect, send, recv
#include <unistd.h>                                   // close

#include "mocks.h"                                    // clock_gettimeMock
#include "lwm2mTest.h"                                // Own interface

extern void bridgeRegister(BridgeDriver* driverP);

BridgeDriver   driver;
int            serverPort;
CoapMessage    got;
unsigned char  observeToken[8];



int driverInit(const char* config)
{
  char file[] = "/tmp/lwm2mTestXXXXXX";
  int  fd     = -1;

  if (config != NULL)
  {
    char text[2048];
    int  len = snprintf(text, sizeof(text), config, serverPort);

    fd = mkstemp(file);
    COR_CHECK_INT(write(fd, text, len), len);
    close(fd);
  }

  driver            = (BridgeDriver) { 0 };
  driver.abiVersion = BRIDGE_ABI_VERSION;
  bridgeRegister(&driver);

  int r = driver.init((config != NULL) ? file : NULL, &testBroker);

  if (config != NULL)
    remove(file);
  return r;
}



void driverStart(void)
{
  struct sockaddr_in6 a   = { .sin6_family = AF_INET6 };
  socklen_t           len = sizeof(a);
  int                 fd  = socket(AF_INET6, SOCK_DGRAM, 0);

  bind(fd, (struct sockaddr*) &a, sizeof(a));         // port 0: a free one
  getsockname(fd, (struct sockaddr*) &a, &len);
  serverPort = ntohs(a.sin6_port);
  close(fd);

  COR_CHECK_INT(driverInit("{ \"iotalwm2m\": { \"server\": { \"port\": %d } } }"), BRIDGE_OK);
}



int clientOpen(void)
{
  struct sockaddr_in a  = { .sin_family = AF_INET, .sin_port = htons(serverPort), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  int                fd = socket(AF_INET, SOCK_DGRAM, 0);

  COR_CHECK_INT(connect(fd, (struct sockaddr*) &a, sizeof(a)), 0);
  return fd;
}



void clientSend(int fd, const void* bytes, int len)
{
  COR_CHECK_INT(send(fd, bytes, len, 0), len);
}



void clientSay(int fd, int type, int code, int mid, const char* token, int tokenLen, const char* path, const char* query, const char* payload)
{
  CoapMessage   m = { .type = type, .code = code, .mid = mid, .tkl = tokenLen };
  unsigned char dgram[2048];
  char          queries[256];

  if (tokenLen > 0)
    memcpy(m.token, token, tokenLen);
  if (path != NULL)
    coapPathAdd(&m, COAP_OPT_URI_PATH, path);

  snprintf(queries, sizeof(queries), "%s", (query != NULL) ? query : "");
  for (char* q = strtok(queries, "&"); q != NULL; q = strtok(NULL, "&"))
    coapOptionAdd(&m, COAP_OPT_URI_QUERY, q, strlen(q));

  if (payload != NULL)
  {
    m.payload    = (const unsigned char*) payload;
    m.payloadLen = strlen(payload);
  }

  clientSend(fd, dgram, __real_coapBuild(&m, dgram, sizeof(dgram)));
}



void clientAnswer(int fd, int type, int code, const char* payload)
{
  clientSay(fd, type, code, (type == COAP_ACK) ? got.mid : 0x7000 + got.mid % 0x1000, (const char*) got.token, got.tkl, NULL, NULL, payload);
}



const char* clientGot(int fd, int ms)
{
  static unsigned char buf[2048];
  static char          text[4096];
  static const char*   typeV[] = { "CON", "NON", "ACK", "RST" };
  struct pollfd        pfd     = { fd, POLLIN, 0 };

  if (poll(&pfd, 1, ms) != 1)
    return "";

  int n = recv(fd, buf, sizeof(buf), 0);

  if (coapParse(buf, n, &got) == false)
    return "not CoAP";

  int at = snprintf(text, sizeof(text), "%s %d.%02d", typeV[got.type], got.code >> 5, got.code & 0x1F);

  for (int ix = 0; ix < got.options; ix++)
  {
    CoapOption* oP    = &got.optionV[ix];
    bool        again = (ix > 0) && (oP[-1].number == oP->number);

    if (oP->number == COAP_OPT_URI_PATH)
      at += snprintf(&text[at], sizeof(text) - at, "%s/%.*s", again ? "" : " ", oP->len, (const char*) oP->value);
    else if (oP->number == COAP_OPT_LOCATION_PATH)
      at += snprintf(&text[at], sizeof(text) - at, "%s/%.*s", again ? "" : " location=", oP->len, (const char*) oP->value);
    else
    {
      const char* name = (oP->number == COAP_OPT_OBSERVE) ? "observe" : (oP->number == COAP_OPT_ACCEPT) ? "accept" : (oP->number == COAP_OPT_CONTENT_FORMAT) ? "format" : "?";

      at += snprintf(&text[at], sizeof(text) - at, " %s=%ld", name, coapOptionUint(&got, oP->number));
    }
  }

  if (got.payload != NULL)
    snprintf(&text[at], sizeof(text) - at, " '%.*s'", got.payloadLen, (const char*) got.payload);

  return text;
}



void clientRegister(int fd, const char* ep)
{
  char query[200];

  snprintf(query, sizeof(query), "ep=%s&lt=60", ep);
  clientSay(fd, COAP_CON, COAP_POST, 0x1001, "r", 1, "rd", query, "</3/0>");
  COR_CHECK(strncmp(clientGot(fd, 2000), "ACK 2.01 location=/rd/", 22) == 0);
}



void clientObserved(int fd, const char* ep, const char* path)
{
  char expected[128];

  clientRegister(fd, ep);
  snprintf(expected, sizeof(expected), "CON 0.01 observe=0 /%s accept=0", path);
  COR_CHECK_STR(clientGot(fd, 2000), expected);
  memcpy(observeToken, got.token, 8);
  clientAnswer(fd, COAP_ACK, COAP_CONTENT, "1");

  snprintf(expected, sizeof(expected), "{\"%s\":1,\"@deviceId\":\"%s\"} 0\n", path, ep);
  COR_CHECK(testBrokerAwait(expected, 2000));
}



static volatile double clockOffset = 0;

static int clockAhead(clockid_t clock, struct timespec* tsP)
{
  int r = __real_clock_gettime(clock, tsP);

  if (clock == CLOCK_MONOTONIC)
  {
    long ms = clockOffset * 1000;

    tsP->tv_sec  += ms / 1000;
    tsP->tv_nsec += (ms % 1000) * 1000000;
    if (tsP->tv_nsec >= 1000000000)
    {
      tsP->tv_sec  += 1;
      tsP->tv_nsec -= 1000000000;
    }
  }

  return r;
}

void clockForward(double seconds)
{
  clockOffset       += seconds;
  clock_gettimeMock  = clockAhead;
}
