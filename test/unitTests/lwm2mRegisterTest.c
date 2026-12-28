//
// FILE            lwm2mRegisterTest.c
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The seam: the plugin registered, configured, given channels and stopped as the broker does it
//
#include <arpa/inet.h>                                // ntohs
#include <netinet/in.h>                               // sockaddr_in6
#include <stdio.h>                                    // FILE, snprintf

#include "mocks.h"                                    // freadMock, mallocMock, bindMock, pthread_createMock
#include "lwm2mTest.h"                                // driver, driverInit, driverStart

extern void bridgeRegister(BridgeDriver* driverP);



COR_TEST(registerFillsWhatTheBrokerHas)
{
  struct { int abi; bool info; bool service; bool typed; } v[] =
  {
    { 0,                  false, false, false },      // from before the handshake
    { 8,                  false, false, false },
    { 9,                  true,  false, false },
    { 11,                 true,  true,  false },
    { 15,                 true,  true,  true  },
    { BRIDGE_ABI_VERSION, true,  true,  true  }
  };

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    BridgeDriver d = { .abiVersion = v[ix].abi };

    bridgeRegister(&d);
    COR_CHECK_STR(d.alias, "iotalwm2m");
    COR_CHECK_INT(d.abiVersion, BRIDGE_ABI_VERSION);
    COR_CHECK((d.init != NULL) && (d.close != NULL) && (d.channelAdd != NULL) && (d.channelDel != NULL) && (d.publish != NULL));
    COR_CHECK((d.channelAddInfo  != NULL) == v[ix].info);
    COR_CHECK((d.serviceExecute  != NULL) == v[ix].service);
    COR_CHECK((d.serviceCancel   != NULL) == v[ix].service);
    COR_CHECK((d.serviceSchemes  != NULL) == v[ix].service);
    COR_CHECK((d.channelTypedAdd != NULL) == v[ix].typed);
    COR_CHECK_STR(d.versionInfo(), "iotalwm2m 0.1.0");
  }
}



COR_TEST(theServersPort)
{
  const char* bad[] = { "0", "65536", "-1", "\"5683\"", "56.5", "null" };

  for (int ix = 0; ix < (int) (sizeof(bad) / sizeof(bad[0])); ix++)
  {
    char config[128];

    snprintf(config, sizeof(config), "{ \"iotalwm2m\": { \"server\": { \"port\": %s } } }", bad[ix]);
    COR_CHECK_INT(driverInit(config), BRIDGE_ERR);
    driver.close();                                   // nothing to stop
  }

  driverStart();                                      // the port that is said: something answers on it
  int fd = clientOpen();
  clientSend(fd, "\x40\x00\x12\x34", 4);
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  driver.close();
}



//
// Nothing said: 5683. Whether this host has it free is not the test's to say - what it is asked for is
//
static int portAsked = 0;

static int noServer(pthread_t* tidP, const pthread_attr_t* attrP, void* (*func)(void*), void* arg)
{
  (void) tidP;
  (void) attrP;
  (void) func;
  (void) arg;
  return 11;
}

static size_t halfRead(void* buf, size_t size, size_t n, FILE* fP)
{
  (void) buf;
  (void) size;
  (void) fP;
  return n / 2;
}

static void* noMemory(size_t size)
{
  (void) size;
  return NULL;
}

static int portOf(int fd, const struct sockaddr* aP, socklen_t len)
{
  (void) fd;
  (void) len;
  portAsked = ntohs(((const struct sockaddr_in6*) aP)->sin6_port);
  return 0;
}

COR_TEST(noPortSaidIsCoapsOwn)
{
  const char* configV[] = { NULL, "{}", "{ \"iotalwm2m\": {} }", "{ \"iotalwm2m\": { \"server\": {} } }", "{ \"iotalwm2m\": 1 }", "not JSON" };

  bindMock           = portOf;
  pthread_createMock = noServer;

  for (int ix = 0; ix < (int) (sizeof(configV) / sizeof(configV[0])); ix++)
  {
    portAsked = 0;
    COR_CHECK_INT(driverInit(configV[ix]), BRIDGE_ERR);
    COR_CHECK_INT(portAsked, 5683);
  }

  //
  // A file that cannot be read: the same - the broker has read it, and said so if it could not
  //
  freadMock = halfRead;
  portAsked = 0;
  COR_CHECK_INT(driverInit("{ \"iotalwm2m\": { \"server\": { \"port\": 77 } } }"), BRIDGE_ERR);
  COR_CHECK_INT(portAsked, 5683);
  freadMock  = NULL;
  mallocMock = noMemory;
  portAsked  = 0;
  COR_CHECK_INT(driverInit("{ \"iotalwm2m\": { \"server\": { \"port\": 77 } } }"), BRIDGE_ERR);
  COR_CHECK_INT(portAsked, 5683);
  mallocMock = NULL;
  portAsked  = 0;
  driver     = (BridgeDriver) { .abiVersion = BRIDGE_ABI_VERSION };
  bridgeRegister(&driver);
  COR_CHECK_INT(driver.init("/no/such/file", &testBroker), BRIDGE_ERR);
  COR_CHECK_INT(portAsked, 5683);
}



COR_TEST(dataChannelsOnly)
{
  driverStart();

  COR_CHECK_INT(driver.channelTypedAdd("a", BridgeChannelTypeDataChannel, BridgeChannelTopic, BridgeDirectionIn, NULL), BRIDGE_OK);
  COR_CHECK_INT(driver.channelTypedAdd("b", BridgeChannelTypeAssetChannel, BridgeChannelTopic, BridgeDirectionIn, NULL), BRIDGE_UNSUPPORTED);
  COR_CHECK_STR(testBrokerSaid(), "channelStatusIn iotalwm2m b 1 the iotalwm2m bridge carries DataChannels only - a resource's value is a record\n");

  testBrokerForget();
  testBroker.abiVersion = 11;                         // a broker with no channelStatusIn: the log has the reason
  COR_CHECK_INT(driver.channelTypedAdd("b", BridgeChannelTypeAssetChannel, BridgeChannelTopic, BridgeDirectionIn, NULL), BRIDGE_UNSUPPORTED);
  COR_CHECK_STR(testBrokerSaid(), "");

  COR_CHECK_INT(driver.channelAdd("c", BridgeChannelTopic, BridgeDirectionIn), BRIDGE_OK);
  COR_CHECK_INT(driver.channelAddInfo("d", BridgeChannelTopic, BridgeDirectionIn, "[{\"key\":\"observe\",\"value\":\"3/0\"}]"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.channelDel("a"), BRIDGE_OK);
  COR_CHECK_INT(driver.channelDel("a"), BRIDGE_NOT_FOUND);
  COR_CHECK_INT(driver.channelDel("d"), BRIDGE_NOT_FOUND);
  driver.close();
}



//
// How an Execute ended, told to the broker: an older one has no serviceUpdateIn; one that does not take it is a warning
//
COR_TEST(theEndOfAnExecute)
{
  driverStart();

  int fd = clientOpen();

  clientRegister(fd, "a");
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x1", "{}"), BRIDGE_OK);
  COR_CHECK_INT(driver.serviceCancel("lwm2m://a/3/0/4", "x1"), BRIDGE_UNSUPPORTED);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  testBrokerAnswer = BRIDGE_ERR;
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m x1 completed - {} -\n", 2000));
  testBrokerAnswer = BRIDGE_OK;

  testBrokerForget();
  testBroker.abiVersion = 10;
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x2", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  clientSend(fd, "\x40\x00\x12\x34", 4);              // its answer: the server is past the one before it, but for the broker's call
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  driver.close();                                     // ... and close has waited for that one
  COR_CHECK_STR(testBrokerSaid(), "");
}
