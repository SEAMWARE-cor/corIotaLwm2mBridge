//
// FILE            lwm2mServerTest.c
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// The LwM2M server, and a client that talks to it over UDP. What each of them must answer is RFC 7252 (CoAP), RFC 7641 (Observe)
// and the README's
//
#include <arpa/inet.h>                                // ntohs
#include <errno.h>                                    // EACCES
#include <netinet/in.h>                               // sockaddr_in
#include <pthread.h>                                  // pthread_self, pthread_equal
#include <stdio.h>                                    // snprintf
#include <stdlib.h>                                   // rand_r
#include <string.h>                                   // memcpy, memset, strstr
#include <unistd.h>                                   // close, usleep

#include "mocks.h"                                    // *Mock
#include "lwm2mTest.h"                                // driver*, client*, clockForward

#define OBSERVE(paths)  "[{\"key\":\"observe\",\"value\":\"" paths "\"}]"



static int channelAdd(const char* endpoint, const char* info)
{
  return driver.channelAddInfo(endpoint, BridgeChannelTopic, BridgeDirectionBoth, info);
}



//
// ping - a CoAP ping: once it is answered, the server has seen what was sent before it, and sent what it answers that
//
static bool ping(int fd)
{
  clientSend(fd, "\x40\x00\x99\x99", 4);
  return strcmp(clientGot(fd, 2000), "RST 0.00") == 0;
}



COR_TEST(aRegistrationsLife)
{
  driverStart();
  COR_CHECK_INT(channelAdd("boiler", OBSERVE("3303/0/5700")), BRIDGE_OK);

  int fd = clientOpen();

  clientSay(fd, COAP_CON, COAP_POST, 0x0102, "tk", 2, "rd", "ep=boiler&lt=300&lwm2m=1.1&b=UQ", "</3/0>,</3303/0>");
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.01 location=/rd/1");
  COR_CHECK_INT(got.mid, 0x0102);                     // the answer in the ACK: the message id and the token of the request
  COR_CHECK_INT(got.tkl, 2);
  COR_CHECK(memcmp(got.token, "tk", 2) == 0);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3303/0/5700 accept=0");
  clientAnswer(fd, COAP_ACK, COAP_CONTENT, "21.5");
  COR_CHECK(testBrokerAwait("21.5", 2000));
  COR_CHECK_STR(testBrokerSaid(),
                "sampleIn iotalwm2m boiler {\"@deviceId\":\"boiler\",\"@lifetime\":300,\"@lwm2m\":\"1.1\",\"@binding\":\"UQ\",\"@objects\":\"</3/0>,</3303/0>\"} 0\n"
                "sampleIn iotalwm2m boiler {\"3303/0/5700\":21.5,\"@deviceId\":\"boiler\"} 0\n");

  clientSay(fd, COAP_CON, COAP_POST, 2, "", 0, "rd/1", "lt=600", NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.04");
  clientSay(fd, COAP_CON, COAP_POST, 3, "", 0, "rd/1", "lt=0", NULL);       // no lifetime: as it was
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.04");
  clientSay(fd, COAP_CON, COAP_POST, 4, "", 0, "rd/1", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.04");
  clientSay(fd, COAP_NON, COAP_POST, 5, "", 0, "rd/1", NULL, NULL);         // not confirmable: nor is the answer
  COR_CHECK_STR(clientGot(fd, 2000), "NON 2.04");

  clientSay(fd, COAP_CON, COAP_POST, 6, "", 0, "rd/77", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.04");
  clientSay(fd, COAP_CON, COAP_GET, 7, "", 0, "rd/1", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.05");
  clientSay(fd, COAP_CON, COAP_GET, 8, "", 0, "rd", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.04");
  clientSay(fd, COAP_CON, COAP_POST, 9, "", 0, "bs", "ep=boiler", NULL);    // the Bootstrap interface: not here
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.04");
  clientSay(fd, COAP_CON, COAP_POST, 10, "", 0, "rd", "lt=60", NULL);       // no endpoint name
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.00");
  clientSay(fd, COAP_CON, COAP_POST, 11, "", 0, "rd", "ep=", NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.00");

  clientSay(fd, COAP_CON, COAP_DELETE, 12, "", 0, "rd/77", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.04");
  clientSay(fd, COAP_CON, COAP_DELETE, 13, "", 0, "rd/1", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.02");
  clientSay(fd, COAP_CON, COAP_POST, 14, "", 0, "rd/1", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 4.04");

  driver.close();
}



COR_TEST(theDefaultsOfARegistration)
{
  driverStart();
  COR_CHECK_INT(channelAdd("*", NULL), BRIDGE_OK);

  int fd = clientOpen();

  clientSay(fd, COAP_CON, COAP_POST, 1, "", 0, "rd", "ep=a", NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.01 location=/rd/1");
  COR_CHECK(testBrokerAwait("{\"@deviceId\":\"a\",\"@lifetime\":86400,\"@lwm2m\":\"1.0\",\"@binding\":\"U\",\"@objects\":\"\"} 0\n", 2000));
  clientSay(fd, COAP_CON, COAP_POST, 2, "", 0, "rd", "ep=b\"\\&lt=-5", NULL);     // a name JSON must escape
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.01 location=/rd/2");
  COR_CHECK(testBrokerAwait("{\"@deviceId\":\"b\\\"\\\\\",\"@lifetime\":86400,", 2000));

  driver.close();
}



//
// text/plain as JSON: a number when it reads as one - in decimal, as LwM2M writes it - else a string
//
COR_TEST(textAsJson)
{
  const char* v[][2] =
  {
    { "0",                    "0"                          },
    { "-7",                   "-7"                         },
    { "9223372036854775807",  "9223372036854775807"        },
    { "-9223372036854775808", "-9223372036854775808"       },
    { "21.25",                "21.25"                      },
    { "-0.5",                 "-0.5"                       },
    { "1e2",                  "100"                        },
    { "low",                  "\"low\""                    },
    { "",                     "\"\""                       },
    { "12 V",                 "\"12 V\""                   },
    { " 5",                   "\" 5\""                     },
    { "\t5",                  "\"\\t5\""                   },
    { "\n5",                  "\"\\n5\""                   },
    { "0x10",                 "\"0x10\""                   },
    { "-0x10",                "\"-0x10\""                  },
    { "+0X1p3",               "\"+0X1p3\""                 },
    { "nan",                  "\"nan\""                    },
    { "inf",                  "\"inf\""                    },
    { "1e999",                "\"1e999\""                  },
    { "a\"b\\c",              "\"a\\\"b\\\\c\""            }
  };

  driverStart();
  COR_CHECK_INT(channelAdd("s", OBSERVE("3/0/1")), BRIDGE_OK);

  int fd = clientOpen();

  clientObserved(fd, "s", "3/0/1");
  memcpy(got.token, observeToken, 8);
  got.tkl = 8;

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    char expected[128];

    testBrokerForget();
    got.mid = ix;
    clientAnswer(fd, COAP_NON, COAP_CONTENT, v[ix][0]);
    snprintf(expected, sizeof(expected), "sampleIn iotalwm2m s {\"3/0/1\":%s,\"@deviceId\":\"s\"} 0\n", v[ix][1]);
    testBrokerAwait(" 0\n", 2000);
    COR_CHECK_STR(testBrokerSaid(), expected);
  }

  //
  // A long value is the whole value, up to what a datagram holds; a longer datagram is dropped, not cut
  //
  char value[2100];

  testBrokerForget();
  memset(value, 'a', sizeof(value));
  value[2000] = 0;
  clientAnswer(fd, COAP_NON, COAP_CONTENT, value);
  COR_CHECK(testBrokerAwait(" 0\n", 2000));
  COR_CHECK_INT(strspn(strstr(testBrokerSaid(), "\"3/0/1\":\"") + 9, "a"), 2000);

  testBrokerForget();
  unsigned char big[2049] = { 0x58, COAP_CONTENT, 0, 1 };
  memcpy(&big[4], observeToken, 8);
  big[12] = 0xFF;
  memset(&big[13], 'b', sizeof(big) - 13);
  clientSend(fd, big, sizeof(big));
  COR_CHECK(ping(fd));
  driver.close();
  COR_CHECK_STR(testBrokerSaid(), "");
}



//
// notify - a notification with a content format
//
static void notify(int fd, const char* format, int formatLen, const char* payload)
{
  CoapMessage   m = { .type = COAP_CON, .code = COAP_CONTENT, .mid = 0x4242, .tkl = 8 };
  unsigned char dgram[256];

  memcpy(m.token, observeToken, 8);
  coapOptionAdd(&m, COAP_OPT_OBSERVE, "\x05", 1);
  coapOptionAdd(&m, COAP_OPT_CONTENT_FORMAT, format, formatLen);
  m.payload    = (const unsigned char*) payload;
  m.payloadLen = strlen(payload);
  clientSend(fd, dgram, __real_coapBuild(&m, dgram, sizeof(dgram)));
}

COR_TEST(textIsTheOneFormat)
{
  driverStart();
  COR_CHECK_INT(channelAdd("s", OBSERVE("3/0/1")), BRIDGE_OK);

  int fd = clientOpen();

  clientObserved(fd, "s", "3/0/1");
  testBrokerForget();

  notify(fd, "", 0, "2");                             // text/plain
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");     // confirmable: acknowledged
  COR_CHECK_INT(got.mid, 0x4242);
  notify(fd, "\x06\x05", 2, "3");                     // 1541: the drafts' text
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  notify(fd, "\x2d\x16", 2, "4");                     // 11542: TLV - not taken
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  notify(fd, "", 0, "5");
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  driver.close();
  COR_CHECK_STR(testBrokerSaid(), "sampleIn iotalwm2m s {\"3/0/1\":2,\"@deviceId\":\"s\"} 0\n"
                                  "sampleIn iotalwm2m s {\"3/0/1\":3,\"@deviceId\":\"s\"} 0\n"
                                  "sampleIn iotalwm2m s {\"3/0/1\":5,\"@deviceId\":\"s\"} 0\n");
}



//
// RFC 7641, 3.6: a notification that is not asked for (any more) is reset - confirmable or not - and the client stops
//
COR_TEST(aNotificationNoObservationHas)
{
  driverStart();
  COR_CHECK_INT(channelAdd("s", OBSERVE("3/0/1,3/0/9")), BRIDGE_OK);

  int fd = clientOpen();

  clientSay(fd, COAP_CON, COAP_CONTENT, 0x0701, "unknown1", 8, NULL, NULL, "9");
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  COR_CHECK_INT(got.mid, 0x0701);
  clientSay(fd, COAP_NON, COAP_CONTENT, 0x0702, "unknown1", 8, NULL, NULL, "9");
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  COR_CHECK_INT(got.mid, 0x0702);
  clientSay(fd, COAP_NON, COAP_CONTENT, 0x0703, "abc", 3, NULL, NULL, "9");   // no token of ours: they are 8 bytes
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  clientSay(fd, COAP_ACK, COAP_CONTENT, 0x0704, "unknown1", 8, NULL, NULL, "9");
  clientSay(fd, COAP_RST, COAP_GET, 0x0705, "", 0, "rd", NULL, NULL);         // an ACK and an RST are never answered
  clientSay(fd, COAP_ACK, COAP_POST, 0x0706, "", 0, "rd", "ep=z", NULL);
  COR_CHECK(ping(fd));

  //
  // An error is an observation's last notification (3.2): the next one is reset
  //
  clientObserved(fd, "s", "3/0/1");
  memcpy(got.token, observeToken, 8);
  got.tkl = 8;
  clientAnswer(fd, COAP_CON, COAP_CODE(2, 3), NULL);  // 2.03: no value, no error
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3/0/9 accept=0");
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  memcpy(got.token, observeToken, 8);
  got.tkl = 8;
  clientAnswer(fd, COAP_CON, COAP_NOT_FOUND, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  memcpy(got.token, observeToken, 8);
  got.tkl = 8;
  clientAnswer(fd, COAP_CON, COAP_CONTENT, "2");
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");

  driver.close();
  COR_CHECK(strstr(testBrokerSaid(), "{\"3/0/1\":2") == NULL);
}



//
// RFC 7252, 4.2: a confirmable message that is malformed is rejected with an RST, one that is not confirmable is ignored
//
COR_TEST(whatIsNoMessage)
{
  driverStart();

  int fd = clientOpen();

  clientSend(fd, "\x40\x01\x11\x11\xff", 5);
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  COR_CHECK_INT(got.mid, 0x1111);
  clientSend(fd, "\x40\x00\x11\x12\x00", 5);          // an empty message with an option
  COR_CHECK_STR(clientGot(fd, 2000), "RST 0.00");
  COR_CHECK_INT(got.mid, 0x1112);

  clientSend(fd, "\x50\x01\x11\x13\xff", 5);          // NON
  clientSend(fd, "\x80\x01\x11\x14", 4);              // another version: ignored, whatever it is (3)
  clientSend(fd, "\x40\x01\x11", 3);
  clientSend(fd, "", 0);
  clientSend(fd, "\x50\x00\x11\x15", 4);              // an empty NON
  COR_CHECK(ping(fd));

  //
  // Noise: the server is there after it
  //
  unsigned int seed = 11;

  for (int round = 0; round < 2000; round++)
  {
    unsigned char bytes[48];
    int           len = 1 + rand_r(&seed) % sizeof(bytes);

    for (int ix = 0; ix < len; ix++)
      bytes[ix] = rand_r(&seed);
    bytes[0] = 0x50 | (bytes[0] & 0x23);              // NON or RST
    clientSend(fd, bytes, len);
    if (round % 50 == 0)
    {
      clientSend(fd, "\x40\x00\x99\x99", 4);
      while ((strcmp(clientGot(fd, 2000), "RST 0.00") != 0) || (got.mid != 0x9999))
        ;
    }
  }

  driver.close();
}



COR_TEST(theDataChannelOfAClient)
{
  driverStart();
  COR_CHECK_INT(channelAdd("lamp-*",  OBSERVE("1/0/1")), BRIDGE_OK);
  COR_CHECK_INT(channelAdd("*",       OBSERVE("9/0/9, 1/0/1")), BRIDGE_OK);
  COR_CHECK_INT(channelAdd("lamp-7",  OBSERVE("/7/0/7")), BRIDGE_OK);
  COR_CHECK_INT(channelAdd("la*",     OBSERVE("2/0/2")), BRIDGE_OK);
  COR_CHECK_INT(channelAdd("lamp-77", NULL), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "lamp-7");                       // its own
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /7/0/7 accept=0");
  clientAnswer(fd, COAP_ACK, COAP_CONTENT, "7");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m lamp-7 {\"7/0/7\":7,\"@deviceId\":\"lamp-7\"} 0\n", 2000));

  int fd2 = clientOpen();

  clientRegister(fd2, "lamp-8");                      // the longest prefix
  COR_CHECK_STR(clientGot(fd2, 2000), "CON 0.01 observe=0 /1/0/1 accept=0");
  unsigned char token8[8];
  memcpy(token8, got.token, 8);
  clientAnswer(fd2, COAP_ACK, COAP_CONTENT, "8");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m lamp-* {\"1/0/1\":8,\"@deviceId\":\"lamp-8\"} 0\n", 2000));

  //
  // lamp-* removed: lamp-8 is la*'s, and observed as that one says. What it notifies of 1/0/1 is reset
  //
  COR_CHECK_INT(driver.channelDel("lamp-*"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd2, 2000), "CON 0.01 observe=0 /2/0/2 accept=0");
  clientAnswer(fd2, COAP_ACK, COAP_CONTENT, "22");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m la* {\"2/0/2\":22,\"@deviceId\":\"lamp-8\"} 0\n", 2000));
  clientSay(fd2, COAP_NON, COAP_CONTENT, 1, (char*) token8, 8, NULL, NULL, "88");
  COR_CHECK_STR(clientGot(fd2, 2000), "RST 0.00");

  //
  // la* removed too: *'s two
  //
  COR_CHECK_INT(driver.channelDel("la*"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd2, 2000), "CON 0.01 observe=0 /9/0/9 accept=0");
  clientAnswer(fd2, COAP_ACK, COAP_NOT_FOUND, NULL);  // a resource it does not have
  COR_CHECK_STR(clientGot(fd2, 2000), "CON 0.01 observe=0 /1/0/1 accept=0");
  memcpy(token8, got.token, 8);
  clientAnswer(fd2, COAP_ACK, COAP_CONTENT, "88");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m * {\"1/0/1\":88,\"@deviceId\":\"lamp-8\"} 0\n", 2000));

  //
  // A DataChannel of its own, made while it is registered: 1/0/1 is observed already - not again
  //
  COR_CHECK_INT(channelAdd("lamp-8", OBSERVE("1/0/1")), BRIDGE_OK);
  clientSay(fd2, COAP_NON, COAP_CONTENT, 2, (char*) token8, 8, NULL, NULL, "89");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m lamp-8 {\"1/0/1\":89,\"@deviceId\":\"lamp-8\"} 0\n", 2000));
  COR_CHECK(ping(fd2));

  //
  // No DataChannel at all: a client registers all the same
  //
  COR_CHECK_INT(driver.channelDel("*"), BRIDGE_OK);
  int fd3 = clientOpen();
  clientRegister(fd3, "other");
  COR_CHECK(ping(fd3));

  driver.close();
  COR_CHECK(strstr(testBrokerSaid(), "other") == NULL);
  COR_CHECK(strstr(testBrokerSaid(), "{\"1/0/1\":88,\"@deviceId\":\"lamp-8\"} 0\nsampleIn iotalwm2m lamp-8 {\"1/0/1\":89") != NULL);
}



//
// A value on its way when its DataChannel goes: the response is acknowledged, and is no record
//
COR_TEST(aResponseNoDataChannelHas)
{
  driverStart();
  COR_CHECK_INT(channelAdd("s", OBSERVE("3/0/1")), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "s");
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3/0/1 accept=0");
  COR_CHECK(testBrokerAwait("\"@objects\"", 2000));   // the registration's record: handed over after its answer is sent
  COR_CHECK_INT(driver.channelDel("s"), BRIDGE_OK);
  testBrokerForget();
  clientAnswer(fd, COAP_CON, COAP_CONTENT, "5");
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  driver.close();
  COR_CHECK_STR(testBrokerSaid(), "");
}



COR_TEST(endpointsAreChecked)
{
  const char* badV[] = { "", "a/b", "a*b", "**", "*a" };
  const char* infoV[] =
  {
    OBSERVE("3/0"), OBSERVE("3/0/1/2"), OBSERVE("3//1"), OBSERVE("3/0/"), OBSERVE("3/x/1"), OBSERVE("3/0/1,a"), OBSERVE("//"),
    OBSERVE("1234567890/1234567890/12345678901"),     // 33 characters: no path is that long
    "[{\"key\":\"observes\",\"value\":\"3/0/1\"}]", "[{\"key\":\"observe\"}]", "[{\"value\":\"3/0/1\"}]", "[{\"key\":1,\"value\":\"3/0/1\"}]",
    "[{\"key\":\"observe\",\"value\":3}]", "[1]", "[{}]"
  };
  char name[200];
  char info[1024];
  int  at;

  driverStart();

  for (int ix = 0; ix < (int) (sizeof(badV) / sizeof(badV[0])); ix++)
    COR_CHECK_INT(channelAdd(badV[ix], NULL), BRIDGE_BAD_INPUT);
  for (int ix = 0; ix < (int) (sizeof(infoV) / sizeof(infoV[0])); ix++)
  {
    COR_CHECK_INT(channelAdd("a", infoV[ix]), BRIDGE_BAD_INPUT);
    COR_CHECK_INT(driver.channelDel("a"), BRIDGE_NOT_FOUND);
  }

  memset(name, 'n', sizeof(name));
  name[128] = 0;
  COR_CHECK_INT(channelAdd(name, NULL), BRIDGE_BAD_INPUT);
  name[127] = 0;
  COR_CHECK_INT(channelAdd(name, NULL), BRIDGE_OK);

  //
  // 32 resources, not 33
  //
  for (int paths = 32; paths <= 33; paths++)
  {
    at = snprintf(info, sizeof(info), "[{\"key\":\"observe\",\"value\":\"1/0/0");
    for (int ix = 1; ix < paths; ix++)
      at += snprintf(&info[at], sizeof(info) - at, ",1/0/%d", ix);
    snprintf(&info[at], sizeof(info) - at, "\"}]");
    COR_CHECK_INT(channelAdd("many", info), (paths == 32) ? BRIDGE_OK : BRIDGE_BAD_INPUT);
  }

  driver.close();
}



COR_TEST(aWriteIsAPut)
{
  driverStart();
  COR_CHECK_INT(channelAdd("lamp", NULL), BRIDGE_OK);
  COR_CHECK_INT(channelAdd("l*", NULL), BRIDGE_OK);

  int fd = clientOpen();

  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":true}"), BRIDGE_ERR);       // not registered
  clientRegister(fd, "lamp");

  struct { const char* json; const char* payload; } v[] =
  {
    { "true",                  "1"                      },
    { "false",                 "0"                      },
    { "42",                    "42"                     },
    { "-9223372036854775808",  "-9223372036854775808"   },
    { "21.3",                  "21.3"                   },
    { "0.30000000000000004",   "0.30000000000000004"    },       // 17 digits, when 15 are not the number
    { "\"on\"",                "on"                     }
  };

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    char json[128];
    char expected[128];

    snprintf(json, sizeof(json), "{\"3311/0/5850\":%s}", v[ix].json);
    COR_CHECK_INT(driver.publish("lamp", json), BRIDGE_OK);
    snprintf(expected, sizeof(expected), "CON 0.03 /3311/0/5850 format=0 '%s'", v[ix].payload);
    COR_CHECK_STR(clientGot(fd, 2000), expected);
    clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  }

  //
  // Two resources: two Writes. The device the fragment names, on a DataChannel of many
  //
  COR_CHECK_INT(driver.publish("l*", "{\"@deviceId\":\"lamp\",\"3311/0/5850\":true,\"/3311/0/5851\":5}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.03 /3311/0/5850 format=0 '1'");
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.03 /3311/0/5851 format=0 '5'");
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);

  COR_CHECK_INT(driver.publish("none", "{\"3311/0/5850\":1}"), BRIDGE_NOT_FOUND);
  COR_CHECK_INT(driver.publish("l*",   "{\"3311/0/5850\":1}"), BRIDGE_BAD_INPUT);                    // which device?
  COR_CHECK_INT(driver.publish("lamp", "[1]"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":1,\"brightness\":2}"), BRIDGE_BAD_INPUT);   // whole or not at all
  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":1,\"1/0/1\":null}"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":[1]}"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.publish("lamp", "{\"3311/0/5850\":{\"a\":1}}"), BRIDGE_BAD_INPUT);

  char json[1024];
  int  at = snprintf(json, sizeof(json), "{\"1/0/0\":0");
  for (int ix = 1; ix < 17; ix++)
    at += snprintf(&json[at], sizeof(json) - at, ",\"1/0/%d\":0", ix);
  snprintf(&json[at], sizeof(json) - at, "}");
  COR_CHECK_INT(driver.publish("lamp", json), BRIDGE_BAD_INPUT);                                     // 17 resources: 16 at the most

  char longText[400];
  memset(longText, 'x', 256);
  snprintf(&longText[256], 10, "\"}");
  snprintf(json, sizeof(json), "{\"1/0/1\":\"%s", longText);
  COR_CHECK_INT(driver.publish("lamp", json), BRIDGE_BAD_INPUT);                                     // 256 characters: 255 at the most

  COR_CHECK(ping(fd));                                // nothing was sent for any of them
  driver.close();
}



//
// A Write the device refuses: the resource is read back, and the record is what the device has
//
COR_TEST(aRefusedWriteIsReadBack)
{
  driverStart();
  COR_CHECK_INT(channelAdd("lamp", NULL), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "lamp");
  COR_CHECK_INT(driver.publish("lamp", "{\"3/0/1\":\"X\"}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.03 /3/0/1 format=0 'X'");
  clientAnswer(fd, COAP_ACK, COAP_METHOD_NOT_ALLOWED, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 /3/0/1 accept=0");
  clientAnswer(fd, COAP_ACK, COAP_CONTENT, "Lumen");
  COR_CHECK(testBrokerAwait("sampleIn iotalwm2m lamp {\"3/0/1\":\"Lumen\",\"@deviceId\":\"lamp\"} 0\n", 2000));

  COR_CHECK_INT(driver.publish("lamp", "{\"3/0/1\":\"Y\"}"), BRIDGE_OK);                             // it cannot be read either: that is all
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.03 /3/0/1 format=0 'Y'");
  clientAnswer(fd, COAP_ACK, COAP_NOT_FOUND, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 /3/0/1 accept=0");
  clientAnswer(fd, COAP_ACK, COAP_NOT_FOUND, NULL);
  COR_CHECK(ping(fd));
  driver.close();
}



COR_TEST(anExecuteIsAPost)
{
  const char* badV[] = { "http://a/3/0/4", "lwm2m://a", "lwm2m:///3/0/4", "lwm2m://a/3/0", "lwm2m://a/3/0/4/5", "lwm2m://a/x" };
  char        url[256];
  char        input[600];

  driverStart();

  int fd = clientOpen();

  clientRegister(fd, "a");

  for (int ix = 0; ix < (int) (sizeof(badV) / sizeof(badV[0])); ix++)
    COR_CHECK_INT(driver.serviceExecute(badV[ix], "x", "{}"), BRIDGE_BAD_INPUT);
  snprintf(url, sizeof(url), "lwm2m://%0128d/3/0/4", 1);
  COR_CHECK_INT(driver.serviceExecute(url, "x", "{}"), BRIDGE_BAD_INPUT);

  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "[]"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{\"arguments\":"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{\"arguments\":3}"), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{\"speed\":\"3\"}"), BRIDGE_BAD_INPUT);
  snprintf(input, sizeof(input), "{\"arguments\":\"%0512d\"}", 0);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", input), BRIDGE_BAD_INPUT);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://b/3/0/4", "x", "{}"), BRIDGE_ERR);

  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x1", NULL), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m x1 completed - {} -\n", 2000));

  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x2", "{\"id\":\"urn:a\",\"type\":\"T\",\"arguments\":\"0='fast',1=3\"}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4 format=0 '0='fast',1=3'");
  clientAnswer(fd, COAP_ACK, COAP_METHOD_NOT_ALLOWED, NULL);
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m x2 failed - - {\"type\":\"https://uri.etsi.org/ngsi-ld/errors/InternalError\","
                            "\"title\":\"The LwM2M Execute failed\",\"status\":502,\"detail\":\"the device answered 4.05 to the Execute of /3/0/4\"}\n", 2000));

  //
  // Acknowledged first, answered later - in a message of its own, confirmable (RFC 7252, 5.2.2)
  //
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x3", "{\"arguments\":\"\"}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  CoapMessage request = got;
  unsigned char ack[4] = { 0x60, 0, request.mid >> 8, request.mid & 0xFF };
  clientSend(fd, ack, 4);
  COR_CHECK(ping(fd));
  clockForward(50);                                   // no retransmission, and not given up: a response may take 60 s
  COR_CHECK_STR(clientGot(fd, 200), "");
  got = request;
  clientAnswer(fd, COAP_CON, COAP_CHANGED, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 0.00");
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m x3 completed - {} -\n", 2000));

  //
  // Reset; and a reset of something no one asked
  //
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x4", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  unsigned char other[4] = { 0x70, 0, (got.mid >> 8) ^ 1, got.mid & 0xFF };
  unsigned char rst[4]   = { 0x70, 0, got.mid >> 8, got.mid & 0xFF };
  clientSend(fd, other, 4);
  clientSend(fd, rst, 4);
  COR_CHECK(testBrokerAwait("x4 failed - - {\"type\":\"https://uri.etsi.org/ngsi-ld/errors/InternalError\",\"title\":\"The LwM2M Execute failed\","
                            "\"status\":502,\"detail\":\"the device reset the Execute\"}\n", 2000));

  driver.close();
}



//
// RFC 7252, 4.2 and 4.8: 2 s, then twice as long each time, 4 retransmissions. (The README: no random factor)
//
COR_TEST(whatIsNotAcknowledgedIsSentAgain)
{
  driverStart();
  COR_CHECK_INT(channelAdd("a", OBSERVE("3/0/1")), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "a");
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3/0/1 accept=0");
  clientAnswer(fd, COAP_ACK, COAP_CONTENT, "1");
  COR_CHECK(testBrokerAwait("{\"3/0/1\":1", 2000));

  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  int mid = got.mid;

  for (int wait = 2; wait <= 16; wait *= 2)
  {
    clockForward(wait - 1);
    COR_CHECK_STR(clientGot(fd, 200), "");
    clockForward(1);
    clientSay(fd, COAP_CON, COAP_POST, 9, "", 0, "rd/1", NULL, NULL);        // alive: the registration does not lapse
    const char* first = clientGot(fd, 2000);
    COR_CHECK((strcmp(first, "CON 0.02 /3/0/4") == 0) || (strcmp(first, "ACK 2.04") == 0));
    if (got.type == COAP_CON)
      COR_CHECK_INT(got.mid, mid);
    COR_CHECK(clientGot(fd, 2000)[0] != 0);
    if (got.type == COAP_CON)
      COR_CHECK_INT(got.mid, mid);
  }

  COR_CHECK(strstr(testBrokerSaid(), "serviceUpdateIn") == NULL);
  clockForward(32);
  COR_CHECK(testBrokerAwait("\"detail\":\"the device did not answer the Execute\"}\n", 2000));

  //
  // Acknowledged, and no response in 60 s; and an observation no one answers
  //
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "y", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  unsigned char ack[4] = { 0x60, 0, got.mid >> 8, got.mid & 0xFF };
  clientSend(fd, ack, 4);
  COR_CHECK(ping(fd));
  clientSay(fd, COAP_CON, COAP_POST, 9, "", 0, "rd/1", "lt=1000", NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.04");
  testBrokerForget();
  clockForward(61);
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m y failed", 2000));

  driver.close();
}



//
// A registration ends - made again, removed, not updated in its lifetime: the Executes in flight fail, the others' do not
//
COR_TEST(whatEndsWithARegistration)
{
  driverStart();
  COR_CHECK_INT(channelAdd("a", OBSERVE("3/0/1")), BRIDGE_OK);

  int fdB = clientOpen();
  int fd  = clientOpen();

  clientSay(fdB, COAP_CON, COAP_POST, 1, "", 0, "rd", "ep=b&lt=1000", NULL);
  COR_CHECK_STR(clientGot(fdB, 2000), "ACK 2.01 location=/rd/1");
  COR_CHECK_INT(driver.serviceExecute("lwm2m://b/3/0/4", "xb", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fdB, 2000), "CON 0.02 /3/0/4");
  unsigned char ack[4] = { 0x60, 0, got.mid >> 8, got.mid & 0xFF };
  clientSend(fdB, ack, 4);
  COR_CHECK(ping(fdB));

  clientObserved(fd, "a", "3/0/1");
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x1", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  clientObserved(fd, "a", "3/0/1");
  COR_CHECK(testBrokerAwait("serviceUpdateIn iotalwm2m x1 failed", 2000));
  COR_CHECK(testBrokerAwait("\"detail\":\"the device registered again\"}\n", 2000));

  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x2", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  clientSay(fd, COAP_CON, COAP_DELETE, 5, "", 0, "rd/3", NULL, NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.02");
  COR_CHECK(testBrokerAwait("\"detail\":\"the device de-registered\"}\n", 2000));
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x3", "{}"), BRIDGE_ERR);

  clientSay(fd, COAP_CON, COAP_POST, 6, "", 0, "rd", "ep=a&lt=20", NULL);
  COR_CHECK_STR(clientGot(fd, 2000), "ACK 2.01 location=/rd/4");
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3/0/1 accept=0");
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x4", "{}"), BRIDGE_OK);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  unsigned char ack4[4] = { 0x60, 0, got.mid >> 8, got.mid & 0xFF };
  clientSend(fd, ack4, 4);
  COR_CHECK(ping(fd));
  clockForward(25);
  COR_CHECK(testBrokerAwait("\"detail\":\"the device's registration lapsed\"}\n", 2000));
  clientSay(fd, COAP_CON, COAP_POST, 7, "", 0, "rd/4", NULL, NULL);
  const char* s;
  while (strncmp(s = clientGot(fd, 2000), "CON", 3) == 0)     // the observation, sent again meanwhile
    ;
  COR_CHECK_STR(s, "ACK 4.04");

  COR_CHECK(strstr(testBrokerSaid(), "xb") == NULL);
  driver.close();                                     // xb still in flight: not reported, the broker is stopping
  COR_CHECK(strstr(testBrokerSaid(), "xb") == NULL);
}



COR_TEST(onlySoManyRequestsInFlight)
{
  driverStart();
  COR_CHECK_INT(channelAdd("a", NULL), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "a");
  for (int ix = 0; ix < 1024; ix++)
    COR_CHECK_INT(driver.publish("a", "{\"1/0/1\":1}"), BRIDGE_OK);
  COR_CHECK_INT(driver.publish("a", "{\"1/0/1\":1}"), BRIDGE_ERR);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_ERR);

  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.03 /1/0/1 format=0 '1'");
  CoapMessage first = got;
  while (clientGot(fd, 0)[0] != 0)                    // the socket's buffer emptied
    ;
  got = first;
  clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
  COR_CHECK(ping(fd));                                // the one before it is done
  COR_CHECK_INT(driver.publish("a", "{\"1/0/1\":1}"), BRIDGE_OK);
  driver.close();
}



// -----------------------------------------------------------------------------
//
// The system's failures
//
static int noSocket(int domain, int type, int protocol)
{
  (void) domain;
  (void) type;
  (void) protocol;
  errno = EACCES;
  return -1;
}

static int noOption(int fd, int level, int name, const void* valueP, socklen_t len)
{
  (void) fd;
  (void) level;
  (void) name;
  (void) valueP;
  (void) len;
  errno = EACCES;
  return -1;
}

static int noThread(pthread_t* tidP, const pthread_attr_t* attrP, void* (*func)(void*), void* arg)
{
  (void) tidP;
  (void) attrP;
  (void) func;
  (void) arg;
  return 11;
}

COR_TEST(theServerCannotOpen)
{
  driverStart();

  BridgeDriver first = driver;                        // it has the port

  COR_CHECK_INT(first.abiVersion, BRIDGE_ABI_VERSION);
  int fd = clientOpen();
  COR_CHECK(ping(fd));
  driver.close();

  const char* config = "{ \"iotalwm2m\": { \"server\": { \"port\": %d } } }";

  socketMock = noSocket;
  COR_CHECK_INT(driverInit(config), BRIDGE_ERR);
  socketMock     = NULL;
  setsockoptMock = noOption;
  COR_CHECK_INT(driverInit(config), BRIDGE_ERR);
  setsockoptMock     = NULL;
  pthread_createMock = noThread;
  COR_CHECK_INT(driverInit(config), BRIDGE_ERR);
  pthread_createMock = NULL;
  driver.close();                                     // nothing to stop

  struct sockaddr_storage a;
  socklen_t               len = sizeof(a);
  int                     taken;

  getsockname(fd, (struct sockaddr*) &a, &len);       // the client's own port: taken
  taken      = serverPort;
  serverPort = ntohs(((struct sockaddr_in*) &a)->sin_port);
  COR_CHECK_INT(driverInit(config), BRIDGE_ERR);
  serverPort = taken;
  COR_CHECK_INT(driverInit(config), BRIDGE_OK);       // and none of them left the port taken
  COR_CHECK(ping(fd));
  driver.close();
}



static ssize_t cannotSend(int fd, const void* buf, size_t len, int flags, const struct sockaddr* aP, socklen_t aLen)
{
  (void) fd;
  (void) buf;
  (void) len;
  (void) flags;
  (void) aP;
  (void) aLen;
  errno = EACCES;
  return -1;
}

static int doesNotFit(CoapMessage* mP, unsigned char* buf, int size)
{
  (void) mP;
  (void) buf;
  (void) size;
  return -1;
}

//
// The nth calloc, malloc or strdup from now on fails - the ones of the thread that says so, or (serverOnly) of the server's
//
static volatile int  failAt;                          // 1: the next one; 0: none
static volatile bool failed;
static pthread_t     testThread;
static bool          serverOnly;

static bool fails(void)
{
  if ((failAt == 0) || ((pthread_equal(pthread_self(), testThread) != 0) == serverOnly))
    return false;
  if (--failAt > 0)
    return false;
  failed = true;
  return true;
}

static void* callocFails(size_t n, size_t size) { return fails() ? NULL : __real_calloc(n, size); }
static void* mallocFails(size_t size)           { return fails() ? NULL : __real_malloc(size);    }
static char* strdupFails(const char* s)         { return fails() ? NULL : __real_strdup(s);       }

static void failTheNth(int n, bool server)
{
  testThread = pthread_self();
  serverOnly = server;
  failed     = false;
  callocMock = callocFails;
  mallocMock = mallocFails;
  strdupMock = strdupFails;
  failAt     = n;
}

static bool failedNow(void)
{
  for (int ms = 0; (failed == false) && (ms < 2000); ms++)
    usleep(1000);
  failAt = 0;
  return failed;
}

COR_TEST(noMemoryForAnEndpoint)
{
  driverStart();

  // the info's copy, the endpoint, its two strings: BRIDGE_ERR, not a refusal of what was asked for
  int n;
  for (n = 1; ; n++)
  {
    failTheNth(n, false);

    int r = channelAdd("a", OBSERVE("3/0/1"));

    if (failed == false)
    {
      COR_CHECK_INT(r, BRIDGE_OK);
      break;
    }
    COR_CHECK_INT(r, BRIDGE_ERR);
    COR_CHECK_INT(driver.channelDel("a"), BRIDGE_NOT_FOUND);
  }
  COR_CHECK_INT(n, 5);
  failAt = 0;
  driver.close();
}

COR_TEST(noMemoryForARequest)
{
  driverStart();
  COR_CHECK_INT(channelAdd("a", NULL), BRIDGE_OK);

  int fd = clientOpen();

  clientRegister(fd, "a");

  for (int n = 1; n <= 2; n++)                        // the fragment's copy, the request
  {
    failTheNth(n, false);
    COR_CHECK_INT(driver.publish("a", "{\"1/0/1\":1}"), BRIDGE_ERR);
    COR_CHECK(failed);
  }
  for (int n = 1; n <= 3; n++)                        // the input's copy, the request, the execution's id
  {
    failTheNth(n, false);
    COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_ERR);
    COR_CHECK(failed);
  }

  coapBuildMock = doesNotFit;
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_ERR);
  coapBuildMock = NULL;

  COR_CHECK(ping(fd));                                // none was sent

  sendtoMock = cannotSend;                            // not sent is not lost: it is sent again
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_OK);
  sendtoMock = NULL;
  clockForward(2);
  COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
  driver.close();
}

COR_TEST(noMemoryForAClient)
{
  driverStart();
  COR_CHECK_INT(channelAdd("a", OBSERVE("3/0/1")), BRIDGE_OK);

  int fd = clientOpen();

  failTheNth(1, true);                                // the client: no answer - it asks again
  clientSay(fd, COAP_CON, COAP_POST, 1, "", 0, "rd", "ep=a", NULL);
  COR_CHECK(failedNow());
  COR_CHECK(ping(fd));

  //
  // The registration's record: the outbox's item, its two strings - the record is lost, not the registration
  //
  for (int n = 2; n <= 4; n++)
  {
    failTheNth(n, true);
    clientSay(fd, COAP_CON, COAP_POST, n, "", 0, "rd", "ep=a", NULL);
    COR_CHECK(strncmp(clientGot(fd, 2000), "ACK 2.01", 8) == 0);
    COR_CHECK_STR(clientGot(fd, 2000), "CON 0.01 observe=0 /3/0/1 accept=0");
    COR_CHECK(failedNow());
  }
  COR_CHECK_STR(testBrokerSaid(), "");

  for (int n = 5; n <= 6; n++)                        // the observation: the request, what is kept of it
  {
    failTheNth(n, true);
    clientSay(fd, COAP_CON, COAP_POST, n, "", 0, "rd", "ep=a", NULL);
    COR_CHECK(strncmp(clientGot(fd, 2000), "ACK 2.01", 8) == 0);
    COR_CHECK(failedNow());
    COR_CHECK(ping(fd));                              // it was not sent
  }

  //
  // An Execute's end
  //
  for (int n = 1; n <= 2; n++)
  {
    COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x", "{}"), BRIDGE_OK);
    COR_CHECK_STR(clientGot(fd, 2000), "CON 0.02 /3/0/4");
    failTheNth(n, true);
    clientAnswer(fd, COAP_ACK, COAP_CHANGED, NULL);
    COR_CHECK(failedNow());
    COR_CHECK(ping(fd));
  }
  driver.close();
  COR_CHECK(strstr(testBrokerSaid(), "serviceUpdateIn") == NULL);
}



//
// close, while the server has something for the broker: it is not handed over after it. The Execute is failed by
// close itself, the outbox emptied unread
//
COR_TEST(closedWithAnExecuteInFlight)
{
  driverStart();

  int fd = clientOpen();

  clientRegister(fd, "a");
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x1", "{}"), BRIDGE_OK);
  COR_CHECK_INT(driver.serviceExecute("lwm2m://a/3/0/4", "x2", "{}"), BRIDGE_OK);
  driver.close();
  COR_CHECK_STR(testBrokerSaid(), "");
  driver.close();                                     // twice is once
}
