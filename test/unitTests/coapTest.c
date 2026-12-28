//
// FILE            coapTest.c
//
// Copyright 2026 Seamware
// SPDX-License-Identifier: Apache-2.0
//
// CoAP messages: the examples of RFC 7252 (Appendix A), its option encoding (3.1), and what is not a message
//
#include <stdlib.h>                                   // malloc, free
#include <string.h>                                   // memcmp, memcpy, memset, strlen

#include "lwm2mTest.h"                                // COR_TEST, COR_CHECK*, coap*

#define BYTES(s)  (const unsigned char*) (s), sizeof(s) - 1



//
// parse - from a buffer of just that size: the sanitizers and valgrind see a read past it. The message points into it: kept until the next
//
static bool parse(const unsigned char* bytes, int len, CoapMessage* mP)
{
  static unsigned char* copy = NULL;

  if (copy != NULL) free(copy);
  copy = malloc((len > 0) ? len : 1);
  memcpy(copy, bytes, len);
  return coapParse(copy, len, mP);
}



COR_TEST(theExamplesOfTheRfc)
{
  CoapMessage   m;
  unsigned char buf[64];
  char          path[32];

  // Figure 16: CON [0x7d34] GET /temperature - ACK [0x7d34] 2.05 "22.3 C"
  COR_CHECK(parse(BYTES("\x40\x01\x7d\x34\xbb" "temperature"), &m));
  COR_CHECK_INT(m.type, COAP_CON);
  COR_CHECK_INT(m.code, COAP_GET);
  COR_CHECK_INT(m.mid, 0x7d34);
  COR_CHECK_INT(m.tkl, 0);
  COR_CHECK_INT(m.options, 1);
  COR_CHECK(m.payload == NULL);
  coapPath(&m, path, sizeof(path));
  COR_CHECK_STR(path, "temperature");
  COR_CHECK_INT(coapBuild(&m, buf, sizeof(buf)), 16);
  COR_CHECK(memcmp(buf, "\x40\x01\x7d\x34\xbb" "temperature", 16) == 0);

  COR_CHECK(parse(BYTES("\x60\x45\x7d\x34\xff" "22.3 C"), &m));
  COR_CHECK_INT(m.type, COAP_ACK);
  COR_CHECK_INT(m.code, COAP_CONTENT);
  COR_CHECK_INT(m.payloadLen, 6);
  COR_CHECK(memcmp(m.payload, "22.3 C", 6) == 0);
  COR_CHECK_INT(coapBuild(&m, buf, sizeof(buf)), 11);
  COR_CHECK(memcmp(buf, "\x60\x45\x7d\x34\xff" "22.3 C", 11) == 0);

  // Figure 17: the same with a token, 0x20
  COR_CHECK(parse(BYTES("\x41\x01\x7d\x35\x20\xbb" "temperature"), &m));
  COR_CHECK_INT(m.tkl, 1);
  COR_CHECK_INT(m.token[0], 0x20);
  COR_CHECK_INT(coapBuild(&m, buf, sizeof(buf)), 17);
  COR_CHECK(memcmp(buf, "\x41\x01\x7d\x35\x20\xbb" "temperature", 17) == 0);
}



//
// RFC 7252, 3.1: a delta or a length of 13 to 268 has one byte more (minus 13), of 269 and up two (minus 269)
//
COR_TEST(optionsWithExtendedDeltasAndLengths)
{
  struct { int number; int len; const char* head; int headLen; } v[] =
  {
    { 12,    0,   "\xc0",                 1 },
    { 13,    12,  "\xdc\x00",             2 },
    { 268,   13,  "\xdd\xff\x00",         3 },
    { 269,   268, "\xed\x00\x00\xff",     4 },
    { 65535, 269, "\xee\xfe\xf2\x00\x00", 5 },
    { 1000,  300, "\xee\x02\xdb\x00\x1f", 5 }
  };
  unsigned char value[300];
  unsigned char buf[512];

  memset(value, 'v', sizeof(value));

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    CoapMessage m = { .type = COAP_NON, .code = COAP_POST, .mid = 1 };
    CoapMessage parsed;
    int         size = 4 + v[ix].headLen + v[ix].len;

    COR_CHECK(coapOptionAdd(&m, v[ix].number, value, v[ix].len));
    COR_CHECK_INT(coapBuild(&m, buf, sizeof(buf)), size);
    COR_CHECK(memcmp(&buf[4], v[ix].head, v[ix].headLen) == 0);
    COR_CHECK_INT(coapBuild(&m, buf, size), size);
    COR_CHECK_INT(coapBuild(&m, buf, size - 1), -1);

    COR_CHECK(parse(buf, size, &parsed));
    COR_CHECK_INT(parsed.options, 1);
    COR_CHECK_INT(parsed.optionV[0].number, v[ix].number);
    COR_CHECK_INT(parsed.optionV[0].len, v[ix].len);
    COR_CHECK(memcmp(parsed.optionV[0].value, value, v[ix].len) == 0);

    for (int len = 5; len < size; len++)              // cut anywhere in the option: not a message
      COR_CHECK(parse(buf, len, &parsed) == false);
  }
}



COR_TEST(whatIsNotAMessage)
{
  CoapMessage m;

  COR_CHECK(parse(BYTES("\x40\x00\x00\x01"), &m));                        // an empty message: the header alone
  for (int len = 0; len < 4; len++)
    COR_CHECK(parse((const unsigned char*) "\x40\x01\x00\x01", len, &m) == false);

  COR_CHECK(parse(BYTES("\x00\x01\x00\x01"), &m) == false);               // version 0
  COR_CHECK(parse(BYTES("\x80\x01\x00\x01"), &m) == false);               // version 2
  COR_CHECK(parse(BYTES("\x48\x01\x00\x01" "1234567"), &m) == false);     // a token shorter than its length
  COR_CHECK(parse(BYTES("\x49\x01\x00\x01" "123456789"), &m) == false);   // a token length of 9: reserved
  COR_CHECK(parse(BYTES("\x40\x01\x00\x01\xff"), &m) == false);           // a payload marker with no payload
  COR_CHECK(parse(BYTES("\x40\x01\x00\x01\xf0"), &m) == false);           // a delta of 15 that is no payload marker
  COR_CHECK(parse(BYTES("\x40\x01\x00\x01\x0f"), &m) == false);           // a length of 15
  COR_CHECK(parse(BYTES("\x40\x00\x00\x01\xff" "x"), &m) == false);       // an empty message has nothing after its header (4.1)
  COR_CHECK(parse(BYTES("\x41\x00\x00\x01\x20"), &m) == false);           // ... no token either
}



//
// Noise, and messages with a byte changed or cut: what is parsed stays inside the datagram, the accessors in their buffers
//
COR_TEST(noiseStaysInside)
{
  static const unsigned char good[] = "\x44\x02\x00\x01" "tokn" "\xb2rd\x44" "ep=a\x05lt=60\x0d\x00lwm2m=1.1.xyz\xff</3/0>";
  unsigned int               seed   = 7;

  for (int round = 0; round < 50000; round++)
  {
    unsigned char bytes[64];
    int           len = sizeof(good) - 1;

    memcpy(bytes, good, len);
    if (round % 2 == 0)
    {
      len = rand_r(&seed) % sizeof(bytes);
      for (int ix = 0; ix < len; ix++)
        bytes[ix] = rand_r(&seed);
      bytes[0] = 0x40 | (bytes[0] & 0x3F);
    }
    else
    {
      bytes[rand_r(&seed) % len] = rand_r(&seed);
      len = 1 + rand_r(&seed) % len;
    }

    CoapMessage m;

    if (parse(bytes, len, &m) == false)
      continue;

    char path[16];
    char query[8];
    long sum = m.payloadLen;

    for (int ix = 0; ix < m.options; ix++)
      sum += 1 + m.optionV[ix].len;
    if (m.options < COAP_OPTIONS_MAX)
      COR_CHECK(sum <= len);

    coapPath(&m, path, sizeof(path));
    COR_CHECK(strlen(path) < sizeof(path));
    if (coapQuery(&m, "ep", query, sizeof(query)))
      COR_CHECK(strlen(query) < sizeof(query));
    coapOptionUint(&m, COAP_OPT_OBSERVE);
  }
}



COR_TEST(moreOptionsThanThereIsRoomFor)
{
  unsigned char bytes[4 + 40] = { 0x40, 0x01, 0x00, 0x01, 0xB0 };          // 40 empty Uri-Paths: a delta of 11, then 0
  CoapMessage   m;
  char          path[64];

  COR_CHECK(parse(bytes, sizeof(bytes), &m));
  COR_CHECK_INT(m.options, COAP_OPTIONS_MAX);
  COR_CHECK(coapOptionAdd(&m, COAP_OPT_URI_PATH, "x", 1) == false);
  COR_CHECK(coapPathAdd(&m, COAP_OPT_URI_PATH, "/a/b") == false);
  coapPath(&m, path, sizeof(path));
  COR_CHECK_STR(path, "");
}



COR_TEST(aMessageThatDoesNotFit)
{
  CoapMessage   m = { .type = COAP_CON, .code = COAP_PUT, .mid = 0xABCD, .tkl = 2, .token = "ab" };
  unsigned char buf[32];

  m.payload    = (const unsigned char*) "xyz";
  m.payloadLen = 3;
  COR_CHECK_INT(coapBuild(&m, buf, 5), -1);           // the header and the token
  COR_CHECK_INT(coapBuild(&m, buf, 9), -1);           // the payload
  COR_CHECK_INT(coapBuild(&m, buf, 10), 10);
  COR_CHECK(memcmp(buf, "\x42\x03\xab\xcd" "ab" "\xff" "xyz", 10) == 0);
}



//
// The options go out by number, those of one number in the order they came (3.1)
//
COR_TEST(optionsAreSortedAndPathsKeepTheirOrder)
{
  CoapMessage   m = { .type = COAP_CON, .code = COAP_GET, .mid = 1 };
  unsigned char accept[4];
  unsigned char observe[4];
  unsigned char buf[64];

  COR_CHECK(coapOptionUintAdd(&m, COAP_OPT_ACCEPT, 0, accept));
  COR_CHECK(coapPathAdd(&m, COAP_OPT_URI_PATH, "//3303//0/5700/"));
  COR_CHECK(coapOptionUintAdd(&m, COAP_OPT_OBSERVE, 0, observe));
  COR_CHECK_INT(coapBuild(&m, buf, sizeof(buf)), 18);
  COR_CHECK(memcmp(buf, "\x40\x01\x00\x01\x60\x54" "3303" "\x01" "0" "\x04" "5700" "\x60", 18) == 0);
}



//
// RFC 7252, 3.2: a uint option has no leading zero bytes, 0 no byte at all
//
COR_TEST(uintOptions)
{
  struct { unsigned int v; int len; const char* bytes; } v[] =
  {
    { 0,          0, "" },
    { 1,          1, "\x01" },
    { 255,        1, "\xff" },
    { 256,        2, "\x01\x00" },
    { 65535,      2, "\xff\xff" },
    { 65536,      3, "\x01\x00\x00" },
    { 16777216,   4, "\x01\x00\x00\x00" },
    { 4294967295, 4, "\xff\xff\xff\xff" }
  };

  for (int ix = 0; ix < (int) (sizeof(v) / sizeof(v[0])); ix++)
  {
    CoapMessage   m = { 0 };
    unsigned char store[4];

    COR_CHECK(coapOptionUintAdd(&m, COAP_OPT_OBSERVE, v[ix].v, store));
    COR_CHECK_INT(m.optionV[0].len, v[ix].len);
    COR_CHECK(memcmp(store, v[ix].bytes, v[ix].len) == 0);
    COR_CHECK_INT(coapOptionUint(&m, COAP_OPT_OBSERVE), v[ix].v);
    COR_CHECK_INT(coapOptionUint(&m, COAP_OPT_ACCEPT), -1);
  }
}



COR_TEST(pathsAndQueries)
{
  CoapMessage m = { 0 };
  char        buf[8];

  coapPathAdd(&m, COAP_OPT_URI_PATH, "rd/5a3f/x");
  coapOptionAdd(&m, COAP_OPT_URI_QUERY, "ep", 2);     // no value
  coapOptionAdd(&m, COAP_OPT_URI_QUERY, "epx=1", 5);
  coapOptionAdd(&m, COAP_OPT_URI_QUERY, "lt=60", 5);
  coapOptionAdd(&m, COAP_OPT_URI_QUERY, "b=", 2);

  coapPath(&m, buf, sizeof(buf));
  COR_CHECK_INT(strlen(buf), 7);                      // cut: "rd/5a3f" is what fits
  COR_CHECK(coapQuery(&m, "ep", buf, sizeof(buf)) == false);
  COR_CHECK(coapQuery(&m, "lt", buf, sizeof(buf)));
  COR_CHECK_STR(buf, "60");
  COR_CHECK(coapQuery(&m, "b", buf, sizeof(buf)));
  COR_CHECK_STR(buf, "");
}
