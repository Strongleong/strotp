#include <stdint.h>
#include <stdio.h>
#include <time.h>

time_t test_time;

time_t get_test_time(time_t *tloc) {
  (void) tloc;
  return test_time;
}

#define STROTP_FN_TIME get_test_time
#define STROTP_IMPLEMENTATION
#include <strotp.h>

void test_hmac(void) {
  char *secret;
  size_t secret_len;

  char *msg = "Hello World!";
  size_t msg_len = strlen(msg);
  size_t sha1_len = hash_get_hash_size(HASH_ALG_SHA1);
  size_t sha2_len = hash_get_hash_size(HASH_ALG_SHA256);
  size_t sha3_len = hash_get_hash_size(HASH_ALG_SHA512);

  char *expected;
  byte mac_sha1[sha1_len];
  byte mac_sha2[sha2_len];
  byte mac_sha3[sha3_len];

  secret = "VLEW5WZ626ZGWVD5";
  secret_len = strlen(secret);
  expected = "\xE9\xA4\x9A\xF5\x75\xC7\x28\xC5\x40\x9B\xCE\x56\xDC\x23\x17\x62"
             "\x9F\x81\x9A\x13";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac_sha1,
       HASH_ALG_SHA1);
  assert(memcmp(mac_sha1, expected, sha1_len) == 0 && "HMAC test 1 failed");
  printf("HMAC test 1 succeeded (secret length is less than block size)\n");

  expected = "\x3D\x54\x6B\x5E\x27\x5E\x8E\x07\x42\x03\x42\xD6\xBD\x7F\xC2\xB0"
             "\x19\x29\xDB\x40\xD8\xE1\x06\x3B\x66\xFA\x32\xB8\xFC\xA1\xB0\x99";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac_sha2,
       HASH_ALG_SHA256);
  assert(memcmp(mac_sha2, expected, sha2_len) == 0 && "HMAC test 1 failed");
  printf("HMAC test 2 succeeded (SHA256)\n");

  expected =
      "\x53\xFA\xB0\x55\xE4\x5B\x4E\x58\xF4\xBB\x87\x75\xDB\x8C\x51\x67\xDA\xF3"
      "\x63\x3A\xE5\x28\x16\x74\xD3\xE1\x11\x98\xC3\xCC\x84\xC5\xB6\x9C\xAC\x5A"
      "\xCA\xCF\x31\xDA\x08\x38\x51\xA9\x3D\xFC\x43\x75\x44\xD7\xC3\x20\xE0\x2A"
      "\x5F\x1B\x19\x6D\x4B\x24\xCE\xEB\x63\x71";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac_sha3,
       HASH_ALG_SHA512);
  assert(memcmp(mac_sha3, expected, sha3_len) == 0 && "HMAC test 1 failed");
  printf("HMAC test 3 succeeded (SHA512)\n");

  secret = "VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLE"
           "W5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5";
  secret_len = strlen(secret);
  expected = "\x80\x5e\x64\xd7\xef\xc7\x1e\xd5\x01\x68\x90\x11\x6f\x19\x52\x3f"
             "\xde\x2d\x1a\x56";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac_sha1,
       HASH_ALG_SHA1);
  assert(memcmp(mac_sha1, expected, sha1_len) == 0 && "HMAC test 2 failed");
  printf("HMAC test 4 succeeded (secret length is more than block size)\n");

  secret = "VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVDV";
  secret_len = strlen(secret);
  expected = "\x05\x43\xE0\x81\x38\x1C\xDB\x99\x82\x77\x39\x61\x9E\xE3\xD5\xE4"
             "\x5D\xE7\x50\xF4";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac_sha1,
       HASH_ALG_SHA1);
  assert(memcmp(mac_sha1, expected, sha1_len) == 0 && "HMAC test 3 failed");
  printf("HMAC test 5 succeeded (secret length is equal to block size)\n");
}

void test_hmac_rfc4226(void) {
  uint64_t msg;
  size_t msg_len = sizeof(msg);

  byte *secret = (byte *)"12345678901234567890";
  size_t secret_len = strlen((char *)secret);
  size_t hash_len = hash_get_hash_size(HASH_ALG_SHA1);

  char *expected;
  byte mac[hash_len];

  msg = 0;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xCC\x93\xCF\x18\x50\x8D\x94\x93\x4C\x64\xB6\x5D\x8B\xA7\x66\x7F"
             "\xB7\xCD\xE4\xB0";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 1 failed");
  printf("HMAC test RFC 4226 1 succeeded\n");

  msg = 1;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x75\xA4\x8A\x19\xD4\xCB\xE1\x00\x64\x4E\x8A\xC1\x39\x7E\xEA\x74"
             "\x7A\x2D\x33\xAB";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 2 failed");
  printf("HMAC test RFC 4226 2 succeeded\n");

  msg = 2;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x0B\xAC\xB7\xFA\x08\x2F\xEF\x30\x78\x22\x11\x93\x8B\xC1\xC5\xE7"
             "\x04\x16\xFF\x44";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 3 failed");
  printf("HMAC test RFC 4226 3 succeeded\n");

  msg = 3;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x66\xC2\x82\x27\xD0\x3A\x2D\x55\x29\x26\x2F\xF0\x16\xA1\xE6\xEF"
             "\x76\x55\x7E\xCE";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 4 failed");
  printf("HMAC test RFC 4226 4 succeeded\n");

  msg = 4;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA9\x04\xC9\x00\xA6\x4B\x35\x90\x98\x74\xB3\x3E\x61\xC5\x93\x8A"
             "\x8E\x15\xED\x1C";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 5 failed");
  printf("HMAC test RFC 4226 5 succeeded\n");

  msg = 5;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA3\x7E\x78\x3D\x7B\x72\x33\xC0\x83\xD4\xF6\x29\x26\xC7\xA2\x5F"
             "\x23\x8D\x03\x16";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 6 failed");
  printf("HMAC test RFC 4226 6 succeeded\n");

  msg = 6;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xBC\x9C\xD2\x85\x61\x04\x2C\x83\xF2\x19\x32\x4D\x3C\x60\x72\x56"
             "\xC0\x32\x72\xAE";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 7 failed");
  printf("HMAC test RFC 4226 7 succeeded\n");

  msg = 7;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA4\xFB\x96\x0C\x0B\xC0\x6E\x1E\xAB\xB8\x04\xE5\xB3\x97\xCD\xC4"
             "\xB4\x55\x96\xFA";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 8 failed");
  printf("HMAC test RFC 4226 8 succeeded\n");

  msg = 8;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x1B\x3C\x89\xF6\x5E\x6C\x9E\x88\x30\x12\x05\x28\x23\x44\x3F\x04"
             "\x8B\x43\x32\xDB";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 9 failed");
  printf("HMAC test RFC 4226 9 succeeded\n");

  msg = 9;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x16\x37\x40\x98\x09\xA6\x79\xDC\x69\x82\x07\x31\x0C\x8C\x7F\xC0"
             "\x72\x90\xD9\xE5";
  hmac(secret, secret_len, (byte *)&msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 &&
         "HMAC test RFC 4226 10 failed");
  printf("HMAC test RFC 4226 10 succeeded\n");
}

// see https://en.wikipedia.org/wiki/HMAC#Examples
void test_hmac_wiki(void) {
  byte *msg = (byte *)"The quick brown fox jumps over the lazy dog";
  size_t msg_len = strlen((char *)msg);

  byte *secret = (byte *)"key";
  size_t secret_len = strlen((char *)secret);
  size_t hash_len_sha1 = hash_get_hash_size(HASH_ALG_SHA1);
  size_t hash_len_sha256 = hash_get_hash_size(HASH_ALG_SHA256);
  size_t hash_len_sha512 = hash_get_hash_size(HASH_ALG_SHA512);

  char *expected;
  byte mac[hash_len_sha512];

  expected = "\xDE\x7C\x9B\x85\xB8\xB7\x8A\xA6\xBC\x8A\x7A\x36\xF7\x0A\x90\x70"
             "\x1C\x9D\xB4\xD9";
  hmac(secret, secret_len, msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len_sha1) == 0 &&
         "HMAC test Wiki 1 failed");
  printf("HMAC test Wiki 1 succeeded\n");

  expected = "\xF7\xBC\x83\xF4\x30\x53\x84\x24\xB1\x32\x98\xE6\xAA\x6F\xB1\x43"
             "\xEF\x4D\x59\xA1\x49\x46\x17\x59\x97\x47\x9D\xBC\x2D\x1A\x3C\xD8";
  hmac(secret, secret_len, msg, msg_len, mac, HASH_ALG_SHA256);
  assert(memcmp(mac, expected, hash_len_sha256) == 0 &&
         "HMAC test Wiki 2 failed");
  printf("HMAC test Wiki 2 succeeded\n");

  expected =
      "\xB4\x2A\xF0\x90\x57\xBA\xC1\xE2\xD4\x17\x08\xE4\x8A\x90\x2E\x09\xB5\xFF"
      "\x7F\x12\xAB\x42\x8A\x4F\xE8\x66\x53\xC7\x3D\xD2\x48\xFB\x82\xF9\x48\xA5"
      "\x49\xF7\xB7\x91\xA5\xB4\x19\x15\xEE\x4D\x1E\xC3\x93\x53\x57\xE4\xE2\x31"
      "\x72\x50\xD0\x37\x2A\xFA\x2E\xBE\xEB\x3A";
  hmac(secret, secret_len, msg, msg_len, mac, HASH_ALG_SHA512);
  assert(memcmp(mac, expected, hash_len_sha512) == 0 &&
         "HMAC test Wiki 3 failed");
  printf("HMAC test Wiki 3 succeeded\n");
}

void test_hotp(void) {
  byte *secret = (byte *)"VLEW5WZ626ZGWVD5";
  size_t secret_len = strlen((char *)secret);
  uint64_t counter = 10;
  uint8_t digits = 6;
  size_t expected = 315388;
  size_t token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(expected == token && "HOTP test 1 failed");
  printf("HOTP test 1 succeeded (%06zu)\n", token);

  counter = 5;
  expected = 619013;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(expected == token && "HOTP test 2 failed");
  printf("HOTP test 2 succeeded (%06zu)\n", token);

  expected = 220908;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA256);
  assert(expected == token && "HOTP test 3 failed");
  printf("HOTP test 3 succeeded (%06zu)\n", token);

  expected = 766600;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA512);
  assert(expected == token && "HOTP test 4 failed");
  printf("HOTP test 4 succeeded (%06zu)\n", token);
}

void test_hotp_rfc4226(void) {
  uint64_t counter;
  uint8_t digits = 6;

  byte *secret = (byte *)"12345678901234567890";
  size_t secret_len = strlen((char *)secret);

  size_t expected;
  size_t token;

  counter = 0;
  expected = 755224;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 1 failed");
  printf("HOTP test RFC 4226 1 succeeded (%06zu)\n", token);

  counter = 1;
  expected = 287082;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 2 failed");
  printf("HOTP test RFC 4226 2 succeeded (%06zu)\n", token);

  counter = 2;
  expected = 359152;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 3 failed");
  printf("HOTP test RFC 4226 3 succeeded (%06zu)\n", token);

  counter = 3;
  expected = 969429;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 4 failed");
  printf("HOTP test RFC 4226 4 succeeded (%06zu)\n", token);

  counter = 4;
  expected = 338314;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 5 failed");
  printf("HOTP test RFC 4226 5 succeeded (%06zu)\n", token);

  counter = 5;
  expected = 254676;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 6 failed");
  printf("HOTP test RFC 4226 6 succeeded (%06zu)\n", token);

  counter = 6;
  expected = 287922;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 7 failed");
  printf("HOTP test RFC 4226 7 succeeded (%06zu)\n", token);

  counter = 7;
  expected = 162583;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 8 failed");
  printf("HOTP test RFC 4226 8 succeeded (%06zu)\n", token);

  counter = 8;
  expected = 399871;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 9 failed");
  printf("HOTP test RFC 4226 9 succeeded (%06zu)\n", token);

  counter = 9;
  expected = 520489;
  token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  assert(token == expected && "HOTP test RFC 4226 10 failed");
  printf("HOTP test RFC 4226 10 succeeded (%06zu)\n", token);
}

void test_totp_rfc6238(void) {
  char *secret_sha1 = "12345678901234567890";
  char *secret_sha256 = "12345678901234567890123456789012";
  char *secret_sha512 = "1234567890123456789012345678901234567890123456789012345678901234";

  const int period = 30;
  test_time = 59;
  size_t expected = 94287082;

  TotpConfig config = {
      .secret = secret_sha1,
      .period = period,
      .digits = 8,
      .hash_alg = HASH_ALG_SHA1,
  };

  size_t token = totp_custom(&config);
  printf("TOTP test RFC 6238 1 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 46119246;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 2 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 90693936;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 3 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  test_time = 1111111109;

  config.hash_alg = HASH_ALG_SHA1;
  expected = 7081804;
  config.secret = secret_sha1;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 4 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 68084774;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 5 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 25091201;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 6 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  test_time = 1111111111;

  config.hash_alg = HASH_ALG_SHA1;
  expected = 14050471;
  config.secret = secret_sha1;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 7 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 67062674;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 8 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 99943326;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 9 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  test_time = 1234567890;

  config.hash_alg = HASH_ALG_SHA1;
  expected = 89005924;
  config.secret = secret_sha1;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 10 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 91819424;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 11 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 93441116;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 12 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  test_time = 2000000000;

  config.hash_alg = HASH_ALG_SHA1;
  expected = 69279037;
  config.secret = secret_sha1;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 13 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 90698825;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 14 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 38618901;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 15 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  test_time = 20000000000;

  config.hash_alg = HASH_ALG_SHA1;
  expected = 65353130;
  config.secret = secret_sha1;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 16 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA256;
  expected = 77737706;
  config.secret = secret_sha256;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 17 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");

  config.hash_alg = HASH_ALG_SHA512;
  expected = 47863826;
  config.secret = secret_sha512;
  token = totp_custom(&config);
  printf("TOTP test RFC 6238 18 (%08zu)... ", token);
  fflush(stdout);
  assert(token == expected && " failed");
  printf("succeeded\n");
}

int main(void) {
  printf("Testing HMAC...\n");
  printf("-------------\n");
  test_hmac_rfc4226();
  printf("-------------\n");
  test_hmac_wiki();
  printf("-------------\n");
  test_hmac();
  printf("-------------\n\n");

  printf("Testing HOTP...\n");
  printf("-------------\n");
  test_hotp_rfc4226();
  printf("-------------\n");
  test_hotp();
  printf("-------------\n\n");

  printf("Testing TOTP...\n");
  printf("-------------\n");
  test_totp_rfc6238();
  printf("-------------\n");

  printf("All tests done!\n");

  return 0;
}
