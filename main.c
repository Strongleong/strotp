#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <bits/stdint-uintn.h>
#include <sys/types.h>

#include <openssl/sha.h>


// Constants and macros

#define TOTP_DEFAULT_PERIOD 30
#define TOTP_DEFAULT_DIGITS 6
#define TOTP_DEFAULT_HASH   HASH_ALG_SHA1

#define bool _Bool


// Typedefs

typedef unsigned char byte;
typedef byte *HashFn(const byte *data, size_t data_len, byte *hash);

// Lookup tables

static const uint32_t pow10[] = {
  1,
  10,
  100,
  1000,
  10000,
  100000,
  1000000,
  10000000,
  100000000,
  1000000000
};

typedef enum TotpHash {
  HASH_ALG_SHA1,
  TotpHash_Count,
} HashAlg;

static uint8_t hash_alg_to_block_size[] = {
  [HASH_ALG_SHA1] = 64,
};

static uint8_t hash_alg_to_hash_size[] = {
  [HASH_ALG_SHA1] = 20,
};

static HashFn *hash_funtions[] = {
  [HASH_ALG_SHA1] = SHA1
};

uint8_t hash_get_block_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 1);
  return hash_alg_to_block_size[hash_alg];
}

uint8_t hash_get_hash_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 1);
  return hash_alg_to_hash_size[hash_alg];
}

byte *hash(const byte *data, size_t data_len, byte *out_hash, HashAlg hash_alg) {
  assert(TotpHash_Count == 1);
  return hash_funtions[hash_alg](data, data_len, out_hash);
}

typedef struct TotpConfig {
  const char *secret;
  uint8_t period;
  uint8_t digits;
  HashAlg hash_alg;
} TotpConfig;

static byte *rightpad(byte *data, size_t data_len, size_t target_len, byte padd) {
  assert(target_len > data_len);
  memset(data + data_len, padd, target_len - data_len);
  return data;
}

uint32_t print_hex(const byte *data, size_t data_len) {
  uint32_t res = 0;

  for (size_t i = 0; i < data_len - 1; i++) {
    res += printf("%02X:", data[i]);
  }

  res += printf("%02X", data[data_len - 1]);
  return res;
}

bool is_little_endian(void) {
  volatile uint32_t i=0x01234567;
  return (*((uint8_t*)(&i))) == 0x67;
}

byte *reverse_endiannes(byte *data, size_t data_len) {
  byte temp;

  for (size_t i = 0; i < data_len / 2; i++) {
    temp = data[i];
    data[i] = data[data_len - i - 1];
    data[data_len - i - 1] = temp;
  }

  return data;
}

long totp_get_durations_count(size_t period) {
  time_t rawtime;
  time(&rawtime);
  return rawtime / period;
}

byte *hmac_get_block_sized_secret(const byte *secret, size_t secret_len, byte *block_sized_secret, HashAlg hash_alg, size_t block_size) {
  block_size = hash_get_block_size(hash_alg);

  if (secret_len <= block_size) {
    memcpy(block_sized_secret, secret, secret_len);
  }

  if (secret_len > block_size) {
    block_sized_secret = hash(secret, secret_len, block_sized_secret, hash_alg);
    secret_len = hash_get_hash_size(hash_alg);
  }

  if (secret_len < block_size) {
    return rightpad(block_sized_secret, secret_len, block_size, '\0');
  }

  return block_sized_secret;
}

byte *hmac(const byte *secret, size_t secret_len, const byte *message, size_t message_len, byte *output, HashAlg hash_alg) {
  size_t hash_len = hash_get_hash_size(hash_alg);

  uint8_t block_size = hash_get_block_size(hash_alg);
  byte block_sized_secret[block_size];
  hmac_get_block_sized_secret(secret, secret_len, block_sized_secret, hash_alg, block_size);

  // They need to be large enough for future concatenating
  size_t i_pad_len = block_size + message_len;
  size_t o_pad_len = block_size + hash_len;

  byte i_pad[i_pad_len];
  byte o_pad[o_pad_len];

  for (size_t i = 0; i < block_size; i++) {
    i_pad[i] = block_sized_secret[i] ^ 0x36; // i_pad
    o_pad[i] = block_sized_secret[i] ^ 0x5C; // o_pad
  }

  memcpy(i_pad + block_size, message, message_len);
  byte i_hash[hash_len];
  hash(i_pad, i_pad_len, i_hash, hash_alg);

  memcpy(o_pad + block_size, i_hash, hash_len);
  return hash(o_pad, o_pad_len, output, hash_alg);
}

uint32_t hotp(const byte *secret, size_t secret_len, uint64_t counter, size_t digits, HashAlg hash_alg) {
  size_t hash_len = hash_get_hash_size(hash_alg);
  byte hmac_hash[hash_len];

  if (is_little_endian()) {
    reverse_endiannes((byte *) &counter, sizeof(counter));
  }

  hmac(secret, secret_len, (byte *) &counter, sizeof(counter), hmac_hash, hash_alg);
  uint8_t offset = hmac_hash[hash_len - 1] & 0x0F;
  uint32_t code = (hmac_hash[offset + 0] & 0x7F) << 24
                | (hmac_hash[offset + 1] & 0xFF) << 16
                | (hmac_hash[offset + 2] & 0xFF) <<  8
                | (hmac_hash[offset + 3] & 0xFF) <<  0;

#if 1
  uint32_t code_p = code;
  if (is_little_endian()) {
    reverse_endiannes((byte *) &code_p, sizeof(code_p));
  }
  printf("hmac_hash: ");
  print_hex(hmac_hash, hash_len);
  printf("\n");
  printf("trunc h:   ");
  for (int j = 0; j < offset; j++) {
    printf("   ");
  }
  print_hex((byte *) &code_p, sizeof(code_p));
  printf(" (%u)\n", code);
  uint32_t res = code % pow10[digits];
  printf("res h:     ");
  for (int j = 0; j < offset; j++) {
    printf("   ");
  }
  print_hex((byte *) &res, sizeof(res));
    printf("\n");
  return res;
#endif

  return code % pow10[digits];
}

size_t totp_custom(TotpConfig *config) {
  byte *secret = (byte *)config->secret;
  size_t secret_len = strlen(config->secret);
  return hotp(secret, secret_len, totp_get_durations_count(config->period), config->digits, config->hash_alg);
}

size_t totp(const char *secret) {
  TotpConfig config = {
    .secret   = secret,
    .period   = TOTP_DEFAULT_PERIOD,
    .digits   = TOTP_DEFAULT_DIGITS,
    .hash_alg = TOTP_DEFAULT_HASH,
  };

  return totp_custom(&config);
}

void test_hmac(void) {
  char *secret;
  size_t secret_len;

  char *msg       = "Hello World!";
  size_t msg_len  = strlen(msg);
  size_t hash_len = hash_get_hash_size(HASH_ALG_SHA1);

  char *expected;
  byte mac[hash_len];

  secret = "VLEW5WZ626ZGWVD5";
  secret_len = strlen(secret);
  expected = "\xE9\xA4\x9A\xF5\x75\xC7\x28\xC5\x40\x9B\xCE\x56\xDC\x23\x17\x62\x9F\x81\x9A\x13";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test 1 failed");
  printf("HMAC test 1 succeeded (secret length is less than block size)\n");

  secret = "VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5";
  secret_len = strlen(secret);
  expected = "\x80\x5e\x64\xd7\xef\xc7\x1e\xd5\x01\x68\x90\x11\x6f\x19\x52\x3f\xde\x2d\x1a\x56";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test 2 failed");
  printf("HMAC test 2 succeeded (secret length is more than block size)\n");

  secret = "VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVD5VLEW5WZ626ZGWVDV";
  secret_len = strlen(secret);
  expected = "\x05\x43\xE0\x81\x38\x1C\xDB\x99\x82\x77\x39\x61\x9E\xE3\xD5\xE4\x5D\xE7\x50\xF4";
  hmac((byte *)secret, secret_len, (byte *)msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test 3 failed");
  printf("HMAC test 3 succeeded (secret length is equal to block size)\n");
}

void test_hmac_rfc4226(void) {
  uint64_t msg;
  size_t msg_len = sizeof(msg);

  byte *secret = (byte *) "12345678901234567890";
  size_t secret_len  = strlen((char *) secret);
  size_t hash_len = hash_get_hash_size(HASH_ALG_SHA1);

  char *expected;
  byte mac[hash_len];

  msg = 0;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xCC\x93\xCF\x18\x50\x8D\x94\x93\x4C\x64\xB6\x5D\x8B\xA7\x66\x7F\xB7\xCD\xE4\xB0";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 1 failed");
  printf("HMAC test RFC 4226 1 succeeded\n");

  msg = 1;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x75\xA4\x8A\x19\xD4\xCB\xE1\x00\x64\x4E\x8A\xC1\x39\x7E\xEA\x74\x7A\x2D\x33\xAB";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 2 failed");
  printf("HMAC test RFC 4226 2 succeeded\n");

  msg = 2;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x0B\xAC\xB7\xFA\x08\x2F\xEF\x30\x78\x22\x11\x93\x8B\xC1\xC5\xE7\x04\x16\xFF\x44";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 3 failed");
  printf("HMAC test RFC 4226 3 succeeded\n");

  msg = 3;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x66\xC2\x82\x27\xD0\x3A\x2D\x55\x29\x26\x2F\xF0\x16\xA1\xE6\xEF\x76\x55\x7E\xCE";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 4 failed");
  printf("HMAC test RFC 4226 4 succeeded\n");

  msg = 4;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA9\x04\xC9\x00\xA6\x4B\x35\x90\x98\x74\xB3\x3E\x61\xC5\x93\x8A\x8E\x15\xED\x1C";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 5 failed");
  printf("HMAC test RFC 4226 5 succeeded\n");

  msg = 5;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA3\x7E\x78\x3D\x7B\x72\x33\xC0\x83\xD4\xF6\x29\x26\xC7\xA2\x5F\x23\x8D\x03\x16";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 6 failed");
  printf("HMAC test RFC 4226 6 succeeded\n");

  msg = 6;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xBC\x9C\xD2\x85\x61\x04\x2C\x83\xF2\x19\x32\x4D\x3C\x60\x72\x56\xC0\x32\x72\xAE";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 7 failed");
  printf("HMAC test RFC 4226 7 succeeded\n");

  msg = 7;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\xA4\xFB\x96\x0C\x0B\xC0\x6E\x1E\xAB\xB8\x04\xE5\xB3\x97\xCD\xC4\xB4\x55\x96\xFA";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 8 failed");
  printf("HMAC test RFC 4226 8 succeeded\n");

  msg = 8;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x1B\x3C\x89\xF6\x5E\x6C\x9E\x88\x30\x12\x05\x28\x23\x44\x3F\x04\x8B\x43\x32\xDB";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 9 failed");
  printf("HMAC test RFC 4226 9 succeeded\n");

  msg = 9;
  if (is_little_endian()) {
    reverse_endiannes((byte *)&msg, msg_len);
  };
  expected = "\x16\x37\x40\x98\x09\xA6\x79\xDC\x69\x82\x07\x31\x0C\x8C\x7F\xC0\x72\x90\xD9\xE5";
  hmac(secret, secret_len, (byte *) &msg, msg_len, mac, HASH_ALG_SHA1);
  assert(memcmp(mac, expected, hash_len) == 0 && "HMAC test RFC 4226 10 failed");
  printf("HMAC test RFC 4226 10 succeeded\n");
}

void test_hotp(void) {
  byte *secret = (byte *) "VLEW5WZ626ZGWVD5";
  size_t secret_len = strlen((char *) secret);
  uint64_t counter = 10;
  uint8_t digits = 6;
  size_t expected = 315388;
  size_t token = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
  printf("token: %06zu\n", token);
  assert(expected == token && "HOTP test failed");
  printf("HOTP test succeeded (%06zu)\n", token);
}

void test_htop_rfc4226(void) {
  uint64_t counter;
  uint8_t digits = 6;

  byte *secret = (byte *) "12345678901234567890";
  size_t secret_len = strlen((char *) secret);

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

int main(void) {
  test_hmac_rfc4226();
  test_hmac();

  test_htop_rfc4226();
  test_hotp();
}
