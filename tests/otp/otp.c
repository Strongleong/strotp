#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static time_t test_time;

static time_t get_test_time(time_t *tloc) {
  (void)tloc;
  return test_time;
}

#define STROTP_FN_TIME get_test_time
#define STROTP_IMPLEMENTATION
#include "strotp.h"

int main(int argc, char **argv) {
  if (argc != 5) {
    return 1;
  }

  HashAlg alg;

  if (strcmp(argv[2], "sha1") == 0) {
    alg = HASH_ALG_SHA1;
  } else if (strcmp(argv[2], "sha256") == 0) {
    alg = HASH_ALG_SHA256;
  } else if (strcmp(argv[2], "sha512") == 0) {
    alg = HASH_ALG_SHA512;
  } else {
    return 1;
  }

  const byte *secret     = (const byte *)argv[3];
  size_t      secret_len = strlen(argv[3]);

  if (strcmp(argv[1], "totp") == 0) {
    test_time = (time_t)strtoll(argv[4], NULL, 10);

    TotpConfig config = {
      .secret   = argv[3],
      .period   = 30,
      .digits   = 8,
      .hash_alg = alg,
    };

    printf("%08zu\n", totp_custom(&config));
    return 0;
  }

  if (strcmp(argv[1], "hotp") == 0) {
    uint64_t counter = strtoull(argv[4], NULL, 10);
    printf("%06u\n", hotp(secret, secret_len, counter, 6, alg));
    return 0;
  }

  const byte *msg     = (const byte *)argv[4];
  size_t      msg_len = strlen(argv[4]);
  uint64_t    counter;

  if (strcmp(argv[1], "hmac-counter") == 0) {
    counter = strtoull(argv[4], NULL, 10);

    if (is_little_endian()) {
      reverse_endiannes((byte *)&counter, sizeof(counter));
    }

    msg     = (const byte *)&counter;
    msg_len = sizeof(counter);
  } else if (strcmp(argv[1], "hmac") != 0) {
    return 1;
  }

  byte mac[64];
  hmac(secret, secret_len, msg, msg_len, mac, alg);

  for (size_t i = 0; i < hash_get_hash_size(alg); i++) {
    printf("%02x", mac[i]);
  }

  putchar('\n');
  return 0;
}
