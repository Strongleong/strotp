/*
 * Strotp v1.0.0 - OPT generation library
 *
 * Include logcie.h before strotp.h to trace calls under the STROTP module.
 *
 * Usage:
 *   #define STROTP_IMPLEMENTATION
 *   #include "strotp.h"
 *
 *   size_t t = 0; // Your OTP code
 *
 *   // You can get timed TOTP code like this:
 *   t = totp("secret-key");
 *   // or
 *   t = totp_custom((TotpConfig){
 *     .secet = "secret-key",
 *     .period = 30,
 *     .digits = 6,
 *     .hash_alg = HASH_ALG_SHA1,
 *   });
 *
 *   printf("totp: %06zu\n", t);
 *
 *   // OR you can get HOTP code:
 *
 *   byte *secret = (byte *)"VLEW5WZ626ZGWVD5";
 *   size_t secret_len = strlen((char *)secret);
 *   uint64_t counter = 10;
 *   uint8_t digits = 6;
 *   t = hotp(secret, secret_len, counter, digits, HASH_ALG_SHA1);
 *
 *   printf("hotp: %06zu\n", t);
 *
 *   // Additionally HMAC generator is available for you:
 *
 *   byte *msg = (byte *)"The quick brown fox jumps over the lazy dog";
 *   size_t msg_len = strlen((char *)msg);
 *   byte *secret = (byte *)"key";
 *   size_t secret_len = strlen((char *)secret);
 *   size_t mac_len = hash_get_hash_size(HASH_ALG_SHA1);
 *   byte mac[mac_len];
 *   hmac(secret, secret_len, msg, msg_len, mac, HASH_ALG_SHA1);
 *
 *   for (size_t i = 1; i < mac_len; i++) {
 *     printf("\\x%02X", mac[i]);
 *   }

 *   printf("\n");
 *
 *
 * Author: Nikita (Strongleong) Chulkov
 * License: MIT
 */

#ifndef STROTP_H
#define STROTP_H

#ifndef STROTP_DEF
  #define STROTP_DEF extern
#endif

// Versioning macros
#define STROTP_VERSION_MAJOR         1
#define STROTP_VERSION_MINOR         0
#define STROTP_VERSION_RELEASE       0
#define STROTP_VERSION_NUMBER        (STROTP_VERSION_MAJOR * 100 * 100 + STROTP_VERSION_MINOR * 100 + STROTP_VERSION_RELEASE)
#define STROTP_VERSION_FULL          STROTP_VERSION_MAJOR.STROTP_VERSION_MINOR.STROTP_VERSION_RELEASE
#define STROTP_QUOTE(str)            #str
#define STROTP_EXPAND_AND_QUOTE(str) STROTP_QUOTE(str)
#define STROTP_VERSION_STRING        STROTP_EXPAND_AND_QUOTE(STROTP_VERSION_FULL)

#ifndef STROTP_LOG
  #ifdef LOGCIE
    #ifdef LOGCIE_VA_LOGS
      #define STROTP_LOG(level, msg, ...) LOGCIE_LOG_MOD_VA("STROTP", level, msg, __VA_ARGS__)
    #else
      #define STROTP_LOG(level, ...) LOGCIE_LOG_MOD("STROTP", level, __VA_ARGS__)
    #endif
  #else
    #define STROTP_LOG(level, ...) ((void)0)
  #endif
#endif

# ifdef  __cplusplus
extern "C" {
# endif

#include <bits/stdint-uintn.h>
#include <sys/types.h>

#ifndef STROTP_NO_OPENSSL
  #include <openssl/sha.h>
#endif

#ifndef STROTP_NO_STD
  #include <time.h>

  #ifndef STROTP_FN_TIME
    #define STROTP_FN_TIME time
  #endif
#endif


// Default config values

#ifndef TOTP_DEFAULT_PERIOD
  #define TOTP_DEFAULT_PERIOD 30
#endif

#ifndef TOTP_DEFAULT_DIGITS
  #define TOTP_DEFAULT_DIGITS 6
#endif

#ifndef TOTP_DEFAULT_HASH
  #define TOTP_DEFAULT_HASH   HASH_ALG_SHA1
#endif

// Hash functions

#ifndef STROTP_FN_SHA1
  #define STROTP_FN_SHA1 SHA1
#endif

#ifndef STROTP_FN_SHA224
  #define STROTP_FN_SHA224 SHA224
#endif

#ifndef STROTP_FN_SHA256
  #define STROTP_FN_SHA256 SHA256
#endif

#ifndef STROTP_FN_SHA384
  #define STROTP_FN_SHA384 SHA384
#endif

#ifndef STROTP_FN_SHA512
  #define STROTP_FN_SHA512 SHA512
#endif

#ifndef bool
  #define bool _Bool
#endif

typedef unsigned char byte;
typedef byte *HashFn(const byte *data, size_t data_len, byte *hash);

typedef enum TotpHash {
  HASH_ALG_SHA1,
  HASH_ALG_SHA224,
  HASH_ALG_SHA256,
  HASH_ALG_SHA384,
  HASH_ALG_SHA512,
  TotpHash_Count,
} HashAlg;

typedef struct TotpConfig {
  const char *secret;
  uint8_t period;
  uint8_t digits;
  HashAlg hash_alg;
} TotpConfig;

static TotpConfig default_config = {
  .secret     = NULL,
  .period     = TOTP_DEFAULT_PERIOD,
  .digits     = TOTP_DEFAULT_DIGITS,
  .hash_alg   = TOTP_DEFAULT_HASH,
};

STROTP_DEF size_t totp(const char *secret);
STROTP_DEF size_t totp_custom(TotpConfig *config);

STROTP_DEF uint32_t hotp(const byte *secret, size_t secret_len, uint64_t counter, size_t digits, HashAlg hash_alg);

STROTP_DEF byte *hmac(const byte *secret, size_t secret_len, const byte *message, size_t message_len, byte *output, HashAlg hash_alg);

# ifdef  __cplusplus
}
# endif

#endif // STROTP_H

#define STROTP_IMPLEMENTATION
#ifdef STROTP_IMPLEMENTATION

# ifdef  __cplusplus
extern "C" {
# endif

#include <string.h>
#include <assert.h>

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

static uint8_t hash_alg_to_hash_size[] = {
  [HASH_ALG_SHA1]   = 20,
  [HASH_ALG_SHA224] = 28,
  [HASH_ALG_SHA256] = 32,
  [HASH_ALG_SHA384] = 48,
  [HASH_ALG_SHA512] = 64,
};

static uint8_t hash_alg_to_block_size[] = {
  [HASH_ALG_SHA1]   = 64,
  [HASH_ALG_SHA224] = 64,
  [HASH_ALG_SHA256] = 64,
  [HASH_ALG_SHA384] = 128,
  [HASH_ALG_SHA512] = 128,
};

static HashFn *hash_funtions[] = {
  [HASH_ALG_SHA1]   = STROTP_FN_SHA1,
  [HASH_ALG_SHA224] = STROTP_FN_SHA224,
  [HASH_ALG_SHA256] = STROTP_FN_SHA256,
  [HASH_ALG_SHA384] = STROTP_FN_SHA384,
  [HASH_ALG_SHA512] = STROTP_FN_SHA512,
};

uint8_t hash_get_block_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 5);
  return hash_alg_to_block_size[hash_alg];
}

uint8_t hash_get_hash_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 5);
  return hash_alg_to_hash_size[hash_alg];
}

byte *hash(const byte *data, size_t data_len, byte *out_hash, HashAlg hash_alg) {
  assert(TotpHash_Count == 5);
  return hash_funtions[hash_alg](data, data_len, out_hash);
}

static byte *rightpad(byte *data, size_t data_len, size_t target_len, byte padd) {
  assert(target_len > data_len);
  memset(data + data_len, padd, target_len - data_len);
  return data;
}

static bool is_little_endian(void) {
  volatile uint32_t i=0x01234567;
  return (*((uint8_t*)(&i))) == 0x67;
}

static byte *reverse_endiannes(byte *data, size_t data_len) {
  byte temp;

  for (size_t i = 0; i < data_len / 2; i++) {
    temp = data[i];
    data[i] = data[data_len - i - 1];
    data[data_len - i - 1] = temp;
  }

  return data;
}

static byte *hmac_get_block_sized_secret(const byte *secret, size_t secret_len, byte *block_sized_secret, HashAlg hash_alg, size_t block_size) {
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
  STROTP_LOG(TRACE, "%s()", __func__);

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
  STROTP_LOG(TRACE, "%s(digits=%zu)", __func__, digits);

  size_t hash_len = hash_get_hash_size(hash_alg);
  byte hmac_hash[hash_len];

  if (is_little_endian()) {
    reverse_endiannes((byte *) &counter, sizeof(counter));
  }

  hmac(secret, secret_len, (byte *) &counter, sizeof(counter), hmac_hash, hash_alg);

  // Truncate
  uint8_t offset = hmac_hash[hash_len - 1] & 0x0F;
  uint32_t code = (hmac_hash[offset + 0] & 0x7F) << 24
                | (hmac_hash[offset + 1] & 0xFF) << 16
                | (hmac_hash[offset + 2] & 0xFF) <<  8
                | (hmac_hash[offset + 3] & 0xFF) <<  0;

  return code % pow10[digits];
}

size_t totp_custom(TotpConfig *config) {
  STROTP_LOG(TRACE, "%s(period=%u, digits=%u)", __func__, (unsigned)config->period, (unsigned)config->digits);

  return hotp(
    (const byte *)config->secret,
    strlen(config->secret),
    STROTP_FN_TIME(NULL) / config->period,
    config->digits,
    config->hash_alg
  );
}

size_t totp(const char *secret) {
  STROTP_LOG(TRACE, "%s()", __func__);

  TotpConfig config = default_config;
  config.secret = secret;
  return totp_custom(&config);
}

# ifdef  __cplusplus
}
# endif

#endif // STROTP_IMPLEMENTATION
