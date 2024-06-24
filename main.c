#include <assert.h>
#include <bits/stdint-uintn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <sys/types.h>

#define TOTP_DEFAULT_PERIOD 30
#define TOTP_DEFAULT_DIGITS 6
#define TOTP_DEFAULT_HASH   HASH_ALG_SHA1

typedef unsigned char byte;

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

uint8_t hash_get_block_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 1);
  return hash_alg_to_block_size[hash_alg];
}

uint8_t hash_get_hash_size(HashAlg hash_alg) {
  assert(TotpHash_Count == 1);
  return hash_alg_to_hash_size[hash_alg];
}

typedef struct TotpConfig {
  const char *secret;
  uint8_t period;
  uint8_t digits;
  HashAlg hash_alg;
} TotpConfig;

/**
* @alloc
*/
byte *hash(const byte *data, size_t data_len, HashAlg hash_alg) {
  byte *hash = malloc(hash_get_hash_size(hash_alg));

  switch (hash_alg) {
    case HASH_ALG_SHA1: SHA1(data, data_len, hash); break;
    default:
      assert(0 && "UNREACHABLE");
      return NULL;
  }

  return hash;
}

// static char *leftpad(char *data, size_t data_len, size_t target_len, char padd) {
//   assert(target_len > data_len);
//   data = realloc(data, target_len);
//   size_t pad_len = target_len - data_len;
//   memmove(data + pad_len, data, data_len);
//   return memset(data, padd, pad_len);
// }

static byte *rightpad(byte *data, size_t data_len, size_t target_len, byte padd) {
  assert(target_len > data_len);
  data = realloc(data, target_len);
  memset(data + data_len, padd, target_len - data_len);
  return data;
}

long totp_get_durations_count(size_t period) {
  time_t rawtime;
  time(&rawtime);
  return rawtime / period;
}

/**
* @alloc
*/
byte *hmac_get_block_sized_key(const char *key, HashAlg hash_alg, size_t block_size) {
  size_t key_len = strlen(key);

  byte *new_key = malloc(key_len);
  memcpy(new_key, key, key_len);

  if (key_len > block_size) {
    new_key = hash(new_key, key_len, hash_alg);
  }

  if (key_len < block_size) {
    return rightpad(new_key, key_len, block_size, '\0');
  }

  return new_key;
}

/**
* @malloc
*/
byte *hmac(const char *key, const char *message, HashAlg hash_alg) {
  size_t message_len = strlen(message);
  size_t hash_size = hash_get_hash_size(hash_alg);

  uint8_t block_size    = hash_get_block_size(hash_alg);
  byte *block_sized_key = hmac_get_block_sized_key(key, hash_alg, block_size);

  // They need to be large enough for future concatenating
  size_t i_pad_len = block_size + message_len;
  size_t o_pad_len = block_size + hash_size;

  byte *i_pad = malloc(i_pad_len);
  byte *o_pad = malloc(o_pad_len);

  for (size_t i = 0; i < block_size; i++) {
    i_pad[i] = block_sized_key[i] ^ 0x36; // i_pad
    o_pad[i] = block_sized_key[i] ^ 0x5C; // o_pad
  }

  memcpy(i_pad + block_size, message, message_len);
  byte *i_hash = hash(i_pad, i_pad_len, hash_alg);

  memcpy(o_pad + block_size, i_hash, hash_size);
  byte *res = hash(o_pad, o_pad_len, hash_alg);

  free(i_pad);
  free(o_pad);
  free(i_hash);
  free(block_sized_key);

  return res;
}

byte *totp_custom(TotpConfig *config) {
  return hmac(config->secret, "Hello World!", config->hash_alg);
}

byte *totp(const char *secret) {
  TotpConfig config = {
    .secret   = secret,
    .period   = TOTP_DEFAULT_PERIOD,
    .digits   = TOTP_DEFAULT_DIGITS,
    .hash_alg = TOTP_DEFAULT_HASH,
  };

  return totp_custom(&config);
}

int main(void) {
  byte *res = totp("VLEW5WZ626ZGWVD5");
  printf("totp:    ");

  for (unsigned int i = 0; i < hash_get_hash_size(HASH_ALG_SHA1); i++){
    printf("%02X", res[i]); // or just "%02X" if you are not using C11 or later
  }

  printf("\n");
  free(res);

  byte *control = malloc(EVP_MAX_MD_SIZE);
  unsigned int size = EVP_MAX_MD_SIZE;

  HMAC(
    EVP_sha1(),
    "VLEW5WZ626ZGWVD5",
    16,
    (void *)"Hello World!",
    12,
    (void *)control,
    &size
  );

  printf("control: ");

  for (unsigned int i = 0; i < size; i++){
    printf("%02hhX", control[i]); // or just "%02X" if you are not using C11 or later
  }

  printf("\n");
  free(control);
  return 0;
}
