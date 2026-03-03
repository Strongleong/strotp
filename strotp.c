#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#define STROTP_IMPLEMENTATION
#include <strotp.h>

#define BASED_IMPLEMENTATION
#include "./thirdparty/based.h"

static char *shift_args(int *argc, char ***argv)
{
  if (argc == 0) return NULL;
  char *result = **argv;
  (*argv)++;
  (*argc)--;
  return result;
}

void version(char *filename) {
  printf("%s v%s - OPT generator\n", filename, STROTP_VERSION_STRING);
}

void usage(char *filename) {
  version(filename);
  printf("usage: %s <key> [-p 30 -d 6 -h sha1]\n", filename);
  printf("Flags\n");
  printf("  --period  -p (number, default: 30)\n");
  printf("  --digits  -d (number, default: 6)\n");
  printf("  --alg     -a (enum [sha1, sha224, sha384, sha512], default: sha1)\n");
  printf("  --help    -h\n");
  printf("  --version -v\n");
}

int main(int argc, char *argv[]) {
  char *program = shift_args(&argc, &argv);

  if (argc < 1) {
    usage(program);
    return 1;
  }

  TotpConfig config = default_config;
  char *secret = NULL;

  while (argc > 0) {
    char *arg = shift_args(&argc, &argv);

    if (*arg != '-') {
      if (secret == NULL) {
        secret = arg;
        continue;
      } else {
        printf("WARN: Unknown argument: %s\n", arg);
        return 1;
      }
    }

    if (*(arg + 1) == 'p' || strcmp(arg, "--period") == 0) {
      char *value = shift_args(&argc, &argv);

      if (!value) {
        printf("ERR: No value for argument --period supplied\n");
        return 1;
      }

      config.period = atoi(value);
      continue;
    }

    if (*(arg + 1) == 'd' || strcmp(arg, "--digits") == 0) {
      char *value = shift_args(&argc, &argv);

      if (!value) {
        printf("ERR: No value for argument --digits supplied\n");
        return 1;
      }

      config.digits = atoi(value);
      continue;
    }

    if (*(arg + 1) == 'a' || strcmp(arg, "--alg") == 0) {
      char *alg = shift_args(&argc, &argv);

      if (!alg) {
        printf("ERR: No value for argument --alg supplied\n");
        return 1;
      }

      if      (strcmp(alg, "sha1")   == 0) config.hash_alg = HASH_ALG_SHA1;
      else if (strcmp(alg, "sha224") == 0) config.hash_alg = HASH_ALG_SHA224;
      else if (strcmp(alg, "sha384") == 0) config.hash_alg = HASH_ALG_SHA384;
      else if (strcmp(alg, "sha512") == 0) config.hash_alg = HASH_ALG_SHA512;
      else { 
        printf("ERR: Unknown hashing algorithm %s\n", alg);
        printf("     Choose on of theese: [sha1, sha224, sha384, sha512]\n");
        return -1;
      }

      continue;
    }

    if (*(arg + 1) == 'h' || strcmp(arg, "--help") == 0) {
      usage(program);
      return 1;
    }

    if (*(arg + 1) == 'v' || strcmp(arg, "--version") == 0) {
      version(program);
      return 1;
    }

    printf("ERR: Unknown argument %s\n", arg);
  }

  size_t secret_len = strlen(secret);
  size_t decoded_length = based32_get_clear_len(secret_len);
  char decoded[decoded_length];

  based32_decode(secret, secret_len, decoded);

  config.secret = decoded;
  size_t t = totp_custom(&config);
  printf("totp: %06zu\n", t);
  return 0;
}
