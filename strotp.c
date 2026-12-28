#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#define LOGCIE_MODULE "strotp"
#define LOGCIE_DEFAULT_SINK_FORMAT "$L [$M] $m"
#define LOGCIE_IMPLEMENTATION
#include "./libs/logcie.h"

#define STROTP_IMPLEMENTATION
#include <strotp.h>

#define BASED_IMPLEMENTATION
#include "./libs/based.h"

#define OPTLY_GEN_HELP_FLAG
#define OPTLY_GEN_HELP_COMMAND
#define OPTLY_IMPLEMENTATION
#include "./libs/optly.h"

OptlyCommand cmd = optly_command(
  NULL,
  "OPT generator",
  optly_flags(
    optly_flag_uint8("period", 'p', .value.as_uint8 = 30),
    optly_flag_uint8("digits", 'd', .value.as_uint8 = 6),
    optly_flag_string("alg", 'h', .value.as_string = "sha1"),
    optly_flag_bool("version", 'v', .value.as_bool = false)
  ),
  .positionals = optly_positionals(
    optly_positional("key", .min = 1, .max = 1)
  )
);

void version(char *filename) {
  printf("%s v1.0.0 - OPT generator\n", filename);
}

int main(int argc, char *argv[]) {
  Logcie_Sink *sink = logcie_get_default_sink();
  sink->writer.data = stderr;
  sink->filter      = logcie_filter_level_min(LOGCIE_LEVEL_INFO);

  optly_parse_args(argc, argv, &cmd);

  TotpConfig config = default_config;

  if (optly_flag_value_bool(&cmd, "version")) {
    version(cmd.name);
    return 0;
  }

  char *secret = optly_get_positional(&cmd, "key")->values[0];

  if (!secret) {
    LOGCIE_ERROR("No secret passed");
    return 1;
  }

  config.period = optly_flag_value_uint8(&cmd, "period");
  config.digits = optly_flag_value_uint8(&cmd, "digits");

  const char *alg = optly_flag_value_string(&cmd, "alg");

  if      (strcmp(alg, "sha1")   == 0) config.hash_alg = HASH_ALG_SHA1;
  else if (strcmp(alg, "sha224") == 0) config.hash_alg = HASH_ALG_SHA224;
  else if (strcmp(alg, "sha384") == 0) config.hash_alg = HASH_ALG_SHA384;
  else if (strcmp(alg, "sha512") == 0) config.hash_alg = HASH_ALG_SHA512;
  else {
    LOGCIE_ERROR("Unknown hashing algorithm %s (choose sha1, sha224, sha384 or sha512)", alg);
    return -1;
  }

  size_t secret_len = strlen(secret);
  size_t decoded_length = based32_get_clear_len(secret_len);
  char decoded[decoded_length];

  based32_decode(secret, secret_len, decoded);

  config.secret = decoded;
  size_t t = totp_custom(&config);
  printf("totp: %*zu\n", config.digits, t);
  return 0;
}
