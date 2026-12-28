#define LOGCIE_IMPLEMENTATION
#define LOGCIE_DEFAULT_SINK_FORMAT "$L [$M] $m"
#include "logcie.h"

#define STROTP_IMPLEMENTATION
#include "strotp.h"

int main(void) {
  totp("12345678901234567890");
  return 0;
}
