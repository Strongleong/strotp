#include <assert.h>
#include <stdio.h>

#define STROTP_IMPLEMENTATION
#include <stotp.h>

static char *shift_args(int *argc, char ***argv)
{
    assert(*argc > 0 && "Ran out of arguments to shift");
    char *result = **argv;
    (*argv)++;
    (*argc)--;
    return result;
}

void usage(char *filename) {
  printf("usage: %s <key> [-p 30 -d 6 -h sha1]\n", filename);
  printf("Flags\n");
  printf("  --period -p     (default: 30)\n");
  printf("  --digits -d     (default: 6)\n");
  printf("  --time   -t     (default: now)\n");
  printf("  --hash   -h     (default: sha1)\n");
}

int main(int argc, char *argv[]) {
  char *program = shift_args(&argc, &argv);

  if (argc < 1) {
    usage(program);
    return 1;
  }

  size_t t = totp(shift_args(&argc, &argv));
  printf("totp: %06zu\n", t);
  return 0;
}
