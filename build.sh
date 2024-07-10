#!/bin/sh

CFLAGS="-Wall -Wextra -std=c99 -pedantic"
CLIBS="-lmd -lcrypto"
CDEBUG="-ggdb -fsanitize=address"
CC="clang"
VERBOSE=true

usage() {
  echo "-d --debug     Compile with debug flags"
  echo "-s --silent    Compile without unnececary output"
  echo "-c --compiler  Set which compier to use (default: clang)"
  echo "-h --help      Print help"
}

# ./build.sh
#            ^
while [[ $# -gt 0 ]]; do
  case "$1" in
    "-d"|"--debug") CFLAGS="$CFLAGS $CDEBUG"
      shift
      ;;
    "-s"|"--silent") VERBOSE=false
      shift
      ;;
    "-c"|"--compiler") CC="$2"
      shift
      shift
      ;;
    "-h"|"--help") usage;
      shift
      exit 1;
      ;;
    "") # pass through
      ;;
    *) echo "Unknown command '$1'";
      shift
      usage;
      exit 1;
  esac
done

set -e

if $VERBOSE; then
  set -x
fi

$CC $CFLAGS $CLIBS -o toptc main.c
