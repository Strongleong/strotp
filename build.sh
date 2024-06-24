#!/bin/sh

CFLAGS="-Wall -Wextra -std=c99 -pedantic"
CLIBS="-lmd -lcrypto"
CDEBUG="-ggdb -fsanitize=address"
CC="clang"

usage() {
  echo "-d --debug     Compile with debug flags"
  echo "-c --compiler  Set which compier to use (default: clang)"
  echo "-h --help      Print help"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    "-d"|"--debug") CFLAGS="$CFLAGS $CDEBUG"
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


set -xe

$CC $CFLAGS $CLIBS -o toptc main.c
