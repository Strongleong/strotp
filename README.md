# STROTP

Strongleongs own OTP (TOTP/HOTP) header-only library (in `C`)

## Table of Contents

- [Build and test](#build-and-test)
- [Note to any developer who want to write they own OTP generator](#note-to-any-developer-who-want-to-write-they-own-otp-generator)
- [Related projects](#related-projects)

## Build and test

strotp uses [build.c](https://github.com/Strongleong/build.c).

```console
cc -o build build.c
./build --help
```

The CLI uses [Based](https://github.com/Strongleong/Based) to decode Base32 secrets and [Optly](https://github.com/Strongleong/Optly) to parse arguments.

Install the OpenSSL development headers and libraries. Run `./build` to compile the CLI and tests, then `./build test` to run the vectors with [Strum](https://github.com/Strongleong/Strum).

## Note to any developer who want to write they own OTP generator

There is a couple pitfalls that I fell into while I implemented OTP generators that was never mentioned in RFCs.

First, the OTP key that given by applications is **base32 encoded**. You shold decode it into byte array and use it as key.

Second, in TOTP test vector given secret is valid only for `SHA1` hashing algorithm.
Keys length must be equal to length of hash of hashing algorithm of your choosing.

Use those secrets keys against given test vectors for `SHA256` ans `SHA512` algorithms:

`SHA256`:

```
12345678901234567890123456789012
```

`SHA512`:

```
1234567890123456789012345678901234567890123456789012345678901234
```

## Related projects

- [Based](https://github.com/Strongleong/Based) — Base16, Base32 and Base64 codecs.
- [Optly](https://github.com/Strongleong/Optly) — Command-line argument parsing in C.
- [Strum](https://github.com/Strongleong/Strum) — Run command-line tests from `.tspec` files.
