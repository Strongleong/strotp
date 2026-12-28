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

The CLI uses [Based](https://github.com/Strongleong/Based) to decode Base32 secrets, [Optly](https://github.com/Strongleong/Optly) to parse arguments and [logcie](https://github.com/Strongleong/logcie) for diagnostics.

Include `logcie.h` before `strotp.h` to trace library calls under the `STROTP` module.
You can also define `STROTP_LOG(level, ...)` yourself. By default the library logs nothing.

Install the OpenSSL development headers and libraries. Run `./build` to compile the CLI, then `./build test` to run the tests with [Strum](https://github.com/Strongleong/Strum).

## Note to any developer who want to write they own OTP generator

There is a couple pitfalls that I fell into while I implemented OTP generators that was never mentioned in RFCs.

First, the OTP key that given by applications is **base32 encoded**. You shold decode it into byte array and use it as key.

RFC 6238 uses different example keys for each hash. The 20-byte key is for `SHA1`.
For `SHA256` and `SHA512`, use the following keys when checking the RFC examples.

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
