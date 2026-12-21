# STROTP

Strongleongs own OTP (TOTP/HOTP) header-only library (in `C`)

## How to build tests

Strotp uses build system [build.c](https://github.com/Strongleong/build.c)

Compile it once, then use the binary:

``` bash
cc build.c -o build

./build && ./out/test
```

Run `./build --help` for more info.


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
