# Changelog

## Upcoming

### Added

- Optional TRACE logging for HMAC, HOTP and TOTP calls through logcie or a custom `STROTP_LOG` macro.

### Changed

- The CLI writes errors to stderr with the module name. Unknown hashing
  algorithms previously printed an error on stdout.
