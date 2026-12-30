# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.3.0] - 2026-12-30

### Changed

- **magic 2 is allowed: the range is `>=1.0.0 <3.0.0`.** Nothing changes for an app that stays on magic 1. An app that moves to magic 2 reads its upgrade guide first. (`pubspec.yaml`)

## [1.2.0] - 2026-12-24

### Changed

- **`Crypt` writes a new stored format, `v2.` and the base64 of the IV, the AES-256-CBC ciphertext and an HMAC-SHA256 tag.** The tag is checked before anything is decrypted. Payloads written by 1.1.0 and earlier still open, but 1.1.0 and earlier cannot read the new ones: rolling an app back loses what the newer build wrote. (`lib/src/encryption/magic_encrypter.dart`, `doc/guides/wire-format.md`)

### Fixed

- **A wrong key or a changed payload always throws `MagicDecryptException` for a `v2.` payload.** `Crypt` payloads had no tag, so about one wrong key in 256 answered garbage text. A payload written by 1.1.0 or earlier now throws when it decrypts to bytes that are not UTF-8. It has no tag, so a wrong key can by a rare chance still answer garbage there, and a stored value replaced by a payload in that format is not detected. The exception has one text for every cause, where it could quote the stored payload. (`lib/src/encryption/magic_encrypter.dart`)

## [1.1.0] - 2026-12-23

### Added

- **`SealedBox` seals a message to a public key, and opens it with the matching `SealedBoxKeyPair`.** It is HPKE (RFC 9180) base mode, single-shot, with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, so a browser can be the other side through WebCrypto. The key pair lives in memory only, and every message that does not open throws `MagicDecryptException` with one text. Base mode names no sender: whoever knows the public key can seal a message. `Crypt` and its payloads do not change. (`lib/src/encryption/sealed_box.dart`, `doc/basics/sealed-box.md`)

## [1.0.3] - 2026-12-22

### Changed

- **The README shows the plugin's own logo instead of the Magic logo.** `.github/logo.png`, a 512 pixel PNG of the mark the docs site serves, replaces `.github/magic-logo.svg`. (`README.md`, `.github/`)

## [1.0.2] - 2026-11-15

### Changed

- The package page is `https://anilcancakir.com/magic/encryption` and the documentation links sit under `https://anilcancakir.com/magic/docs/encryption`.

### Fixed

- The device-key page and the skill no longer say that uninstalling the app always removes the key: on Android it does, while on iOS the Keychain item can survive a reinstall.

## [1.0.1] - 2026-11-15

### Fixed

- Two device-key calls that start together on a first launch now share one generated key, so neither payload is lost after a restart.
- `key:generate` no longer prints the new key; it prints a success line, and `--show` still prints the key and leaves `.env` alone.
- A raw key is checked by its UTF-8 byte length, so a 32-character non-ASCII key is refused at construction instead of failing later in `encrypt` and `decrypt`, and a raw key shorter than 32 characters that encodes to 32 bytes is now accepted.
- Error messages and doc comments now name the real command, `dart run magic:dowel key:generate`.
- `key:generate` keeps `.env` well-formed when it appends the key (one newline before it, a trailing newline) and replaces the value of an `export APP_KEY=` line, keeping the `export` prefix. It writes `.env` in place, so the file mode and a symlink at its path are kept.
- `generateDeviceKey` and `clearDeviceKey` now wait for a device key creation that is still running, so Vault and the in-memory key cannot disagree and a late write cannot undo a clear.

## [1.0.0] - 2026-11-14

### Added

- **First release.** AES-256-CBC encryption for Magic apps, moved out of `magic` core.
- `Crypt` facade: `encrypt` and `decrypt` with the app key (`APP_KEY`), and `encryptWithDeviceKey`, `decryptWithDeviceKey`, `hasDeviceKey`, `generateDeviceKey` and `clearDeviceKey` with a per-device key kept in `Vault`.
- `MagicEncrypter` (the cipher), `MagicDecryptException` and `EncryptionServiceProvider` (wiring).
- `key:generate` command, run as `dart run magic:dowel key:generate`, and a `dowel` plugin provider (`MagicEncryptionDowelProvider`) that `dart run magic:dowel plugin:install magic_encryption` registers.
- Built on `dowel` ^1.0.0 and `pointycastle` ^4.0.0. Requires Dart 3.13, Flutter 3.47 and `magic` ^1.0.0.
