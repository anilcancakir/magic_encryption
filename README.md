<p align="center">
  <img src="https://raw.githubusercontent.com/anilcancakir/magic_encryption/master/.github/logo.png" width="120" alt="Magic Encryption logo" />
</p>

<h1 align="center">Magic Encryption</h1>

<p align="center">
  <strong>Keep a value opaque at rest on the device.</strong><br/>
  AES-256-CBC with an HMAC-SHA256 tag for Magic apps: the <code>Crypt</code> facade encrypts with your <code>APP_KEY</code> or with a per-device key kept in <code>Vault</code>, and <code>key:generate</code> writes the key. <code>Crypt</code> payloads are not Laravel-compatible. <code>SealedBox</code> opens a message another device or a browser sealed to a public key (HPKE, RFC 9180).
</p>

<p align="center">
  <a href="https://pub.dev/packages/magic_encryption"><img src="https://img.shields.io/pub/v/magic_encryption.svg" alt="pub package"></a>
  <a href="https://github.com/anilcancakir/magic_encryption/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/anilcancakir/magic_encryption/ci.yml?branch=master&label=CI" alt="CI"></a>
  <a href="https://codecov.io/gh/anilcancakir/magic_encryption"><img src="https://codecov.io/gh/anilcancakir/magic_encryption/graph/badge.svg" alt="codecov"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://pub.dev/packages/magic_encryption/score"><img src="https://img.shields.io/pub/points/magic_encryption" alt="pub points"></a>
</p>

<p align="center">
  <a href="https://anilcancakir.com/magic/docs/encryption">Documentation</a> ·
  <a href="https://pub.dev/packages/magic_encryption">pub.dev</a> ·
  <a href="https://github.com/anilcancakir/magic_encryption/issues">Issues</a>
</p>

## At a glance

| Fact | Value |
|---|---|
| Package | [`magic_encryption`](https://pub.dev/packages/magic_encryption) |
| Install | `flutter pub add magic_encryption`, then `dart run magic:dowel plugin:install magic_encryption` |
| Import | `package:magic_encryption/magic_encryption.dart` |
| Entry points | `Crypt` (facade), `EncryptionServiceProvider` (wiring), `MagicEncrypter` (the cipher), `SealedBox` and `SealedBoxKeyPair` (HPKE), `MagicDecryptException`; `key:generate` (CLI) |
| Platforms | Config-key mode and `SealedBox` are pure Dart and run wherever Flutter does. Device-key mode is as strong as `Vault`'s store on that platform (Keychain, Keystore; a weaker store on web). |
| Requires | Dart >=3.13, Flutter >=3.47, `magic` >=1.0.0 <3.0.0 |
| Dependencies | `magic`, `pointycastle`; dowel runs `key:generate` |
| License | MIT |

## Install

```bash
flutter pub add magic_encryption
dart run magic:dowel plugin:install magic_encryption
```

The installer registers `EncryptionServiceProvider` in the `providers` list of `lib/config/app.dart`. It publishes no config: the provider reads the `app.key` that `magic:install` already wires from `APP_KEY`. Create the key once:

```bash
dart run magic:dowel key:generate
```

`key:generate` replaces any `APP_KEY` already in `.env`, and every value encrypted under the old key becomes unreadable. The installer does not run it for you, so it never overwrites a key by surprise. `--show` prints `APP_KEY=base64:...` without touching `.env`.

## Crypt

Encrypt and decrypt a string with the app key.

```dart
import 'package:magic_encryption/magic_encryption.dart';

void main() {
  final String secret = Crypt.encrypt('my-secret-value');

  try {
    final String value = Crypt.decrypt(secret);
    print(value); // my-secret-value
  } on MagicDecryptException catch (error) {
    print('Not a payload this key can open: $error');
  }
}
```

| Member | Returns | Meaning |
|--------|---------|---------|
| `Crypt.encrypt(value)` | `String` | `v2.` and the base64 of the IV, the ciphertext and the tag, with a fresh random IV, so one value never encrypts to the same payload twice. |
| `Crypt.decrypt(payload)` | `String` | The plaintext. Throws `MagicDecryptException` for a malformed payload, a wrong key or a changed one. Also reads the payloads 1.1.0 and earlier wrote, with the limits below. |

Failure modes:

| Situation | What happens |
|-----------|--------------|
| `Crypt.encrypt('')` | Throws `RangeError`: there is no block to pad. |
| `app.key` missing or empty | The first `Crypt` call throws an `Exception` that says the key is missing. Boot does not fail. |
| `app.key` the wrong size | The first `Crypt` call throws an `Exception`: a raw key must be 32 bytes of UTF-8 (32 characters for ASCII), a `base64:` key must decode to 32 bytes. |
| A payload of the wrong shape | `decrypt` throws `MagicDecryptException`. |
| A `v2.` payload from another key, or a changed one | `decrypt` throws `MagicDecryptException`. |
| The same for a payload 1.1.0 or earlier wrote | Not certain: that format has no tag, so a changed one can open, and a wrong key can by a rare chance return garbage text. |

## Device key

Encrypt with a key generated on the device and kept in `Vault`, so a value stored locally cannot be opened elsewhere.

```dart
import 'package:magic_encryption/magic_encryption.dart';

Future<void> main() async {
  final String secret = await Crypt.encryptWithDeviceKey('my-user-token');
  final String value = await Crypt.decryptWithDeviceKey(secret);
  print(value); // my-user-token
}
```

| Member | Meaning |
|--------|---------|
| `Crypt.encryptWithDeviceKey(value)`, `Crypt.decryptWithDeviceKey(payload)` | Async, because the key comes from `Vault`. The key is created on first use. |
| `Crypt.hasDeviceKey()` | Whether a device key exists in `Vault`. |
| `Crypt.generateDeviceKey()` | Replaces the key. Everything encrypted under the old one is lost. |
| `Crypt.clearDeviceKey()` | Deletes the key from `Vault`. Everything encrypted under it is lost. |

Device-key mode needs core's `VaultServiceProvider` registered, and needs no `app.key`.

## Sealed box

Receive a message from another device or a browser: create a key pair in memory, hand out the public key, and open what was sealed to it.

```dart
import 'dart:convert';

import 'package:magic_encryption/magic_encryption.dart';

void main() {
  final keyPair = SealedBoxKeyPair.generate();
  final info = utf8.encode('example-handoff-v1');

  final message = SealedBox.seal(
    utf8.encode('hello'),
    publicKey: keyPair.publicKey,
    info: info,
  );

  try {
    print(utf8.decode(SealedBox.open(message, keyPair: keyPair, info: info)));
  } on MagicDecryptException {
    print('Refused.');
  }
}
```

It is HPKE (RFC 9180) base mode, single-shot, with P-256, HKDF-SHA256 and AES-128-GCM, all of which WebCrypto has. The bytes are authenticated, the sender is not: whoever knows the public key can seal a message. It needs no provider and no key config, and it is separate from `Crypt`. The [documentation](https://anilcancakir.com/magic/docs/encryption/basics/sealed-box) has the failure modes and the limits.

## What `Crypt` does not give you

A `v2.` payload opens only under its key and only unchanged. Three things stay outside that:

- Payloads written by 1.1.0 and earlier, `base64(iv):base64(ciphertext)`, have no tag and still open, so someone who can replace a stored value can put one of those in the place of a `v2.` payload unnoticed. Encrypt a value again after you read it; once every value starts with `v2.`, refuse one that does not.
- The payload names no slot and no time: a value copied over another one, or an older one put back, opens.
- `APP_KEY` is read from the `.env` asset, so it ships inside every build: config-key mode hides a value from someone without your binary, not from someone who unpacks it, who can also seal a value of their own. A key a server also trusts must never live there. For a secret kept on one device, use device-key mode.

So verify a token, an amount or an identity on the server that issued it, and never report a decryption failure back to whoever supplied the payload: for an older one that is a padding oracle.

A version up to 1.1.0 cannot read a `v2.` payload and throws `MagicDecryptException`, so rolling an app back loses what the newer build wrote. The wire format is not Laravel's either: the two cannot read each other's output.

## For AI coding agents

Rules for an agent writing code against this package. Each one is a mistake that costs a user their data or their key.

| Do | Because |
|----|---------|
| Import only `package:magic_encryption/magic_encryption.dart` | Everything under `src/` is private. |
| Register `EncryptionServiceProvider` in `lib/config/app.dart` for `Crypt.encrypt` and `Crypt.decrypt` | It is not auto-registered, and without it the encrypter is never bound. |
| Set `APP_KEY` with `dart run magic:dowel key:generate` and never commit it | A raw key of 32 bytes of UTF-8 (32 characters for ASCII) or a `base64:` key of 32 bytes is accepted; anything else fails on first use. |
| Never run `key:generate` on an app with stored ciphertext | It replaces `APP_KEY`, and every `Crypt` value written under the old key becomes unreadable. |
| Encrypt a value again after reading a payload without the `v2.` prefix | The format 1.1.0 and earlier wrote has no tag, so a change to it goes unnoticed. |
| Verify a token, an amount or an identity on the server that issued it | The tag proves a value was sealed under this key, not that it is current or in its own place. |
| Catch `MagicDecryptException` and do not echo it to the party that sent the payload | Distinguishable failures are what a padding oracle needs. |
| Verify who sent a `SealedBox` message before acting on it | Base mode names no sender: whoever knows the public key can seal one. |
| Guard against `''` before `Crypt.encrypt` | An empty string throws `RangeError`. |
| Register core's `VaultServiceProvider` for `*WithDeviceKey` | The device key lives in `Vault`. |
| In a test, call `Crypt.clearDeviceKey()` in `tearDown` | `Crypt` caches the device encrypter in a static field that `Magic.flush()` does not reset. |

## Dependencies

`magic` for the container, the `Config` and `Vault` facades and the service provider base class; `pointycastle` for the AES-CBC, HMAC and HKDF under `Crypt` and for the P-256, HKDF and AES-GCM under `SealedBox`; dowel to run `key:generate` through `dart run magic:dowel`. The `key:generate` command lives in `package:magic_encryption/cli.dart`, which imports no UI toolkit so the command line runs as a plain Dart process.

## Links

- [Documentation](https://anilcancakir.com/magic/docs/encryption/getting-started/installation): installation, `Crypt`, the app key, the device key, the sealed box, the wire format and testing
- [API reference](https://pub.dev/documentation/magic_encryption/latest/)
- [llms.txt](llms.txt) and the [agent skill](skills/magic-encryption/SKILL.md) for AI coding agents: `npx skills add anilcancakir/magic_encryption`
- [Changelog](CHANGELOG.md)
- [Report an issue](https://github.com/anilcancakir/magic_encryption/issues)
- [Security policy](SECURITY.md)

## License

MIT, see [LICENSE](LICENSE). Built by [Anılcan Çakır](https://anilcancakir.com).
