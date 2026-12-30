---
name: magic-encryption
description: "Encrypt and decrypt strings in a Magic app with the Crypt facade, an APP_KEY or a Vault-backed device key, and seal a message to a public key with SealedBox (HPKE)."
version: 1.3.0
when_to_use: "Use when code imports package:magic_encryption or touches Crypt, EncryptionServiceProvider, MagicEncrypter, SealedBox, SealedBoxKeyPair, APP_KEY or key:generate."
---

# magic_encryption

AES-256-CBC with an HMAC-SHA256 tag for a Magic app. The `Crypt` facade encrypts a `String` with the configured `app.key` (`encrypt`, `decrypt`, synchronous) or with a per-device key kept in `Vault` (`encryptWithDeviceKey`, `decryptWithDeviceKey`, async). `EncryptionServiceProvider` binds the cipher; `key:generate` writes `APP_KEY`. The payload starts with `v2.` and is not Laravel's format. `SealedBox` is separate from all of that: it opens a message that another device or a browser sealed to a public key.

This skill covers `magic_encryption` only. The Magic framework itself (container, facades, `Vault`, config) is the `magic-framework` skill.

## Install

```bash
flutter pub add magic_encryption
dart run magic:dowel plugin:install magic_encryption
dart run magic:dowel key:generate
```

Requires Dart >=3.13, Flutter >=3.47 and `magic` >=1.0.0 <3.0.0. The installer registers `EncryptionServiceProvider` in `lib/config/app.dart` and publishes no config, because `magic:install` already wires `'key': env('APP_KEY')`. It never runs `key:generate`. Import only the barrel: `package:magic_encryption/magic_encryption.dart`.

## Crypt rules

1. Register `EncryptionServiceProvider` in `providers` before calling `Crypt.encrypt` or `Crypt.decrypt`: it is not auto-registered, and the facade resolves the `encrypter` binding it creates in `boot()`. Call `Crypt` after `Magic.init` completes.
2. Never call `Crypt.encrypt('')`. An empty string throws `RangeError`, because there is no block to pad. Guard the call.
3. `Crypt` takes and returns a `String`. Encode a `Map` or `List` with `jsonEncode` before and `jsonDecode` after.
4. Catch `MagicDecryptException` from `decrypt`: for a `v2.` payload, a wrong key and any change throw it, and a malformed payload always does, with one text that repeats nothing of the payload. Answer the party that sent the payload with one generic error.
5. A missing or wrong-size `app.key` does not fail boot. The first `Crypt` call throws an `Exception`. A raw key is 32 bytes of UTF-8 (32 characters for ASCII); a `base64:` key decodes to 32 bytes.
6. The tag proves a payload was sealed under this key and is unchanged, not that it is the latest value or in its own place: an older payload put back opens. Verify a token, an amount or an identity on the server that issued it.
7. A payload without the `v2.` prefix was written by 1.1.0 or earlier and has no tag. It still opens, but a changed one can open too, one can be put in the place of a `v2.` payload, and a wrong key can by a rare chance give garbage text, so a decrypt that did not throw is no key check there. Encrypt the value again, with the key that wrote it, after reading it. 1.1.0 and earlier cannot read `v2.`, so rolling an app back loses what the newer build wrote.
8. Do not check a decrypted text for U+FFFD to catch a wrong key: `decrypt` refuses bytes that are not UTF-8.

## Key rules

1. Create `APP_KEY` with `dart run magic:dowel key:generate`: it writes `APP_KEY=base64:<32 random bytes>` to `.env`. `--show` prints it and leaves `.env` alone. Never commit it.
2. `key:generate` replaces any existing `APP_KEY`, and every value encrypted under the old key becomes unreadable. Never run it on an app with stored ciphertext. The payload has no key id, so there is no rotation: migrate by decrypting with `MagicEncrypter.fromAppKey(oldKey)` and encrypting again with `Crypt.encrypt`.
3. Device-key mode needs core's `VaultServiceProvider` and needs no `app.key`. The key is 32 random alphanumeric characters stored in `Vault` as `magic:device_encryption_key`, created on first use and cached in a static field.
4. `generateDeviceKey()` and `clearDeviceKey()` orphan everything encrypted under the old device key. The key is lost when its secure storage entry is removed (on Android also by an uninstall; on iOS the Keychain item can survive a reinstall), so keep only data you can recreate.
5. A `Crypt.encrypt` payload and a device-key payload do not open each other's: keep a value with the mode that wrote it.

## SealedBox rules

HPKE (RFC 9180) base mode, single-shot, one suite: DHKEM(P-256, HKDF-SHA256) `0x0010`, HKDF-SHA256 `0x0001`, AES-128-GCM `0x0001`. `SealedBoxKeyPair.generate()` makes the pair, `SealedBox.seal(plaintext, publicKey:, info:, associatedData:)` returns a `SealedBoxMessage` (`enc`, `ciphertext`), `SealedBox.open(message, keyPair:, info:, associatedData:)` returns the plaintext. All bytes are `Uint8List`, all calls are synchronous, and no provider or `app.key` is involved.

1. A message that opens is untampered, but it names no sender: whoever knows the public key can seal one. Verify the sender another way before acting on the content.
2. The same message opens every time. Use a key pair for one exchange, or put an identifier into `associatedData` and accept it once.
3. The private key has no getter and is never stored. For data at rest use a device key; `SealedBoxKeyPair.fromPrivateKey` is for test vectors only.
4. `info` and `associatedData` are not sent with the message. Both sides must build the same bytes.
5. `publicKey` and `enc` are 65 byte uncompressed points, WebCrypto's `raw` format, not SPKI or JWK. The 16 byte GCM tag stays at the end of `ciphertext`, where WebCrypto puts it.
6. `open` throws `MagicDecryptException` with one text for every bad message. `seal` throws `ArgumentError` for a public key that is not a valid point: check a received key by catching that at the edge.
7. Refuse a `ciphertext` longer than the app expects before calling `open`: anyone can send one, and all of it is processed on the calling isolate before the tag can fail. Keep messages small; it is pure Dart, and the curve arithmetic is not constant time.

## Wire format

`v2.` and the base64 of a random 16-byte IV, the ciphertext and a 32-byte tag. The ciphertext is AES-256-CBC with PKCS7 padding over the UTF-8 plaintext; the tag is HMAC-SHA256 over `v2.`, the IV and the ciphertext. Both keys come from the 32 key bytes (the UTF-8 bytes of a raw string, or the decoded bytes of a `base64:` key) through HKDF-SHA256. Versions up to 1.1.0 wrote `base64(iv):base64(ciphertext)` with the key bytes as the AES key and no tag; `decrypt` still reads it and nothing writes it. Neither is Laravel's JSON payload: neither side reads the other's. `MagicEncrypter.encrypt` has an `iv:` parameter for tests only.

## Recipes

Encrypt and decrypt with the app key:

```dart
import 'package:magic_encryption/magic_encryption.dart';

String? open(String payload) {
  try {
    return Crypt.decrypt(payload);
  } on MagicDecryptException {
    return null; // Log it; do not tell the sender why.
  }
}

String seal(String value) => Crypt.encrypt(value);
```

Keep a token on the device only:

```dart
import 'package:magic_encryption/magic_encryption.dart';

Future<String> store(String token) => Crypt.encryptWithDeviceKey(token);

Future<String> load(String stored) => Crypt.decryptWithDeviceKey(stored);
```

Receive one message from a browser:

```dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:magic_encryption/magic_encryption.dart';

const int maxCiphertextLength = 4096; // The longest message this app expects.

String? receive(SealedBoxKeyPair keyPair, Uint8List enc, Uint8List ciphertext) {
  if (ciphertext.length > maxCiphertextLength) return null;

  try {
    final Uint8List plaintext = SealedBox.open(
      SealedBoxMessage(enc: enc, ciphertext: ciphertext),
      keyPair: keyPair,
      info: utf8.encode('example-handoff-v1'),
    );
    return utf8.decode(plaintext);
  } on MagicDecryptException {
    return null;
  } on FormatException {
    return null; // Anyone can seal bytes that are not UTF-8.
  }
}
```

## Testing

No mocking library is needed. In `setUp()` call `MagicApp.reset()` and `Magic.flush()`, then bind a cipher with `Magic.singleton('encrypter', () => MagicEncrypter('0123456789abcdef0123456789abcdef'))` for config-key mode, or `Vault.fake()` for device-key mode. `Crypt` caches the device encrypter in a static field that `Magic.flush()` does not reset, so call `await Crypt.clearDeviceKey()` in `tearDown()`. A `v2.` payload from another key always throws `MagicDecryptException`, so assert that. Pin the IV with `encrypt(value, iv: Uint8List(16))` to assert an exact payload.
