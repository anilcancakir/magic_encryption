# Wire Format

The exact bytes `Crypt` and `MagicEncrypter` write, the older format they still read, what neither guarantees and how they differ from Laravel's `Crypt`.

- [Quick Reference](#quick-reference)
- [Reading a Payload](#reading-a-payload)
- [Moving Off the Older Format](#older-format)
- [What the Tag Does Not Cover](#not-covered)
- [Not Laravel](#not-laravel)
- [Gotchas](#gotchas)
- [Related Documentation](#related-documentation)

<a name="quick-reference"></a>
## Quick Reference

| Part | Value |
|:-----|:------|
| Payload | `v2.` followed by `base64(iv + ciphertext + tag)`, standard base64 with padding |
| Key | 32 bytes: the UTF-8 bytes of a raw string (32 characters for ASCII), or the decoded bytes of a `base64:` key |
| Derived keys | HKDF-SHA256 of the key, no salt, info `magic_encryption v2 AES-256-CBC HMAC-SHA256`, 64 bytes: 32 for AES, then 32 for the tag |
| IV | 16 random bytes per call from a secure random source |
| Plaintext | The string, UTF-8 encoded |
| Ciphertext | AES-256 in CBC mode with PKCS7 padding |
| Tag | HMAC-SHA256, all 32 bytes, over the ASCII bytes `v2.`, the IV and the ciphertext |

Versions up to 1.1.0 wrote `base64(iv):base64(ciphertext)`: the same cipher with the key itself as the AES key, one colon and no tag. `decrypt` still reads it and nothing writes it any more. Both formats are fixed, because changing any part of one orphans every stored value.

<a name="reading-a-payload"></a>
## Reading a Payload

`MagicEncrypter` is the cipher behind both modes. Build one directly when you hold a key that is not `app.key`:

```dart
import 'package:magic_encryption/magic_encryption.dart';

void main() {
  final MagicEncrypter encrypter = MagicEncrypter('0123456789abcdef0123456789abcdef');

  final String payload = encrypter.encrypt('hello');

  print(payload.startsWith('v2.')); // true
  print(encrypter.decrypt(payload)); // hello
}
```

`MagicEncrypter(String key)` throws an `Exception` unless the key is 32 bytes of UTF-8 (32 characters for ASCII). `MagicEncrypter.fromAppKey(String)` also accepts a `base64:` key and throws unless it decodes to 32 bytes.

`decrypt` checks the tag of a `v2.` payload before it decrypts anything. A wrong key and any changed character throw `MagicDecryptException`. The prefix decides the format, and `.` is in no base64 alphabet, so a damaged `v2.` payload is refused instead of being read as the older one.

<a name="older-format"></a>
## Moving Off the Older Format

A payload without the prefix carries nothing to verify:

- A wrong key usually fails on the padding or on bytes that are not UTF-8, which both throw. By a rare chance neither does, and garbage text comes back.
- CBC is malleable. Someone who can modify a stored payload can flip bits in the IV and flip the same bits in the first plaintext block, predictably, and decryption still succeeds.
- A decryption failure is observable. A caller that reports it back to whoever supplied the payload builds a padding oracle.

As long as the older format is read, it is also a way round the tag. Someone who can write to the storage can put an older payload, one they kept or one they made up, in the place of a `v2.` one, and `decrypt` cannot tell that from a value that was never written again. Encrypt each value again when you read it, and refuse a value without the prefix once none is left:

```dart
import 'package:magic_encryption/magic_encryption.dart';

/// The payload to store from now on, for a value under the device key.
Future<String> upgradeWithDeviceKey(String stored) async {
  if (stored.startsWith('v2.')) return stored;

  return Crypt.encryptWithDeviceKey(await Crypt.decryptWithDeviceKey(stored));
}

/// The same for a value under the app key.
String upgrade(String stored) {
  if (stored.startsWith('v2.')) return stored;

  return Crypt.encrypt(Crypt.decrypt(stored));
}
```

Use the one whose key wrote the value: an older payload read with the other key usually throws, but by the same rare chance it gives garbage, which would then replace the value.

An upgraded value is only as trustworthy as the older payload was, because the tag covers whatever that payload opened to: fetch or enter a value whose integrity matters again instead of upgrading it.

The other direction does not work: 1.1.0 and earlier throw `MagicDecryptException` for a `v2.` payload, so rolling an app back loses what the newer build wrote.

<a name="not-covered"></a>
## What the Tag Does Not Cover

The tag proves that a payload was sealed under this key and is unchanged. It names no place and no time: a payload copied over another one, or an earlier one put back, opens. Whoever holds the key can seal a value of their own, and `APP_KEY` ships inside the build. Verify anything whose integrity matters beyond the device on the server that issued it.

<a name="not-laravel"></a>
## Not Laravel

Laravel's `Crypt` writes base64 of a JSON object holding the IV, the value and an HMAC. This package writes one base64 string after `v2.`, under keys it derives. The two cannot read each other's output, so do not send a Magic payload to a Laravel `Crypt::decrypt` or the other way round. Exchange data with a server through the transport, not through this cipher.

<a name="gotchas"></a>
## Gotchas

| Mistake | Fix |
|:--------|:----|
| Passing a `Crypt` payload to Laravel's decrypter | It will not parse; the formats differ. |
| Relying on a failed decrypt to catch tampering while older payloads are still read | Encrypt them again, then refuse a value without the `v2.` prefix. |
| Splitting a payload on `:` | Only the older format has a colon. Treat a payload as opaque, apart from its prefix. |
| Pinning the IV in production | `MagicEncrypter.encrypt` has an `iv:` parameter for tests only; a reused IV leaks equality of plaintext prefixes. |
| Building a `MagicEncrypter` from a key that is not 32 bytes of UTF-8 (32 characters for ASCII) | It throws; use `MagicEncrypter.fromAppKey` for a `base64:` key. |

<a name="related-documentation"></a>
## Related Documentation

- [Crypt](../basics/crypt.md): the facade and its failure modes.
- [App Key](../basics/app-key.md): producing and formatting the key.
- [Testing](./testing.md): pinning an IV to assert an exact payload.
