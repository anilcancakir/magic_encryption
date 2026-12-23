# Crypt

Encrypt and decrypt strings with the app key through the `Crypt` facade, and know what fails.

- [Basic Usage](#basic-usage)
- [Quick Reference](#quick-reference)
- [Failure Modes](#failure-modes)
- [What It Does Not Guarantee](#what-it-does-not-guarantee)
- [Gotchas](#gotchas)
- [Related Documentation](#related-documentation)

<a name="basic-usage"></a>
## Basic Usage

```dart
import 'package:magic_encryption/magic_encryption.dart';

void main() {
  final String secret = Crypt.encrypt('my-secret-value');

  try {
    final String value = Crypt.decrypt(secret);
    print(value); // my-secret-value
  } on MagicDecryptException catch (error) {
    print('Could not decrypt: $error');
  }
}
```

`Crypt` resolves the `encrypter` binding that `EncryptionServiceProvider` registers in `boot()`, so call it after `Magic.init`. Both methods are synchronous and take and return a `String`.

<a name="quick-reference"></a>
## Quick Reference

| Member | Returns | Meaning |
|:-------|:--------|:--------|
| `Crypt.encrypt(value)` | `String` | `v2.` and the base64 of the IV, the ciphertext and the tag. A fresh random IV per call, so the same value never produces the same payload twice. |
| `Crypt.decrypt(payload)` | `String` | The plaintext, also of a payload 1.1.0 or earlier wrote. Throws `MagicDecryptException` for a malformed payload, and for a changed `v2.` payload or a `v2.` payload from another key. |
| `MagicDecryptException` | exception | `message` holds the reason; `toString()` prints `MagicDecryptException: <message>`. |

The key is `app.key`, normally `APP_KEY` from `.env`. To encrypt with a key that lives on the device instead, see [Device Key](./device-key.md).

<a name="failure-modes"></a>
## Failure Modes

| Situation | What happens |
|:----------|:-------------|
| `Crypt.encrypt('')` | Throws `RangeError`: there is no block to pad. Guard against the empty string. |
| `app.key` missing or empty | `boot()` succeeds. The first `Crypt` call throws an `Exception` saying the app key is missing. |
| `app.key` of the wrong size | Throws an `Exception` on the first `Crypt` call, not at boot. A raw key must be 32 bytes of UTF-8 (32 characters for ASCII); a `base64:` key must decode to 32 bytes. |
| A `base64:` key that is not valid base64 | Throws an `Exception` on the first `Crypt` call. |
| A malformed payload, or a `v2.` one that was changed or is from another key | `decrypt` throws `MagicDecryptException` (`The payload is invalid.`). The text is the same for every cause and repeats nothing of the payload. |
| A payload 1.1.0 or earlier wrote (`base64(iv):base64(ciphertext)`), changed or from another key | Usually the same exception. That format has no tag, so a changed payload can open to a changed text, and a wrong key can by a rare chance return garbage text. |
| A payload this version wrote, read by 1.1.0 or earlier | The older version throws `MagicDecryptException`; rolling an app back loses what the newer build wrote. |

<a name="what-it-does-not-guarantee"></a>
## What It Does Not Guarantee

A `v2.` payload that opens was sealed under this key and is unchanged. It is not proven to be the latest value or the one that belongs in that place: an older payload put back, or one copied from another entry of your storage, opens too.

Payloads written by 1.1.0 and earlier have no tag and still open, so nothing stops someone who can write to the storage from putting one in the place of a `v2.` payload. See [Moving Off the Older Format](../guides/wire-format.md#older-format) for how to close that.

Use `Crypt` to keep a value opaque at rest on the device. Verify a token, an amount or an identity on the server that issued it.

The app key is not a secret from someone who holds your app. `APP_KEY` is loaded from the `.env` asset, so it ships inside every build, and anyone who unpacks the build can read it. Config-key mode hides a value from people without the binary. Never put a key that a server also trusts in `APP_KEY`; for a secret kept on one device, prefer [Device Key](./device-key.md).

<a name="gotchas"></a>
## Gotchas

| Mistake | Fix |
|:--------|:----|
| Calling `Crypt` before `EncryptionServiceProvider` is registered | Add it to `providers` in `lib/config/app.dart`; it is not auto-registered. |
| Calling `Crypt` before `Magic.init` completes | `await Magic.init(...)` first. |
| Encrypting an empty string | Check for `''` first; it throws `RangeError`. |
| Treating a successful decrypt as proof that a value is current | The tag covers one payload, not where or when it was stored. Verify on the server. |
| Checking the result for U+FFFD to catch a wrong key | `decrypt` refuses bytes that are not UTF-8; catch `MagicDecryptException`. |
| Showing `MagicDecryptException` to the party that sent the payload | Log it, answer with one generic error. |
| Expecting Laravel to read the payload | The format is not Laravel's; see [Wire Format](../guides/wire-format.md). |
| Sharing `APP_KEY` with a server so it can read or write payloads | The key ships inside the build, so it is not secret from anyone with the app. Exchange data through the transport. |
| Encrypting a `Map` or a `List` | `Crypt` takes a `String`; encode with `jsonEncode` first and decode after `decrypt`. |

<a name="related-documentation"></a>
## Related Documentation

- [App Key](./app-key.md): the formats `app.key` accepts and `key:generate`.
- [Device Key](./device-key.md): encrypting with a key kept in `Vault`.
- [Wire Format](../guides/wire-format.md): the payload byte by byte.
- [Testing](../guides/testing.md): testing code that calls `Crypt`.
