# Sealed Box

Create a key pair in memory, hand out its public key, and open a message that another device or a browser sealed for it with HPKE (RFC 9180).

- [Basic Usage](#basic-usage)
- [Quick Reference](#quick-reference)
- [The Suite](#the-suite)
- [Failure Modes](#failure-modes)
- [What It Does Not Guarantee](#what-it-does-not-guarantee)
- [Gotchas](#gotchas)
- [Related Documentation](#related-documentation)

<a name="basic-usage"></a>
## Basic Usage

```dart
import 'dart:convert';
import 'dart:typed_data';

import 'package:magic_encryption/magic_encryption.dart';

void main() {
  // The recipient: keep the pair in memory, hand out the public key.
  final SealedBoxKeyPair keyPair = SealedBoxKeyPair.generate();
  final Uint8List publicKey = keyPair.publicKey;

  // Both sides agree on these bytes. Neither is secret.
  final Uint8List info = utf8.encode('example-handoff-v1');
  final Uint8List associatedData = utf8.encode('request-42');

  // The sender: only the public key is needed.
  final SealedBoxMessage message = SealedBox.seal(
    utf8.encode('hello'),
    publicKey: publicKey,
    info: info,
    associatedData: associatedData,
  );

  // The recipient again.
  try {
    final Uint8List plaintext = SealedBox.open(
      message,
      keyPair: keyPair,
      info: info,
      associatedData: associatedData,
    );
    print(utf8.decode(plaintext)); // hello
  } on MagicDecryptException {
    print('Refused.');
  }
}
```

Everything is synchronous and takes and returns `Uint8List`. There is no provider to register, no `app.key` and no `Vault`. How `enc` and `ciphertext` travel (JSON, base64url, field names) is up to the app; build the received message with `SealedBoxMessage(enc: ..., ciphertext: ...)`.

<a name="quick-reference"></a>
## Quick Reference

| Member | Returns | Meaning |
|:-------|:--------|:--------|
| `SealedBoxKeyPair.generate()` | `SealedBoxKeyPair` | A new P-256 key pair from the platform's secure random source. It lives in memory only. |
| `keyPair.publicKey` | `Uint8List` | The 65 byte uncompressed point, WebCrypto's `raw` format. A copy on every read. |
| `SealedBox.seal(plaintext, publicKey:, info:, associatedData:)` | `SealedBoxMessage` | The message sealed with a fresh one-time key, so one text never seals to the same bytes twice. |
| `SealedBox.open(message, keyPair:, info:, associatedData:)` | `Uint8List` | The plaintext. Throws `MagicDecryptException` when the message does not open. |
| `SealedBoxMessage` | | `enc`, the sender's 65 byte one-time public key, and `ciphertext`, which is the plaintext's length plus a 16 byte tag. |

`info` is required and names the protocol and its version. `associatedData` is optional, defaults to empty, and names what this one message belongs to. The message opens only with the exact bytes of both; neither is sent with it.

<a name="the-suite"></a>
## The Suite

HPKE base mode, single-shot (one message, sequence number 0), with one fixed suite:

| Part | Algorithm | Id |
|:-----|:----------|:---|
| KEM | DHKEM(P-256, HKDF-SHA256) | `0x0010` |
| KDF | HKDF-SHA256 | `0x0001` |
| AEAD | AES-128-GCM | `0x0001` |

A browser can be the other side: P-256 ECDH, HMAC-SHA256 and AES-GCM are all in WebCrypto, and any RFC 9180 library that speaks this suite interoperates. There is no other suite, no PSK or auth mode and no secret export.

<a name="failure-modes"></a>
## Failure Modes

| Situation | What happens |
|:----------|:-------------|
| `enc` is not a valid point: a wrong length, a compressed point, off the curve, infinity | `open` throws `MagicDecryptException` before the private key is used. |
| `ciphertext` is shorter than 16 bytes, cut or changed | `open` throws `MagicDecryptException`. |
| Another key pair, `info` or `associatedData` | `open` throws `MagicDecryptException`. |
| `seal` with a `publicKey` that is not a valid point | Throws `ArgumentError`. |
| An empty plaintext | Valid: the ciphertext is the 16 byte tag alone. |

`open` uses one message text for every refusal, so it never says which check failed, and it returns no plaintext unless the tag verified.

<a name="what-it-does-not-guarantee"></a>
## What It Does Not Guarantee

- It names no sender. Base mode proves the bytes were not changed after they were sealed, not who sealed them: whoever knows the public key can seal a message that opens. Confirm the sender another way before you act on the content, for example by asking the user.
- It does not stop a replay. The same message opens every time. Use a key pair for one exchange, or put an identifier into `associatedData` and accept it once.
- It has no forward secrecy towards the recipient. Whoever obtains the private key can open every message sealed to it, so drop the pair when the exchange ends.
- It does not hide the length of the plaintext.
- It is not constant time. The curve arithmetic runs on `BigInt`, so its duration depends on the private key. Do not use one long-lived key pair to answer requests whose timing an attacker can measure.

It changes nothing about `Crypt`: those payloads keep their format and stay unauthenticated. See [Wire Format](../guides/wire-format.md).

<a name="gotchas"></a>
## Gotchas

| Mistake | Fix |
|:--------|:----|
| Taking a message that opened as proof of who sent it | Anyone with the public key can seal one. Verify the sender separately. |
| Parsing the plaintext without a guard | It is untrusted input. Catch the `FormatException` of `utf8.decode` and `jsonDecode`, and validate the fields. |
| Trusting a public key that arrived over a channel an attacker can change | The sender seals to whatever key it is given. Hand it over directly, for example in a QR code. |
| Trying to store the key pair | The private key has no getter. Generate a pair per exchange, and use [Device Key](./device-key.md) for data at rest. Dropping the pair does not wipe the key from memory. |
| Different `info` or `associatedData` bytes on the two sides | Build both from the same constants and encode with `utf8.encode`. |
| Sending the public key as SPKI, PEM or JWK | It is the 65 byte uncompressed point; WebCrypto exports and imports it as `raw`. |
| Splitting the tag off the ciphertext | WebCrypto and `SealedBox` both keep the 16 byte tag at the end of the ciphertext. |
| Opening a message of any length | Anyone who can reach you can send one, and all of it is processed before the tag can fail. Refuse a `ciphertext` longer than your app expects before you call `open`: a megabyte blocks the calling isolate for about half a second on a laptop, longer on a phone or a TV. |
| Sealing a large file | The work runs on the calling isolate in pure Dart. Keep messages small. |

<a name="related-documentation"></a>
## Related Documentation

- [Crypt](./crypt.md): encrypting a string for this app itself.
- [Device Key](./device-key.md): encrypting with a key kept in `Vault`.
- [Wire Format](../guides/wire-format.md): the `Crypt` payload, which this is not.
