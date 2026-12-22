import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'hpke_key_schedule.dart';
import 'p256.dart';

/// HPKE's single-shot seal with the sender's one-time key given.
///
/// Internal: not exported. The RFC's vectors need the parameter, and an app
/// must not have it: two messages sealed with one [ephemeralScalar] share the
/// GCM key and nonce, which gives away both and lets anyone forge a third.
({Uint8List enc, Uint8List ciphertext}) hpkeSeal(
  Uint8List plaintext, {
  required BigInt ephemeralScalar,
  required ECPoint recipient,
  required Uint8List info,
  required Uint8List? associatedData,
}) {
  final enc = P256.encodePoint(P256.publicPoint(ephemeralScalar));
  final schedule = HpkeKeySchedule.base(
    dh: P256.diffieHellman(ephemeralScalar, recipient),
    enc: enc,
    recipientPublicKey: P256.encodePoint(recipient),
    info: info,
  );

  return (
    enc: enc,
    ciphertext: schedule.process(
      plaintext,
      forEncryption: true,
      associatedData: associatedData,
    ),
  );
}
