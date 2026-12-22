import 'package:flutter_test/flutter_test.dart';
import 'package:magic_encryption/src/encryption/hpke_key_schedule.dart';
import 'package:magic_encryption/src/encryption/p256.dart';

import 'sealed_box_vectors.dart';

void main() {
  test('derives every RFC 9180 A.3.1 intermediate value', () {
    final schedule = HpkeKeySchedule.base(
      dh: P256.diffieHellman(
        P256.decodeScalar(Rfc9180A31.skRm)!,
        P256.decodePoint(Rfc9180A31.enc)!,
      ),
      enc: Rfc9180A31.enc,
      recipientPublicKey: Rfc9180A31.pkRm,
      info: Rfc9180A31.info,
    );

    expect(schedule.sharedSecret, Rfc9180A31.sharedSecret);
    expect(schedule.context, Rfc9180A31.keyScheduleContext);
    expect(schedule.secret, Rfc9180A31.secret);
    expect(schedule.key, Rfc9180A31.key);
    expect(schedule.baseNonce, Rfc9180A31.baseNonce);
  });
}
