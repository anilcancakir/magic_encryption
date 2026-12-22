import 'dart:convert';
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

/// The HPKE base mode key derivation (RFC 9180 sections 4.1 and 5.1) for the
/// one suite the sealed box speaks: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
/// AES-128-GCM.
///
/// Internal: not exported. The intermediate values are fields so a test can
/// compare each with the RFC's vectors.
class HpkeKeySchedule {
  const HpkeKeySchedule._({
    required this.sharedSecret,
    required this.context,
    required this.secret,
    required this.key,
    required this.baseNonce,
  });

  /// [dh] is the raw Diffie-Hellman result; [enc] and [recipientPublicKey] are
  /// the serialized points it came from.
  factory HpkeKeySchedule.base({
    required Uint8List dh,
    required Uint8List enc,
    required Uint8List recipientPublicKey,
    required Uint8List info,
  }) {
    // 1. ExtractAndExpand, section 4.1, under the KEM's suite id.
    final sharedSecret = _labeledExpand(
      _kemSuiteId,
      _labeledExtract(_kemSuiteId, _empty, 'eae_prk', dh),
      'shared_secret',
      _concat([enc, recipientPublicKey]),
      32,
    );

    // 2. KeySchedule, section 5.1, under the suite id of the whole suite. Base
    //    mode has an empty psk and psk_id, and both still enter the hash.
    final context = _concat([
      const [_modeBase],
      _labeledExtract(_hpkeSuiteId, _empty, 'psk_id_hash', _empty),
      _labeledExtract(_hpkeSuiteId, _empty, 'info_hash', info),
    ]);
    final secret = _labeledExtract(
      _hpkeSuiteId,
      sharedSecret,
      'secret',
      _empty,
    );

    return HpkeKeySchedule._(
      sharedSecret: sharedSecret,
      context: context,
      secret: secret,
      key: _labeledExpand(_hpkeSuiteId, secret, 'key', context, 16),
      baseNonce: _labeledExpand(
        _hpkeSuiteId,
        secret,
        'base_nonce',
        context,
        12,
      ),
    );
  }

  static const int _modeBase = 0x00;

  /// "KEM" and the KEM id 0x0010.
  static const List<int> _kemSuiteId = [0x4b, 0x45, 0x4d, 0x00, 0x10];

  /// "HPKE", the KEM id 0x0010, the KDF id 0x0001 and the AEAD id 0x0001.
  static const List<int> _hpkeSuiteId = [
    0x48, 0x50, 0x4b, 0x45, //
    0x00, 0x10, //
    0x00, 0x01, //
    0x00, 0x01, //
  ];

  static final Uint8List _version = ascii.encode('HPKE-v1');

  static final Uint8List _empty = Uint8List(0);

  final Uint8List sharedSecret;

  /// `key_schedule_context`.
  final Uint8List context;

  final Uint8List secret;

  /// The AES-128-GCM key.
  final Uint8List key;

  /// The GCM nonce of the message with sequence number 0, which is the only
  /// message a single-shot box has.
  final Uint8List baseNonce;

  /// Seal or open the one message with AES-128-GCM and a 16 byte tag.
  ///
  /// Opening throws an [InvalidCipherTextException] before it returns when the
  /// tag does not verify. pointycastle returns a view into a longer buffer, so
  /// the result is copied out of it.
  Uint8List process(
    Uint8List input, {
    required bool forEncryption,
    required Uint8List? associatedData,
  }) {
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        forEncryption,
        AEADParameters(
          KeyParameter(key),
          tagLength * 8,
          baseNonce,
          associatedData ?? _empty,
        ),
      );

    return Uint8List.fromList(cipher.process(input));
  }

  /// The length of the GCM tag, in bytes.
  static const int tagLength = 16;

  /// LabeledExtract, section 4.
  static Uint8List _labeledExtract(
    List<int> suiteId,
    Uint8List salt,
    String label,
    Uint8List inputKeyMaterial,
  ) {
    return HKDFKeyDerivator(SHA256Digest())
        .extract(
          salt,
          _concat([_version, suiteId, ascii.encode(label), inputKeyMaterial]),
        )
        .key;
  }

  /// LabeledExpand, section 4. [length] is in bytes.
  static Uint8List _labeledExpand(
    List<int> suiteId,
    Uint8List pseudorandomKey,
    String label,
    Uint8List info,
    int length,
  ) {
    final labeledInfo = _concat([
      [length >> 8, length & 0xff],
      _version,
      suiteId,
      ascii.encode(label),
      info,
    ]);
    final output = Uint8List(length);
    HKDFKeyDerivator(SHA256Digest())
      ..init(HkdfParameters(pseudorandomKey, length, null, labeledInfo, true))
      ..deriveKey(null, 0, output, 0);

    return output;
  }

  static Uint8List _concat(List<List<int>> parts) {
    final builder = BytesBuilder(copy: false);
    parts.forEach(builder.add);

    return builder.toBytes();
  }
}
