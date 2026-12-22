/// Committed literals for the sealed box: the RFC 9180 test vectors and
/// messages sealed by WebCrypto.
///
/// Never recompute these from the code under test: they are what proves that
/// another implementation agrees with it.
library;

import 'dart:convert';
import 'dart:typed_data';

Uint8List unhex(String hex) {
  return Uint8List.fromList([
    for (var i = 0; i < hex.length; i += 2)
      int.parse(hex.substring(i, i + 2), radix: 16),
  ]);
}

/// RFC 9180 appendix A.3.1 (base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
/// AES-128-GCM) and, from `pt` on, A.3.1.1 for sequence number 0.
abstract final class Rfc9180A31 {
  static final Uint8List info = unhex(
    '4f6465206f6e2061204772656369616e2055726e',
  );
  static final Uint8List pkEm = unhex(
    '04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac9'
    '8536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4',
  );
  static final Uint8List skEm = unhex(
    '4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb',
  );
  static final Uint8List pkRm = unhex(
    '04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a82'
    '6a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0',
  );
  static final Uint8List skRm = unhex(
    'f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2',
  );
  static final Uint8List enc = pkEm;
  static final Uint8List sharedSecret = unhex(
    'c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8',
  );
  static final Uint8List keyScheduleContext = unhex(
    '00b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ceefc1e088c82e69805007'
    '98e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed11d493ae1c1d9ac85',
  );
  static final Uint8List secret = unhex(
    '2eb7b6bf138f6b5aff857414a058a3f1750054a9ba1f72c2cf0684a6f20b10e1',
  );
  static final Uint8List key = unhex('868c066ef58aae6dc589b6cfdd18f97e');
  static final Uint8List baseNonce = unhex('4e0bc5018beba4bf004cca59');

  static final Uint8List pt = unhex(
    '4265617574792069732074727574682c20747275746820626561757479',
  );
  static final Uint8List aad = unhex('436f756e742d30');
  static final Uint8List ct = unhex(
    '5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f'
    '9076ac232e3ab2523f39513434',
  );
}

/// One message sealed by Node's WebCrypto (`crypto.subtle`: ECDH, HMAC and
/// AES-GCM) for [recipientPrivateKey].
class WebCryptoMessage {
  const WebCryptoMessage({
    required this.name,
    required this.recipientPrivateKey,
    required this.enc,
    required this.ciphertext,
    required this.dh,
  });

  final String name;
  final String recipientPrivateKey;
  final String enc;
  final String ciphertext;

  /// What `deriveBits` returned for the two keys.
  final String dh;
}

final Uint8List webCryptoInfo = utf8.encode('example-handoff-v1');
final Uint8List webCryptoAssociatedData = utf8.encode(
  '3f0c1b52-7f7e-4f0e-9d0a-6a1f0f5b7c21|note|text',
);
const String webCryptoPlaintext =
    '{"title":"Sample note","body":"caf\u00e9 at noon"}';

/// One ordinary message, then one per place where a big-endian integer starts
/// with a zero byte, which a naive integer encoding drops.
const List<WebCryptoMessage> webCryptoMessages = [
  WebCryptoMessage(
    name: 'random keys',
    recipientPrivateKey:
        'b0a41a83d010ef2052bb0ab5ffb8bfab61a13ebb525d8371294f90a052a34e6b',
    enc:
        '044e1ad5094dad0c5f050f94cc6e76ddcfaed7c5b14647a9347de14597df81d990'
        'fc8cb2a091581f3dd957bdfe19a57a1ef2be60421fab61c68abd907e5129ac19',
    ciphertext:
        '3b365fe784b664a5c5689c0b8ab16f698092f99654b878362ff0742d3f87d001'
        '61b046af92e702c3bf4e7d31fb0bd7d0cbb6c0034a45c91b26fcb93cba1b',
    dh: 'aa1ed8040e512547ef0125916a92cc72f9dabe3701c5335ce23afe8f0acb2130',
  ),
  WebCryptoMessage(
    name: 'a DH result with a leading zero byte',
    recipientPrivateKey:
        'eaea19b69142075e41c58d826770e7a834146bbad03da308516e89e91c88f466',
    enc:
        '049294b3dbafb9bba4ab6a054846483d77349e647adb59c5c837804e1cd47d2815'
        '07c9cdf6fc2b201678f8c862e61709bda89f8fe6c827211639a60c06ede11fc5',
    ciphertext:
        'c4eb456a397437e1fe6b442c053703a2a7e686c52e79a79510e64c1067f9d093'
        '87b237df78e23c97d676e7650f85dad4065ce0022f34d50904ee664c2ec6',
    dh: '00c4ea627aeffa9ed52ebbfc9a0f8fa5ef01bf1c51fd2cc1d2b1aefe1e875b73',
  ),
  WebCryptoMessage(
    name: 'an ephemeral x coordinate with a leading zero byte',
    recipientPrivateKey:
        'eaea19b69142075e41c58d826770e7a834146bbad03da308516e89e91c88f466',
    enc:
        '0400c2ad692d503d0cb23d83a02997ffd2adedb932a3d7aa11525bd127a69e20b9'
        '0d161445f11ef3c7e331f7daba4b8cd5a7b2df5b67072b00983edc541d9addc2',
    ciphertext:
        '992109375dd7da64c5399e4e823c0cdd18df75a39660ffee9705da72297e7ce9'
        'eab011e78ec2dbf1ce4a1d252fccfe4095d953e92256da41816eb8d401c0',
    dh: 'ab8e0b26e5b607a384e91f6a12f3a8961925854d6ac687c38a9ff79ab3ecc93b',
  ),
  WebCryptoMessage(
    name: 'an ephemeral y coordinate with a leading zero byte',
    recipientPrivateKey:
        'eaea19b69142075e41c58d826770e7a834146bbad03da308516e89e91c88f466',
    enc:
        '0446dd0f22c1235030a5cd42abcfbacb1f862f3355f239ce2c23fdb0922f7af97d'
        '006d9b02b42d1c0f519ef84eb2743c2c59049c75d023e2346675d43264a47687',
    ciphertext:
        'a84af8083bbb6355b946fd7b8330d1a954ca85ea188a55971d432e06debf47a1'
        '9548a91f7cdbde8ddac425a559cd82417de0437502dda40d5c8b21c39140',
    dh: '240803e3f498eab3974e484859d424dd1c74cbb3375af0f2f1e871e9f4ae6714',
  ),
  WebCryptoMessage(
    name: 'a recipient scalar with leading zero bytes',
    recipientPrivateKey:
        '00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e',
    enc:
        '04aebe950f2c7be23e010a2fb65787933943c25196ee33ad40d8bb8cfa2f6ead61'
        '2762c8006a46ddddf5077fc859d2c3bbd27658ad5882792ce93190fff87e7f24',
    ciphertext:
        'c2e9d3aa0098353547b4de33c6ea97008c043a5efbe10d6ebb0132ccaca91f54'
        '49d25d65ed926ac4b6fd1ff768dcd0bf65fd431f3c97fa94a8a43e6fb5fc',
    dh: '4919c174751e564a67ab31ee6ee5c2f36b736163687374dc275aa501530928ad',
  ),
];

/// Byte strings that are not the uncompressed encoding of a P-256 point.
final Map<String, Uint8List> invalidPoints = {
  'an empty value': Uint8List(0),
  'one byte short': Uint8List.sublistView(Rfc9180A31.pkEm, 0, 64),
  'one byte long': Uint8List.fromList([...Rfc9180A31.pkEm, 0]),
  'the infinity encoding': Uint8List(1),
  'all zero bytes': Uint8List(65),
  'a compressed point': Uint8List.fromList([
    0x02,
    ...Rfc9180A31.pkEm.sublist(1, 33),
  ]),
  'a hybrid point': Uint8List.fromList([0x06, ...Rfc9180A31.pkEm.sublist(1)]),
  // The curve point whose x is 5, written as 5 plus the field prime: a decoder
  // that reduces instead of refusing accepts it.
  'an x coordinate above the field prime': unhex(
    '04ffffffff00000001000000000000000000000001000000000000000000000004'
    '459243b9aa581806fe913bce99817ade11ca503c64d9a3c533415c083248fbcc',
  ),
  'a y coordinate equal to the field prime': unhex(
    '040000000000000000000000000000000000000000000000000000000000000005'
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
  ),
  'a point next to the curve': Uint8List.fromList(Rfc9180A31.pkEm)
    ..[64] ^= 0x01,
  'a point of order two on another curve': Uint8List(65)..[0] = 0x04,
};
