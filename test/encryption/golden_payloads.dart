/// Committed literals of both payload formats.
///
/// [goldenLegacyCases] were recorded once from the `encrypt` 5.0.3
/// implementation of `MagicEncrypter` (AES-256-CBC, PKCS7, key = raw UTF-8
/// bytes or the decoded `base64:` bytes, payload
/// `base64(iv):base64(ciphertext)`), the format every release up to 1.1.0
/// wrote. [goldenCases] were computed with Node's `crypto` module.
///
/// Never recompute these from the code under test: the point is that a later
/// cipher backend has to read and write the exact same bytes.
library;

/// A raw 32-character `app.key`; the UTF-8 bytes are the AES key.
const String goldenRawKey = '0123456789abcdef0123456789abcdef';

/// A `base64:`-prefixed `app.key` that decodes to 32 bytes.
const String goldenBase64Key =
    r'base64://z59vPw7ern5OHe29jV0s/MycbDwL26t7SxrquopaI=';

/// One recorded encryption: [key] and [iv] in, [payload] out.
class GoldenCase {
  const GoldenCase({
    required this.name,
    required this.key,
    required this.plaintext,
    required this.iv,
    required this.payload,
  });

  final String name;

  /// An `app.key` as accepted by `MagicEncrypter.fromAppKey`.
  final String key;

  final String plaintext;

  /// The IV, base64 encoded; [payload] starts with it.
  final String iv;

  final String payload;
}

/// `v2.` payloads: AES-256-CBC and HMAC-SHA256 under keys derived with
/// HKDF-SHA256.
const List<GoldenCase> goldenCases = [
  GoldenCase(
    name: 'raw key, 1 character',
    key: goldenRawKey,
    plaintext: 'a',
    iv: r'EBceJSwzOkFIT1ZdZGtyeQ==',
    payload: r'v2.EBceJSwzOkFIT1ZdZGtyeWsXmWojYGqmKjIUUtqRsHkc9RpvvcuTEreGoVlnWGKkFPGJxfzC9THSeSPbmU7koA==',
  ),
  GoldenCase(
    name: 'raw key, 16 characters',
    key: goldenRawKey,
    plaintext: 'sixteen chars...',
    iv: r'ICcuNTxDSlFYX2ZtdHuCiQ==',
    payload: r'v2.ICcuNTxDSlFYX2ZtdHuCiWt75PCTKtZRkVpt8hWWwRWWV8sw83jX/Dy30AAAUPWPCliuDCe60eWJ2nPnS7LvruqZmkRVVspvkuYpDAQSamw=',
  ),
  GoldenCase(
    name: 'raw key, multibyte UTF-8',
    key: goldenRawKey,
    plaintext: 'héllo wörld ✓ 日本語 🚀',
    iv: r'MDc+RUxTWmFob3Z9hIuSmQ==',
    payload: r'v2.MDc+RUxTWmFob3Z9hIuSmUyJeE7Mot8sBSCnTbRKR+ykZrVoKAyI0E/rRF7EO5nBYc4if5U5gZ0orKInwEIv/NYUBxpsokHpdjpqAFm7/NTBFwbNCRvdpmEdIqnVwFZT',
  ),
  GoldenCase(
    name: 'base64 key, 1 character',
    key: goldenBase64Key,
    plaintext: 'a',
    iv: r'QEdOVVxjanF4f4aNlJuiqQ==',
    payload: r'v2.QEdOVVxjanF4f4aNlJuiqdALdJ/xm0bWWrVgzrRt4+cr3UmJO7w6xW8OPlLMM4NSg0yPx4BrXkRkGpPmnTi6DA==',
  ),
  GoldenCase(
    name: 'base64 key, 16 characters',
    key: goldenBase64Key,
    plaintext: 'sixteen chars...',
    iv: r'UFdeZWxzeoGIj5adpKuyuQ==',
    payload: r'v2.UFdeZWxzeoGIj5adpKuyucwTmi2TNyvHBC8R0NyWUNr5GNCpYVmVVR3KRCTYyDh1HQvpiznaIjmLkB0c9+DASad1QM6rZ22wDIBR2WVkE34=',
  ),
  GoldenCase(
    name: 'base64 key, multibyte UTF-8',
    key: goldenBase64Key,
    plaintext: 'héllo wörld ✓ 日本語 🚀',
    iv: r'YGdudXyDipGYn6attLvCyQ==',
    payload: r'v2.YGdudXyDipGYn6attLvCyXusQsi6RQZzfAzLF3V/N2lHpq/HXrJmZSov3X+RZE7UGlsrtHbH3z6Av+JXMvC28kNX43BxRofHA/MhRzwGbztvSjkzFw9AG2LYK5Xt7e8B',
  ),
];

/// A device key and what `Crypt.encryptWithDeviceKey` of the released 1.1.0
/// wrote under it.
const String releasedDeviceKey = 'Qm7ZtR2xVb9LkD4sWn8HcJ5yPf3GaE6u';
const String releasedDevicePlaintext =
    'https://example.com/list?token=çok-gizli';
const String releasedDevicePayload =
    r'Jm1B8O/ly41rCAVMoXGoWw==:ifX9KqcoMv+XzeCH5hiJlt1Qo1eRvQ6Cgh4w5lR0DygfSjfcrsb4/Qaj4YLEkIoF';

/// Written by 1.1.0 under another key, and unpadding cleanly under
/// [goldenRawKey]: 1.1.0 answered garbage for both instead of throwing.
const List<String> legacyWrongKeyPayloads = [
  r'67VIgvNZ7xBXtXL1NftvQA==:8RqCg3SQqF3PDV+X9LtXIA==',
  r'DD1W5GiKG81VG+H4j8na2A==:XN3esFx40hFcQChfbGmtmQ==',
];

const List<GoldenCase> goldenLegacyCases = [
  GoldenCase(
    name: 'raw key, 1 character',
    key: goldenRawKey,
    plaintext: 'a',
    iv: r'AQgPFh0kKzI5QEdOVVxjag==',
    payload: r'AQgPFh0kKzI5QEdOVVxjag==:wBp/ghEEEPv2m/vKG0bGOw==',
  ),
  GoldenCase(
    name: 'raw key, 15 characters',
    key: goldenRawKey,
    plaintext: 'fifteen chars..',
    iv: r'ERgfJi00O0JJUFdeZWxzeg==',
    payload: r'ERgfJi00O0JJUFdeZWxzeg==:eW5QfYegRk45ue8oZb/G6w==',
  ),
  GoldenCase(
    name: 'raw key, 16 characters (full block, padding block added)',
    key: goldenRawKey,
    plaintext: 'sixteen chars...',
    iv: r'ISgvNj1ES1JZYGdudXyDig==',
    payload: r'ISgvNj1ES1JZYGdudXyDig==:dkMfyg5yLl3p9k3S3w+Xw7pujkbBUuwS7IIYJZ2DcqE=',
  ),
  GoldenCase(
    name: 'raw key, 17 characters',
    key: goldenRawKey,
    plaintext: 'seventeen chars..',
    iv: r'MTg/Rk1UW2JpcHd+hYyTmg==',
    payload: r'MTg/Rk1UW2JpcHd+hYyTmg==:PO1djEZBcVWvRUUkt2+QnGupAJkpqnDMA4cEszn6Uto=',
  ),
  GoldenCase(
    name: 'raw key, multibyte UTF-8',
    key: goldenRawKey,
    plaintext: 'héllo wörld ✓ 日本語 🚀',
    iv: r'QUhPVl1ka3J5gIeOlZyjqg==',
    payload: r'QUhPVl1ka3J5gIeOlZyjqg==:Mm2zq5jrb5WaXVEh+tk60+SqKKVHgumVsHIHkCWksVEjtVT9tsxeXssvEC2J+CZm',
  ),
  GoldenCase(
    name: 'base64 key, 1 character',
    key: goldenBase64Key,
    plaintext: 'a',
    iv: r'UVhfZm10e4KJkJeepayzug==',
    payload: r'UVhfZm10e4KJkJeepayzug==:K3YCXGSHk6WNEbnRTIbD7A==',
  ),
  GoldenCase(
    name: 'base64 key, 15 characters',
    key: goldenBase64Key,
    plaintext: 'fifteen chars..',
    iv: r'YWhvdn2Ei5KZoKeutbzDyg==',
    payload: r'YWhvdn2Ei5KZoKeutbzDyg==:eyiWwv2GRLOjrb9821LLWw==',
  ),
  GoldenCase(
    name: 'base64 key, 16 characters (full block, padding block added)',
    key: goldenBase64Key,
    plaintext: 'sixteen chars...',
    iv: r'cXh/ho2Um6KpsLe+xczT2g==',
    payload: r'cXh/ho2Um6KpsLe+xczT2g==:cuKKY1rwmApkn5bGQ3Mus7gy4QkrcGFqTu+zHaM65nQ=',
  ),
  GoldenCase(
    name: 'base64 key, 17 characters',
    key: goldenBase64Key,
    plaintext: 'seventeen chars..',
    iv: r'gYiPlp2kq7K5wMfO1dzj6g==',
    payload: r'gYiPlp2kq7K5wMfO1dzj6g==:x8/xKRWHCD7NtXaWF6YW0M9oxMxLkfGqZsa4aESKb5k=',
  ),
  GoldenCase(
    name: 'base64 key, multibyte UTF-8',
    key: goldenBase64Key,
    plaintext: 'héllo wörld ✓ 日本語 🚀',
    iv: r'kZifpq20u8LJ0Nfe5ezz+g==',
    payload: r'kZifpq20u8LJ0Nfe5ezz+g==:IutQwEU3KrAVsfwf6ndGPxMbCIGhYDsDduNF8yEoeCC2VXRHxnvPvObhAjGzRzyY',
  ),
];

/// Payloads that must be refused under [goldenRawKey].
const String malformedEmptyPayload = '';
const String malformedEmptyCiphertext = r'AQIDBAUGBwgJCgsMDQ4PEA==:';
const String malformedShortCiphertext =
    r'AQIDBAUGBwgJCgsMDQ4PEA==:AAECAwQFBgcICQoLDA0O';
const String malformedShortIv = r'AQIDBAUGBwg=:K2+nIdtKijBvl/7W3enH1g==';
const String malformedBadPadding =
    r'AQIDBAUGBwgJCgsMDQ4PEA==:AA0aJzRBTltodYKPnKm2ww==';
const String malformedBadBase64 = r'AQIDBAUGBwgJCgsMDQ4PEA==:***not-base64***';
const String malformedThreeParts =
    r'AQIDBAUGBwgJCgsMDQ4PEA==:K2+nIdtKijBvl/7W3enH1g==:AAAA';
