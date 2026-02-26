import 'dart:typed_data';

// Ed25519 prime: p = 2^255 - 19
final BigInt _p = (BigInt.one << 255) - BigInt.from(19);

// d = -121665/121666 mod p (computed once at startup)
final BigInt _d = (() {
  final inv = BigInt.from(121666).modPow(_p - BigInt.two, _p);
  return (_p - BigInt.from(121665)) * inv % _p;
})();

/// Returns true if [bytes] (32 bytes, little-endian) is a valid compressed
/// Edwards25519 curve point — i.e., some Ed25519 private key could produce it.
///
/// Falcon addresses must NOT be on the curve to prevent classical-key collisions.
bool isOnEdwardsCurve(Uint8List bytes) {
  if (bytes.length != 32) return false;

  final b = Uint8List.fromList(bytes);
  b[31] &= 0x7f; // clear sign bit to get y

  // Parse y as little-endian unsigned integer
  var y = BigInt.zero;
  for (int i = 31; i >= 0; i--) {
    y = (y << 8) | BigInt.from(b[i]);
  }
  if (y >= _p) return false;

  final y2 = y * y % _p;
  final u = (y2 - BigInt.one + _p) % _p; // y² - 1
  final v = (_d * y2 % _p + BigInt.one) % _p; // d·y² + 1

  // x² = u/v mod p  (via Fermat's little theorem)
  final x2 = u * v.modPow(_p - BigInt.two, _p) % _p;

  if (x2 == BigInt.zero) return true; // x=0 is valid (e.g. identity-related)

  // Candidate x = x2^{(p+3)/8} mod p  (valid because p ≡ 5 mod 8)
  var x = x2.modPow((_p + BigInt.from(3)) ~/ BigInt.from(8), _p);

  if (x * x % _p == x2) return true;

  // Try x ← x · sqrt(−1) = x · 2^{(p−1)/4} mod p
  final sqrtM1 = BigInt.two.modPow((_p - BigInt.one) ~/ BigInt.from(4), _p);
  x = x * sqrtM1 % _p;

  return x * x % _p == x2;
}
