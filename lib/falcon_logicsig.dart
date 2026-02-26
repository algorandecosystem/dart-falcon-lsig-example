import 'dart:convert';
import 'dart:typed_data';

import 'package:algorand_dart/algorand_dart.dart';
import 'package:crypto/crypto.dart';

import 'edwards25519.dart';

/// Size of a Falcon-1024 public key in bytes.
const int falconPkSize = 1793;

/// Number of dummy transactions required to cover the LogicSig size.
/// Falcon lsig ≈ 1805 (program) + ~1280 (sig arg) ≈ 3085 bytes.
/// Each tx in a group covers 1000 bytes → need 3 extras (4 × 1000 = 4000 ≥ 3085).
const int dummyTxCount = 3;

// dummyLsig: pragma v3 · txn RekeyTo · global ZeroAddress · ==
// Always approves as long as the tx doesn't rekey — used as filler.
final Uint8List _dummyProgram =
    Uint8List.fromList([0x03, 0x31, 0x20, 0x32, 0x03, 0x12]);

/// Derives the Algorand address for a Falcon-1024 public key.
///
/// Builds the LogicSig program with increasing counter values until the
/// resulting address is NOT a valid Ed25519 curve point.
String deriveFalconAddress(Uint8List publicKey) {
  assert(publicKey.length == falconPkSize,
      'Falcon-1024 public key must be $falconPkSize bytes');
  for (int counter = 0; counter < 256; counter++) {
    final addr = _programToAddress(_buildProgram(publicKey, counter));
    if (!isOnEdwardsCurve(Address.fromAlgorandAddress(addr).publicKey)) {
      return addr;
    }
  }
  throw StateError('Could not derive off-curve Falcon address in 256 tries');
}

/// Builds the AVM v12 LogicSig program for [publicKey] with [counter].
///
/// Layout (total 1805 bytes):
///   0x0c              — #pragma version 12
///   0x26 0x01 0x01 XX — bytecblock [XX]  (XX = counter)
///   0x31 0x17         — txn TxID
///   0x2d              — arg 0
///   0x80 0x81 0x0e    — pushbytes 1793
///   <1793 bytes>      — Falcon-1024 public key
///   0x85              — falcon_verify
Uint8List buildFalconProgram(Uint8List publicKey, int counter) {
  assert(publicKey.length == falconPkSize);
  return _buildProgram(publicKey, counter);
}

/// Finds the counter that produces the off-curve address for [publicKey].
int findFalconCounter(Uint8List publicKey) {
  for (int counter = 0; counter < 256; counter++) {
    final addr = _programToAddress(_buildProgram(publicKey, counter));
    if (!isOnEdwardsCurve(Address.fromAlgorandAddress(addr).publicKey)) {
      return counter;
    }
  }
  throw StateError('Could not find off-curve counter');
}

/// The Algorand address for the dummy LogicSig (self-payment filler).
String get dummyLsigAddress => _programToAddress(_dummyProgram);

// ── Signed-transaction msgpack encoding ──────────────────────────────────────

/// Encodes a Falcon-signed transaction as msgpack bytes ready for submission.
Uint8List encodeFalconSignedTx(
  Uint8List program,
  Uint8List falconSig,
  RawTransaction rawTx,
) {
  return Encoder.encodeMessagePack({
    'lsig': <String, dynamic>{
      'l': program,
      'arg': <Uint8List>[falconSig],
    },
    'txn': rawTx.toMessagePack(),
  });
}

/// Encodes a dummy-LogicSig-signed transaction as msgpack bytes.
Uint8List encodeDummySignedTx(RawTransaction rawTx) {
  return Encoder.encodeMessagePack({
    'lsig': <String, dynamic>{'l': _dummyProgram},
    'txn': rawTx.toMessagePack(),
  });
}

// ── Internal helpers ─────────────────────────────────────────────────────────

Uint8List _buildProgram(Uint8List publicKey, int counter) {
  return Uint8List.fromList([
    0x0c, // version 12
    0x26, 0x01, 0x01, counter & 0xff, // bytecblock [counter]
    0x31, 0x17, // txn TxID
    0x2d, // arg 0
    0x80, 0x81, 0x0e, // pushbytes 1793
    ...publicKey, // 1793-byte Falcon-1024 public key
    0x85, // falcon_verify
  ]);
}

String _programToAddress(Uint8List program) {
  final combined =
      Uint8List.fromList([...utf8.encode('Program'), ...program]);
  final digest = sha512256.convert(combined).bytes;
  return Address(publicKey: Uint8List.fromList(digest)).encodedAddress;
}
