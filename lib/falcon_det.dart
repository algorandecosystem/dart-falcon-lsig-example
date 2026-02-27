/// Dart FFI bindings for the Algorand deterministic Falcon-1024 library
/// (github.com/algorand/falcon).
///
/// Uses FALCON_DET1024, which produces signatures with header byte 0xBA
/// (= 0x3A | 0x80) — the format required by the AVM `falcon_verify` opcode.
/// Standard liboqs Falcon-1024 produces header 0x3A and is rejected by AVM.
library;

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

// ── Size constants (mirror deterministic.h) ───────────────────────────────────

/// FALCON_DET1024_PUBKEY_SIZE = FALCON_PUBKEY_SIZE(10) = 1793 bytes.
const int falconDetPkSize = 1793;

/// FALCON_DET1024_PRIVKEY_SIZE = FALCON_PRIVKEY_SIZE(10) = 2305 bytes.
const int falconDetSkSize = 2305;

/// FALCON_DET1024_SIG_COMPRESSED_MAXSIZE = FALCON_SIG_COMPRESSED_MAXSIZE(10) - 40 + 1.
/// (1462 - 40 + 1 = 1423 bytes maximum for a compressed det1024 signature.)
const int falconDetSigMaxSize = 1423;

// ── Native function typedefs ──────────────────────────────────────────────────

// int falcon_det1024_keygen_random(void *privkey, void *pubkey)
typedef _KeygenNative = Int32 Function(Pointer<Uint8>, Pointer<Uint8>);
typedef _KeygenDart = int Function(Pointer<Uint8>, Pointer<Uint8>);

// int falcon_det1024_sign_compressed(
//     void *sig, size_t *sig_len,
//     const void *privkey,
//     const void *data, size_t data_len)
typedef _SignNative = Int32 Function(
  Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, Pointer<Uint8>, Size,
);
typedef _SignDart = int Function(
  Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, Pointer<Uint8>, int,
);

// int falcon_det1024_verify_compressed(
//     const void *sig, size_t sig_len,
//     const void *pubkey,
//     const void *data, size_t data_len)
typedef _VerifyNative = Int32 Function(
  Pointer<Uint8>, Size, Pointer<Uint8>, Pointer<Uint8>, Size,
);
typedef _VerifyDart = int Function(
  Pointer<Uint8>, int, Pointer<Uint8>, Pointer<Uint8>, int,
);

// ── Library loader ────────────────────────────────────────────────────────────

DynamicLibrary _loadLibFalconDet() {
  const name = 'libfalcon_det.so';
  final candidates = [
    '${Directory.current.path}/lib/native/$name',
    // Fallback for tests run from project sub-directories
    '${Directory.current.path}/../lib/native/$name',
  ];
  for (final p in candidates) {
    if (File(p).existsSync()) return DynamicLibrary.open(p);
  }
  throw StateError(
    'Cannot find $name. Run `make build-native` first.\n'
    'Searched: ${candidates.join(', ')}',
  );
}

// ── High-level API ────────────────────────────────────────────────────────────

/// Algorand deterministic Falcon-1024 (FALCON_DET1024).
///
/// All operations use the compressed signature format (header byte 0xBA),
/// which is the only format accepted by the AVM `falcon_verify` opcode.
class FalconDet {
  static DynamicLibrary? _lib;
  static _KeygenDart? _keygen;
  static _SignDart? _sign;
  static _VerifyDart? _verify;

  static void _init() {
    if (_lib != null) return;
    final lib = _loadLibFalconDet();
    _lib = lib;
    _keygen = lib
        .lookup<NativeFunction<_KeygenNative>>('falcon_det1024_keygen_random')
        .asFunction();
    _sign = lib
        .lookup<NativeFunction<_SignNative>>('falcon_det1024_sign_heap')
        .asFunction();
    _verify = lib
        .lookup<NativeFunction<_VerifyNative>>('falcon_det1024_verify_heap')
        .asFunction();
  }

  /// Generates a FALCON_DET1024 keypair using the OS entropy source.
  ///
  /// Returns a record `(publicKey: 1793 bytes, secretKey: 2305 bytes)`.
  static ({Uint8List publicKey, Uint8List secretKey}) generateKeyPair() {
    _init();
    final pkPtr = calloc<Uint8>(falconDetPkSize);
    final skPtr = calloc<Uint8>(falconDetSkSize);
    try {
      final rc = _keygen!(skPtr, pkPtr);  // privkey first (2305 bytes), pubkey second (1793 bytes)
      if (rc != 0) {
        throw StateError('falcon_det1024_keygen_random failed (rc=$rc)');
      }
      return (
        publicKey: Uint8List.fromList(pkPtr.asTypedList(falconDetPkSize)),
        secretKey: Uint8List.fromList(skPtr.asTypedList(falconDetSkSize)),
      );
    } finally {
      calloc.free(pkPtr);
      calloc.free(skPtr);
    }
  }

  /// Signs [message] with [secretKey] using FALCON_DET1024 compressed format.
  ///
  /// [message] is typically the 32-byte raw transaction ID.
  /// Returns a variable-length signature (header byte 0xBA, ≤ 1423 bytes).
  static Uint8List sign(Uint8List message, Uint8List secretKey) {
    _init();
    if (secretKey.length != falconDetSkSize) {
      throw ArgumentError(
        'secretKey must be $falconDetSkSize bytes, got ${secretKey.length}',
      );
    }

    final sigBuf = calloc<Uint8>(falconDetSigMaxSize);
    final sigLen = calloc<Size>()..value = falconDetSigMaxSize;
    final msgPtr = calloc<Uint8>(message.length);
    final skPtr = calloc<Uint8>(falconDetSkSize);
    try {
      msgPtr.asTypedList(message.length).setAll(0, message);
      skPtr.asTypedList(falconDetSkSize).setAll(0, secretKey);

      final rc = _sign!(sigBuf, sigLen, skPtr, msgPtr, message.length);
      if (rc != 0) {
        throw StateError('falcon_det1024_sign_compressed failed (rc=$rc)');
      }
      return Uint8List.fromList(sigBuf.asTypedList(sigLen.value));
    } finally {
      calloc.free(sigBuf);
      calloc.free(sigLen);
      calloc.free(msgPtr);
      calloc.free(skPtr);
    }
  }

  /// Verifies a FALCON_DET1024 compressed [signature] over [message].
  ///
  /// Returns `true` if the signature is valid for [publicKey].
  static bool verify(
    Uint8List message,
    Uint8List signature,
    Uint8List publicKey,
  ) {
    _init();
    final sigPtr = calloc<Uint8>(signature.length);
    final pkPtr = calloc<Uint8>(publicKey.length);
    final msgPtr = calloc<Uint8>(message.length);
    try {
      sigPtr.asTypedList(signature.length).setAll(0, signature);
      pkPtr.asTypedList(publicKey.length).setAll(0, publicKey);
      msgPtr.asTypedList(message.length).setAll(0, message);

      return _verify!(sigPtr, signature.length, pkPtr, msgPtr, message.length) == 0;
    } finally {
      calloc.free(sigPtr);
      calloc.free(pkPtr);
      calloc.free(msgPtr);
    }
  }
}
