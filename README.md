# falcondart

Dart demo of Algorand **Falcon-1024 LogicSig** transactions using the AVM
`falcon_verify` opcode (TEAL v12, AVM v12).

Signatures are produced with the
[Algorand deterministic Falcon-1024](https://github.com/algorand/falcon)
C library (`FALCON_DET1024`), called via Dart FFI.

---

## Background

The AVM `falcon_verify` opcode (`0x85`) requires **deterministic** Falcon-1024
signatures — produced by `github.com/algorand/falcon`, **not** by liboqs.

| Detail | Standard Falcon-1024 (liboqs) | Det Falcon-1024 (Algorand) |
|---|---|---|
| Sig header byte | `0x3A` | `0xBA` = `0x3A \| 0x80` |
| Nonce | 40-byte random nonce | 1-byte version (no random) |
| Max sig size | ~1462 bytes | ~1423 bytes |
| Accepted by AVM | ✗ | ✓ |

The LogicSig program is 1805 bytes and carries the full 1793-byte Falcon-1024
public key inline:

```
0x0c                         #pragma version 12
0x26 0x01 0x01 <counter>     bytecblock [counter]  (uniqueness byte)
0x31 0x17                    txn TxID
0x2d                         arg 0  (Falcon signature, ≤ 1423 bytes)
0x80 0x81 0x0e               pushbytes 1793
<1793 bytes of public key>
0x85                         falcon_verify
```

Because the LogicSig program + signature together exceed 1000 bytes (the
per-transaction limit), each send is a group of **4 transactions**: one main
payment (Falcon-signed, paying 4 × 1000 µALGO fee) and three zero-fee dummy
self-payments signed by a trivial always-approve LogicSig.

---

## Quick start

### 1. Build the native Falcon library

```bash
make build-native
```

This clones `github.com/algorand/falcon` to `/tmp/algorand-falcon` (if not
already present) and compiles `lib/native/libfalcon_det.so`.

Requires `gcc`. Key compiler flags:

| Flag | Purpose |
|---|---|
| `-DFALCON_FPEMU=1` | Mandatory for determinism (FP emulation) |
| `-DFALCON_FMA=0` | Disable fused multiply-add (non-deterministic) |
| `-DFALCON_AVX2=0` | Disable AVX2 for portability |
| `-Wl,-z,now -Wl,-z,relro` | Eager PLT binding — prevents GOT corruption by Dart's JIT |

### 2. Generate Falcon accounts

```bash
dart run bin/falcondart.dart generate-falcon
```

Generates two Falcon-1024 keypairs and appends them to `.env`:

```
FALCON_SENDER_PK=0a...        # 1793-byte public key (hex)
FALCON_SENDER_SK=5a...        # 2305-byte private key (hex)
FALCON_SENDER_ADDRESS=VOM2... # Algorand address derived from the LogicSig program
FALCON_RECEIVER_PK=0a...
FALCON_RECEIVER_SK=5a...
FALCON_RECEIVER_ADDRESS=JLAV...
```

The address is `SHA512/256("Program" || teal_program)` where the program
embeds the public key, looping over a counter byte until the resulting address
is **not** a valid Ed25519 curve point (required so the AVM treats it as a
pure LogicSig account).

### 3. Fund the sender

```
https://bank.testnet.algorand.network/?account=<FALCON_SENDER_ADDRESS>
```

Minimum: **0.004 ALGO** (4 × 1000 µALGO group fee, no amount transferred).

### 4. Send a Falcon-signed transaction

```bash
make send-falcon
# or: dart run bin/falcondart.dart send-falcon
```

Example output:

```
Sender  : VOM2OTM73CXUGO26QZIBLNNBNHY5R2U3EQT2HZSGM2VCXIOBK3N7COJQCE
Receiver: JLAVMNPS6XPEJLIU4OFTL62UBSI6RMFXTHSW2B5AAR2VM2MP77YQTQFXXY
Sender balance: 1.995 ALGO (1995000 µALGO)
Building Falcon LogicSig transaction group...
Falcon signature: 1235 bytes
Submitting transaction group (1 Falcon + 3 dummy)...
Submitted. TX ID: JYDE2IR6QR65DZAQRPR6Y37DAJPBRMGLIYMHEJI46EA5LKYJR5BQ
Explorer: https://lora.algokit.io/testnet/transaction/JYDE2IR6QR65DZAQRPR6Y37DAJPBRMGLIYMHEJI46EA5LKYJR5BQ
```

The signature header byte is `0xBA` (deterministic Falcon-1024). The AVM
`falcon_verify` opcode verifies it on-chain.

### 5. Sanity check (optional)

```bash
dart run bin/check_falcon.dart
```

Verifies keygen → sign → verify locally without hitting the network:

```
=== FALCON_DET1024 FFI sanity check ===

PK length  : 1793 bytes  (expected 1793)
SK length  : 2305 bytes  (expected 2305)
PK[0]      : 0x0a

Sig length : 1234 bytes  (expected ≤ 1423)
Sig[0]     : 0xba  (expected 0xba ← FALCON_DET1024 header)
PASS: sig header is 0xba ✓

Verify     : true  (expected true)
PASS: local verify ✓
Bad verify : false  (expected false)
PASS: wrong msg rejected ✓
```

---

## Project layout

```
lib/
  falcon_det.dart          Dart FFI bindings for FALCON_DET1024
  falcon_logicsig.dart     TEAL program builder, address derivation, tx encoding
  falcondart.dart          High-level generate/send functions
  edwards25519.dart        Off-curve point check for address derivation
  native/
    falcon_wrapper.c       Heap-based C shims (avoids stack overflow in FFI)
    libfalcon_det.so        Built by `make build-native`
bin/
  falcondart.dart          CLI entry point
  check_falcon.dart        Local FFI sanity check
js-falcon/
  src/index.ts             TypeScript reference implementation (see below)
  package.json
```

## Dependencies

- `algorand_dart: 2.0.0-dev.14`
- `ffi: ^2.1.0`
- `crypto: ^3.0.7`
- `dotenv: ^4.2.0`
- Native: `gcc`, `github.com/algorand/falcon` (cloned automatically)

---

## TypeScript reference implementation (`js-falcon/`)

`js-falcon/` is a self-contained TypeScript/Node.js CLI. It uses the
[`falcon-algo-sdk`](https://www.npmjs.com/package/falcon-algo-sdk) npm package,
which handles Falcon-1024 key generation, signing, and TEAL program
construction without requiring any native library build step.

### Quick start

```bash
cd js-falcon
npm install

# Generate two Falcon-1024 accounts (writes to js-falcon/.env)
npm run generate-falcon

# Fund sender via testnet dispenser (URL printed above), then:
npm run send-falcon
```

### How it differs from the Dart implementation

| Aspect | Dart (`lib/`) | TypeScript (`js-falcon/`) |
|---|---|---|
| Falcon crypto | `libfalcon_det.so` via Dart FFI | `falcon-algo-sdk` npm package |
| Build step | `make build-native` (requires gcc) | `npm install` |
| Program derivation | Inline TEAL bytes (no algod needed) | Compiles TEAL via algod per counter |
| Confirmation wait | Manual polling | `algosdk.waitForConfirmation` |

The key insight replicated in both: the LogicSig program is re-derived at send
time by iterating the counter byte (0–255) and compiling TEAL until the
resulting address matches the one stored in `.env`.  No compiled program bytes
need to be cached.
