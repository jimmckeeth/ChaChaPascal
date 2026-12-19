# ChaChaPascal

Related projects: [DelphiCSPRNG](https://github.com/jimmckeeth/DelphiCSPRNG) | [prng-pascal](https://github.com/jimmckeeth/prng-pascal)

ChaCha stream cipher, Poly1305, ChaCha20-Poly1305 / XChaCha20-Poly1305 AEAD and
a ChaCha-based CSPRNG for Object Pascal (Delphi XE2+ and Free Pascal 3.2+).
[ChaCha was designed by Daniel J. Bernstein](<https://cr.yp.to/chacha.html>).

* A portable pure-Pascal core runs on every Delphi and FPC target, including
  big-endian and strict-alignment ones.
* A kernel registry lets platform-specific SIMD kernels replace the core at
  run time. These are planned; see [docs/PLAN.md](docs/PLAN.md).
* Classes implement interfaces, and an allocation-free record/procedure layer
  sits underneath them.
* The test suite has 7,000+ checks covering RFC 8439, the XChaCha draft,
  Strömbergson's reduced-round vectors and Wycheproof, plus randomised
  cross-checks.

## Units

| Unit | Contents |
|---|---|
| `Holon.ChaCha` | Permutation, state setup, HChaCha, kernel registry, `Wipe`, `ConstantTimeEqual` |
| `Holon.ChaCha.Cipher` | `TChaChaCipher` / `IChaChaCipher`: original, IETF and XChaCha layouts; 8, 12 or 20 rounds; seekable |
| `Holon.Poly1305` | `TPoly1305` / `IPoly1305`, plus record API |
| `Holon.ChaCha.AEAD` | `TChaChaAEAD` / `IChaChaAEAD`: ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 |
| `Holon.ChaCha.Random` | `TChaChaRandom` / `IChaChaRandom`: fast-key-erasure CSPRNG, plus `ThreadRandom` |
| `Holon.ChaCha.Random.CSRNG` | Optional, Delphi only: seeds the RNG from [DelphiCSPRNG](https://github.com/jimmckeeth/DelphiCSPRNG)'s `Holon.CSRNG` |

Add `src` to the unit search path. The core units have no other dependencies
and need Delphi XE2+ or FPC 3.2+. `Holon.ChaCha.Random.CSRNG` also needs
`Holon.CSRNG` on the search path and Delphi 10.3+.

## Examples

### Authenticated encryption (use this for data)

```pascal
uses Holon.ChaCha.AEAD, Holon.ChaCha.Random;

var
  Aead: IChaChaAEAD;
  Nonce, Sealed, Plain: TBytes;
begin
  Aead := NewXChaCha20Poly1305(Key);             // Key: 32 bytes
  Nonce := ThreadRandom.GetBytes(Aead.NonceSize); // 24 random bytes are safe with XChaCha
  Sealed := Aead.Seal(Nonce, Plaintext, AssociatedData);
  if not Aead.Open(Nonce, Sealed, AssociatedData, Plain) then
    raise Exception.Create('message was tampered with');
end;
```

With RFC 8439 `aeChaCha20Poly1305`, the 12-byte nonce must never repeat for a
key, so use a counter rather than random values. `EncryptDetached` and
`DecryptDetached` work on raw buffers, in place if wanted.

### Raw stream cipher

```pascal
uses Holon.ChaCha, Holon.ChaCha.Cipher;

var
  C: IChaChaCipher;
begin
  C := TChaChaCipher.Create(cvIETF, Key, Nonce12, {Counter} 1, crChaCha20);
  C.Process(Buffer[0], Buffer[0], Length(Buffer));  // encrypt = decrypt
  C.Position := 4096;                                // seek
  C.Seek({Block} 1000, {Offset} 17);                 // seek anywhere in a 64-bit counter
end;
```

ChaCha alone does not detect tampering. Prefer the AEAD unless you
authenticate the data some other way.

### Random numbers

```pascal
uses Holon.ChaCha.Random;

// Delphi: add Holon.ChaCha.Random.CSRNG to the project and the OS generator
// (BCryptGenRandom / getrandom / SecRandomCopyBytes) is used automatically.
// Otherwise (e.g. FPC), assign a source once at start-up:
Holon.ChaCha.Random.DefaultEntropySource := MyOsEntropy;  // procedure(var Buf; Count: Integer)

// anywhere, from any thread (each thread gets its own generator)
X := ThreadRandom.NextBelow(6) + 1;   // unbiased
Token := ThreadRandom.GetBytes(32);
// before a worker thread exits:
ReleaseThreadRandom;
```

Instances are not thread-safe; give each thread its own (`ThreadRandom` does
this). Forked children never repeat the parent's output. On Linux and Android
the generator's state sits on a `MADV_WIPEONFORK` page, which the kernel
zeroes in the child, so the check is free and the child never sees the
parent's key. Other POSIX systems compare `getpid()` on each call. The
`ForkProtection` property reports which method is in use. `TChaChaRandom.CreateDeterministic(Seed)` produces a reproducible
stream for tests and simulations.

## Building and testing

```
cd tests
fpc -O3 Holon.ChaCha.Tests.dpr && ./Holon.ChaCha.Tests       # FPC
# Delphi: open tests/Holon.ChaCha.Tests.dpr, build, run (vectors/ next to the exe, or pass the path)

cd bench
fpc -O3 Holon.ChaCha.Bench.dpr && ./Holon.ChaCha.Bench
```

Add `-dHOLON_CHACHA_PORTABLE` to test the byte-wise path used on big-endian and
strict-alignment CPUs. Vectors are regenerated with `tools/gen_vectors.py`.

## Licence

AGPL-3.0, see [LICENSE](LICENSE). The test vectors come from RFC 8439,
draft-irtf-cfrg-xchacha, draft-strombergson-chacha-test-vectors and Wycheproof
(Apache-2.0).
