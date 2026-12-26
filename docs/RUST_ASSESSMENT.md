# Rust Assessment for CloneForge

Standing A.R.J law: assess Rust first for every app, and write the core in
Rust where it clearly improves speed, security, memory, or reliability, with
measured benefit. This document records that assessment for CloneForge
honestly, including what has not been measured yet.

## What the CloneForge core actually does

The heavy work in CloneForge is transforming and signing Android packages:

- reading a single-APK app's package file (a ZIP archive) for cloning, or
  reading a base APK plus its splits to clone the full split set as one
  install (resources are preserved per split, never merged),
- rewriting package identity inside the binary manifest and resources,
- patching dex package references and header checksums,
- copying and recompressing archive entries,
- aligning the result and signing it (APK Signature Scheme v2),
- hashing files for integrity checks and checksums.

Much of this workload is file I/O, ZIP compression, and cryptographic
hashing. Deflate and SHA-256 are executed by highly optimised native code
underneath the Java platform libraries (`java.util.zip` and
`java.security.MessageDigest`). The Java layer orchestrates streams for
those parts; it does not reimplement compression or hash primitives.

It does, however, hand-write the format layer above them: binary XML
(`AxmlEditor`), resources (`ArscPatcher`), dex patching (`DexPatcher`),
the ZIP writer in `ApkTransformer`, X.509 certificate construction
(`CertificateBuilder`), and the v2 signer/verifier (`ApkSignerV2`,
`ApkVerifier`). There is no Android platform signing machinery doing
this work for CloneForge. Any honest Rust assessment has to count that
parser/serializer surface, because it is exactly where Rust's memory
safety would help most.

## Assessment

- **Speed.** No clear win is expected. The bottleneck is storage I/O and
  native compression/hashing that Java already delegates to native code.
  A Rust core would still call equivalent native compression and crypto,
  while adding JNI boundary copies for every buffer unless the whole
  pipeline moved across the boundary.
- **Memory.** Entry copying streams through bounded buffers, but the
  format layer loads capped entries into memory (manifest, resources,
  dex, and binary XML each have explicit byte caps, and total
  uncompressed size and entry count are limited). Memory is therefore
  bounded by those caps, not flat for arbitrarily large APKs, and peak
  use on a real device has not been measured. Rust would make the bound
  easier to prove and could avoid some copies; whether that matters
  against the Android per-app heap is a measurement question, not a
  settled claim.
- **Security.** The sensitive assets are the per-clone signing keys and
  the integrity of the produced package. The wrapping key lives in the
  Android Keystore (Java-facing); the clone private key itself is
  AES-256-GCM-encrypted in private storage and used by CloneForge's own
  v2 signer. The untrusted-input surface is real and hand-written:
  binary XML, resources, dex, ZIP entries, and the v2 signing block are
  all parsed by CloneForge code. Java's memory safety (no buffer
  overflows, bounds-checked arrays) already removes the classic native
  parser failure class, and the code adds strict size/entry limits,
  checksum validation, and an independent verifier pass. Rust would
  still offer stronger guarantees for this layer (explicit ownership,
  no nulls, exhaustive matching on format variants), so this is the
  strongest argument for a future Rust core — stronger than speed.
- **Reliability and delivery risk.** A Rust core means a second toolchain,
  per-ABI native libraries in the APK, JNI surface area, and more complex
  crash diagnosis, for an app whose correctness risks are Android platform
  semantics (package identity, split-set cloning/extraction, signature
  rules) rather than
  raw computation. Those semantics are best expressed against the Android
  APIs directly, in Java.

## Decision

CloneForge 1.0.2 is written in Java against the Android platform APIs, with
no Rust component. This is a deliberate, recorded decision under the
assess-Rust-first law, not an oversight — but it is a decision made
without benchmark evidence (below), and one revisit trigger has already
fired. It should be read as "Java for 1.0.0, Rust prototype owed", not
as "Rust assessed and permanently rejected".

## Measurement status — honest statement

No benchmark numbers are claimed in this document, because none have been
run yet for CloneForge. Inventing figures would violate A.R.J engineering
standards. The core now exists, so the earlier reason for deferral no
longer applies; the benchmark is simply still owed, and no speed or
memory claim for either language should be made until it is run on a
real device. Real-device verification itself is still pending (see
[TEST_REPORT.md](TEST_REPORT.md)).

The planned measurement, when run, will compare like with like on the same
device and the same source packages:

1. End-to-end clone preparation time for a small and a large single-APK
   app, plus a large split set cloned as a whole (base plus splits in
   one install), broken down
   by read, transform, compress, align, sign, verify, and hash stages.
2. Peak memory during preparation of the largest test package.
3. The same stages for a prototype Rust pipeline over identical inputs,
   including JNI transfer cost, if a prototype is built. The prototype
   should start with the binary-format parsers, where the security
   argument is strongest, not with compression or hashing.

## Revisit triggers

Reassess Rust if any of the following becomes true:

- Profiling shows a Java-level stage (not I/O, not native compression or
  crypto) dominating preparation time on real devices. **Not yet
  measured.**
- CloneForge grows a hand-written parser for untrusted binary formats
  large enough that memory safety becomes the dominant risk. **Already
  true in 1.0.0**: binary XML, resources, dex, ZIP, certificate, and v2
  signing-block parsing are hand-written. Mitigations today are Java
  memory safety, strict limits, checksum validation, independent
  verification, and the core test suite; they reduce risk but do not
  retire this trigger.
- A future feature needs sustained CPU work with no platform native
  equivalent — for example large-scale binary diffing of packages, or
  merging split resource tables, which CloneForge deliberately does not
  attempt (split sets are rewritten and installed together instead).

Until the benchmark and a parser prototype exist, engineering effort goes
into correctness of the package transform, compatibility detection, and
heavy testing, which is where CloneForge succeeds or fails for its users.
