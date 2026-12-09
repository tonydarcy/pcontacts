<!--
  SPDX-License-Identifier: GPL-3.0-only
  SPDX-FileCopyrightText: 2026 pcontacts contributors
-->

# ADR-0029: The iOS build uses Proton's Go libraries for crypto

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** project owner
- **Related:** ADR-0002 (native Kotlin crypto), ADR-0013 (captured vectors), ADR-0014 (modulus pinning), ADR-0028 (KMP shared core)

## Context

`:core:crypto` is BouncyCastle plus `java.math.BigInteger` and JVM bcrypt, none of
which run on iOS. Porting SRP-6a and bcrypt to common Kotlin would need a
multiplatform big-integer library and a new bcrypt port: more crypto code to audit,
and slower arithmetic on iOS. Proton's own iOS apps use gopenpgp and go-srp.

## Decision

The iOS build does OpenPGP with gopenpgp v2 and SRP login and key-password derivation
with go-srp, compiled into an XCFramework by gomobile from `ios/gocrypto/` (a small
wrapper package plus gopenpgp's `crypto` package), with versions pinned by `go.sum`.
Android keeps the Kotlin/BouncyCastle implementation of ADR-0002 unchanged; Kotlin
shares only the crypto interfaces, which the iOS app implements over the framework.

## Alternatives considered

- Port SRP and bcrypt to common Kotlin (bignum library + bcrypt port), Go only for OpenPGP: more sharing, but new crypto code and slow big-integer maths on iOS.

## Consequences

- Two crypto implementations, held together by the captured vectors: `ios/gocrypto/vectors_test.go` runs the same JSON as the JVM suite, plus a 10-byte-salt SRP known answer pinned in both languages.
- `[V]` go-srp `hashPasswordVersion3` bcrypt-encodes the whole salt+"proton" where `@proton/srp` (and our Kotlin port) take its first 16 bytes; they agree only for 10-byte salts. The wrapper refuses any other length. `[A]` auth/info salts are 10 bytes — confirm on a real account.
- `[V]` go-srp verifies the signed modulus against its own embedded copy of Proton's modulus key (the key ADR-0014 pins) before any SRP arithmetic; a bad signature fails login.
- gopenpgp differs from OpenPGP.js on two hand-made key-selection vectors (a lapsed newest subkey binding; a signing subkey without a cross-signature). These are listed as known divergences in the Go test, which fails if they disappear.
- New third-party code in the iOS build only (NOTICE): gopenpgp, go-srp, go-crypto, Go x/ libraries, gomobile.

## Validation

The `go-crypto` CI job passes on every relevant push; the `build-ipa` job builds the
XCFramework for device and simulator; the first real login on iOS confirms the `[A]`.
