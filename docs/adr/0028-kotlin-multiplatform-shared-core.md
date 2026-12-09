<!--
  SPDX-License-Identifier: GPL-3.0-only
  SPDX-FileCopyrightText: 2026 pcontacts contributors
-->

# ADR-0028: Platform-neutral core modules become Kotlin Multiplatform

- **Status:** Accepted; scope narrowed by ADR-0030 (no modules beyond `:core:logging` and `:core:crypto`)
- **Date:** 2026-12-08
- **Deciders:** project owner
- **Related:** ADR-0002 (native Kotlin crypto), ADR-0011 (module structure), ADR-0012 (HTTP stack), [`docs/IOS_PLAN.md`](../IOS_PLAN.md)

## Context

A personal-use iOS build (sideloaded via SideStore) is being added on the `ios-port`
branch. About a third of the Kotlin code — logging, the Proton API client, contact
mapping, SRP/bcrypt and the sync rules — has no Android dependency and is worth
sharing rather than rewriting in Swift. ADR-0011 defines those modules as pure-JVM.

## Decision

Modules with no Android dependency are converted, one module per commit, to Kotlin
Multiplatform with a `jvm()` target and `iosArm64()` / `iosSimulatorArm64()` targets;
platform-specific code sits behind `expect`/`actual` or an interface injected at bootstrap.
The `jvm()` target keeps them pure-JVM for Android consumers, so ADR-0011's
"testable without an emulator" rule still holds. `:core:logging` is the first.

## Alternatives considered

- Separate Swift rewrite of the core: no Gradle churn, but two implementations of the crypto and protocol code to keep bit-exact.
- Compose Multiplatform for the UI as well: most UI is bound to Android account/sync flows, so little extra sharing.

## Consequences

- Converted modules use `src/commonMain`, `src/jvmMain`, `src/iosMain`, `src/jvmTest`; each sets detekt's `source` explicitly because detekt's default only scans `src/main` and `src/test`.
- iOS targets compile only on macOS; `.github/workflows/ios.yml` compiles them on every relevant push.
- JVM-only libraries (BouncyCastle, OkHttp/Retrofit, ezvcard) must be replaced or put behind interfaces before their modules can convert; each replacement gets its own ADR.
- On iOS, `Redactor.redactThrowable` emits class names without stack frames (Kotlin/Native frames are unstructured strings).

## Validation

Android unit tests and detekt stay green after each conversion; the `shared-kmp` CI job
compiles every converted module for both iOS targets.
