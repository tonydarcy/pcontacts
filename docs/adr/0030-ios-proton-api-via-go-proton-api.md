<!--
  SPDX-License-Identifier: GPL-3.0-only
  SPDX-FileCopyrightText: 2026 pcontacts contributors
-->

# ADR-0030: The iOS build talks to Proton through go-proton-api

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** project owner
- **Related:** ADR-0007 (client-side decrypt), ADR-0015 (no telemetry, host allowlist), ADR-0020 (user + address keys), ADR-0028 (KMP shared core, narrowed here), ADR-0029 (iOS crypto via Go)

## Context

ADR-0028 planned to share `:core:proton-api` and the sync rules with iOS by porting
Retrofit/OkHttp to Ktor. That is the largest and riskiest change to the working
Android app. The iOS build already ships a Go bundle (ADR-0029), and Proton maintains
go-proton-api (MIT), the client Proton Bridge uses, on top of the same go-srp and
gopenpgp.

## Decision

The iOS build uses go-proton-api, wrapped by `ios/gocrypto/session.go`, for login, 2FA,
key unlock and contact download; Android's Kotlin API client and sync code stay as they
are and no further modules are converted under ADR-0028. iOS-side sync rules live in
Go and Swift.

## Alternatives considered

- Ktor port of `:core:proton-api` shared through KMP (ADR-0028's plan): more shared code, but a large change to working Android code for a personal-use iOS build.

## Consequences

- Android is untouched. iOS and Android sync logic are separate implementations.
- The wrapper keeps the repo's invariants: a transport guard refuses any request that is not `https` to `proton.me` / `*.proton.me` (ADR-0015); go-proton-api's logrus and resty logs are discarded; decrypted vCards are only returned to the caller, never logged or stored (ADR-0007).
- Keys follow ADR-0020: all active user keys plus every active address key whose token decrypts and verifies; failures are skipped.
- A card whose signature fails keeps its data with `Verified = false`, as on Android; go-proton-api's own `Cards.Merge` would reject it, so the wrapper merges cards itself with go-vcard.
- `x-pm-appversion` is pinned to `android-mail@3.0.12`, the same as Android `[V]` (ProtonApiConfig).
- `[U]` go-proton-api uses `/auth/v4/...` and `/contacts/v4/{id}`, where the Android client uses `core/v4/auth/...` and `contacts/v4/contacts/{id}` `[V]`. Proton Bridge relies on go-proton-api's paths; the first real iOS login confirms them.
- go-srp's 10-byte-salt limit (ADR-0029) now applies to login: go-proton-api calls go-srp directly. Bridge working against production is strong evidence that real salts are 10 bytes `[A]`.
- go-proton-api needs Proton's resty fork via a `replace` in `ios/gocrypto/go.mod`. Its fake server (test-only) gives an end-to-end login-and-fetch test without a real account; the fake server only accepts signed (not encrypted) cards, so the encrypted path is unit-tested.
- New third-party code in the iOS build only (NOTICE).

## Validation

`go test` in `ios/gocrypto` (CI job `go-crypto`) covers login, key unlock, wrong-password
rejection, host guard and card merging; the first login against a real account confirms
the `[U]`/`[A]` items above.
