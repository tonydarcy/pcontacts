<!--
  SPDX-License-Identifier: GPL-3.0-only
  SPDX-FileCopyrightText: 2026 pcontacts contributors
-->

# ADR-0031: The iOS build shows contacts through a ContactProvider extension reading a Keychain-sealed store

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** project owner
- **Related:** ADR-0007 (client-side decrypt), ADR-0009 (secrets storage), ADR-0010 (Android write strategy), ADR-0018 (sealed merge base), ADR-0030 (go-proton-api on iOS)

## Context

iOS has no sync-adapter equivalent of ContactsContract. Apple's ContactProvider framework (iOS 18) lets an app extension provide read-only contacts that appear in their own list in Contacts. A test build installed through SideStore with a free Apple ID (2026-12-30) showed: the extension installs and is enabled after a permission prompt, the app and extension share the app group, and the contact appears under a "pContacts" list, not in iCloud.

The system asks the extension for contacts whenever it likes, including when the app is not running, so the extension needs the decrypted contacts on the device. On Android the only plaintext copy is the system provider's rows (ADR-0007); here the extension's input is a second copy, inside our app group.

## Decision

The app runs the sync (login, fetch, decrypt via `ios/gocrypto`), converts each contact to a vCard, and writes the list as one file in the app group container, sealed with AES-256-GCM under a random key kept in the Keychain. The ContactProvider extension opens that file, decrypts it, and enumerates its contacts; any change in the file makes it ask the system for a full re-enumeration.

- **Key:** 32 random bytes, generic-password Keychain item, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, access group = the app group ID (read from `ALTAppGroups` when SideStore has rewritten it). [A] iOS accepts an app group as a Keychain access group for both targets; the first device build checks this, and a failure is shown to the user rather than falling back to an unsealed file.
- **File:** `contacts.sealed`, written atomically with `completeUntilFirstUserAuthentication` protection. Never logged.
- **Session secrets** (UID, refresh token, salted key passphrase) are Keychain items in the app's own access group, `ThisDeviceOnly`; the extension cannot read them.
- **Changes:** the extension's generation marker is a SHA-256 of the sealed file. When the system's anchor does not match, the extension reports `ContactProviderError.changeAnchorExpired`, which tells the system to discard its copy and enumerate again. [V] Apple's ContactProvider docs.
- **Logout** deletes the Keychain items and the file, then disables the extension.

## Alternatives considered

- **Write into the user's Contacts with `CNSaveRequest`:** reaches iCloud or another account's container and mixes with the user's own contacts. Not needed now that ContactProvider works under SideStore.
- **Unsealed file relying on iOS Data Protection:** simpler, but a plaintext copy app-private would break the stance of ADR-0007/ADR-0018.
- **Extension fetches from Proton itself:** needs the session secrets in the extension and network calls at arbitrary times; harder to reason about and to rate-limit.

## Consequences

- iOS keeps one sealed app-private copy of the contacts; Android keeps none. The key and the file are both on the device, so this protects against the file being copied off (backups, other apps), not against an unlocked, compromised device.
- Contacts are read-only on iOS (ContactProvider is read-only). Editing in pContacts on iOS is out of scope.
- Full re-enumeration on every change is O(n) per sync; fine for personal address books.

## Validation

- Device test build: login, sync, contacts appear; second sync after an edit on the web shows the edit; logout removes them.
- Unit tests seal and open the store on the simulator.
