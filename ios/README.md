<!--
  SPDX-License-Identifier: GPL-3.0-only
  SPDX-FileCopyrightText: 2026 pcontacts contributors
-->

# pContacts for iOS (personal sideload)

Work in progress — see [`docs/IOS_PLAN.md`](../docs/IOS_PLAN.md). Not distributed
through the App Store or TestFlight.

## Get a build

1. GitHub Actions → **ios** workflow builds on every push to `ios-port` that touches
   `ios/`, on `ios-v*` tags (attached to a pre-release), or on demand via *Run workflow*.
2. Download the `pContacts-unsigned-ipa` artifact and unzip it to get
   `pContacts-unsigned.ipa`.
3. Open it in **SideStore** on the iPhone (share sheet → SideStore, or *My Apps → +*).
   SideStore signs it with your Apple ID.

A free Apple ID signature lasts 7 days; refresh in SideStore before it lapses.

## Build locally (Mac)

```sh
brew install xcodegen
cd ios && xcodegen generate && open pContacts.xcodeproj
```
