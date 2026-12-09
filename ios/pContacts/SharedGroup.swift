// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import Foundation

/// The app group shared by the app and its Contacts extension. SideStore
/// rewrites app group IDs when it re-signs and lists the real ones under
/// `ALTAppGroups` in Info.plist, so that list wins over the built-in ID.
enum SharedGroup {
    static let testNameKey = "testContactFamilyName"

    static var identifier: String {
        let sideloaded = Bundle.main.object(forInfoDictionaryKey: "ALTAppGroups") as? [String]
        return sideloaded?.first ?? "group.io.pcontacts.ios"
    }

    static var defaults: UserDefaults? { UserDefaults(suiteName: identifier) }
}
