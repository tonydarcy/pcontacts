// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import Foundation
import Security

/// Generic-password Keychain items, this device only, readable after first
/// unlock (so the Contacts extension can run while the phone is locked).
/// `group` nil means the target's own access group.
enum Keychain {
    struct Failure: Error {
        let status: OSStatus
    }

    private static let service = "io.pcontacts.ios"

    private static func query(_ account: String, _ group: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group { query[kSecAttrAccessGroup as String] = group }
        return query
    }

    static func read(_ account: String, group: String? = nil) throws -> Data? {
        var request = query(account, group)
        request[kSecReturnData as String] = true
        var result: AnyObject?
        let status = SecItemCopyMatching(request as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw Failure(status: status) }
        return result as? Data
    }

    static func write(_ data: Data, _ account: String, group: String? = nil) throws {
        SecItemDelete(query(account, group) as CFDictionary)
        var item = query(account, group)
        item[kSecValueData as String] = data
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure(status: status) }
    }

    static func delete(_ account: String, group: String? = nil) {
        SecItemDelete(query(account, group) as CFDictionary)
    }
}
