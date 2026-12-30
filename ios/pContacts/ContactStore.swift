// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import CryptoKit
import Foundation

/// The decrypted contacts the Contacts extension shows, kept as one file in
/// the app group sealed with AES-GCM under a Keychain key (ADR-0031).
/// Contents are never logged.
struct StoredContact: Codable, Equatable {
    let id: String
    let vcard: String
}

enum ContactStore {
    struct MissingKey: Error {}

    private static let keyAccount = "contact-store-key"
    private static let fileName = "contacts.sealed"

    private static var fileURL: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: SharedGroup.identifier)?
            .appendingPathComponent(fileName)
    }

    static func seal(_ contacts: [StoredContact], key: SymmetricKey) throws -> Data {
        guard let combined = try AES.GCM.seal(JSONEncoder().encode(contacts), using: key).combined else {
            throw MissingKey()
        }
        return combined
    }

    static func open(_ sealed: Data, key: SymmetricKey) throws -> [StoredContact] {
        let plain = try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: key)
        return try JSONDecoder().decode([StoredContact].self, from: plain)
    }

    /// Changes whenever the file is rewritten; the extension's generation marker.
    static func marker(of sealed: Data) -> Data {
        Data(SHA256.hash(data: sealed))
    }

    /// App only: writes the list, creating the key on first use.
    static func save(_ contacts: [StoredContact]) throws {
        guard let url = fileURL else { throw MissingKey() }
        var keyData = try Keychain.read(keyAccount, group: SharedGroup.identifier)
        if keyData == nil {
            let fresh = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            try Keychain.write(fresh, keyAccount, group: SharedGroup.identifier)
            keyData = fresh
        }
        guard let keyData else { throw MissingKey() }
        let sealed = try seal(contacts, key: SymmetricKey(data: keyData))
        try sealed.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// Extension: the sealed file's contacts and marker; empty when nothing is saved.
    static func load() throws -> (contacts: [StoredContact], marker: Data) {
        guard let url = fileURL, let sealed = try? Data(contentsOf: url) else {
            return ([], Data("empty".utf8))
        }
        guard let keyData = try Keychain.read(keyAccount, group: SharedGroup.identifier) else {
            throw MissingKey()
        }
        return (try open(sealed, key: SymmetricKey(data: keyData)), marker(of: sealed))
    }

    /// Logout: removes the file and the key.
    static func erase() {
        if let url = fileURL { try? FileManager.default.removeItem(at: url) }
        Keychain.delete(keyAccount, group: SharedGroup.identifier)
    }
}
