// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import CryptoKit
import XCTest

/// The sealed store of ADR-0031: round trip, wrong key refused, new marker per write.
final class ContactStoreTests: XCTestCase {
    private let contacts = [StoredContact(id: "a", vcard: "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A\r\nEND:VCARD\r\n")]

    func testSealOpenRoundTrip() throws {
        let key = SymmetricKey(size: .bits256)
        XCTAssertEqual(try ContactStore.open(ContactStore.seal(contacts, key: key), key: key), contacts)
    }

    func testWrongKeyIsRefused() throws {
        let sealed = try ContactStore.seal(contacts, key: SymmetricKey(size: .bits256))
        XCTAssertThrowsError(try ContactStore.open(sealed, key: SymmetricKey(size: .bits256)))
    }

    func testSealedBytesHideContentAndMarkerChanges() throws {
        let key = SymmetricKey(size: .bits256)
        let first = try ContactStore.seal(contacts, key: key)
        let second = try ContactStore.seal(contacts, key: key)
        XCTAssertNil(first.range(of: Data("FN:A".utf8)))
        XCTAssertNotEqual(ContactStore.marker(of: first), ContactStore.marker(of: second))
    }
}
