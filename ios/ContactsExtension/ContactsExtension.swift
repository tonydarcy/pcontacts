// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import ContactProvider
import Contacts
import Foundation

/// Test build (docs/IOS_PLAN.md): provides one fixed contact, to check that a
/// sideloaded app's ContactProvider extension installs and shows in Contacts.
@main
final class ContactsExtension: ContactProviderExtension {
    private let enumerator = TestContactEnumerator()

    required init() {}

    func configure(for domain: any ContactProviderDomain) {}

    func enumerator(for collection: ContactItem.Identifier) -> any ContactItemEnumerator {
        enumerator
    }

    func invalidate() async throws {}
}

final class TestContactEnumerator: ContactItemEnumerator {
    private let generation = Data("test-1".utf8)

    func enumerateContent(in page: ContactItemPage, for observer: any ContactItemContentObserver) async {
        let contact = CNMutableContact()
        contact.givenName = "pContacts"
        // Read through the shared app group, to check SideStore keeps it working.
        contact.familyName = SharedGroup.defaults?.string(forKey: SharedGroup.testNameKey) ?? "Test"
        observer.didEnumerate([.contact(contact, ContactItem.Identifier("test-contact"))])
        observer.didFinishEnumeratingContent(upTo: generation)
    }

    func enumerateChanges(startingAt syncAnchor: ContactItemSyncAnchor, for observer: any ContactItemChangeObserver) async {
        observer.didFinishEnumeratingChanges(
            upTo: ContactItemSyncAnchor(generationMarker: generation, offset: 0),
            moreComing: false
        )
    }

    func invalidate() async {}
}
