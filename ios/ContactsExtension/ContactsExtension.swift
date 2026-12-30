// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import ContactProvider
import Contacts
import Foundation

/// Shows the synced Proton contacts from the sealed store (ADR-0031).
@main
final class ContactsExtension: ContactProviderExtension {
    private let enumerator = StoreEnumerator()

    required init() {}

    func configure(for domain: any ContactProviderDomain) {}

    func enumerator(for collection: ContactItem.Identifier) -> any ContactItemEnumerator {
        enumerator
    }

    func invalidate() async throws {}
}

final class StoreEnumerator: ContactItemEnumerator {
    func enumerateContent(in page: ContactItemPage, for observer: any ContactItemContentObserver) async {
        do {
            let store = try ContactStore.load()
            observer.didEnumerate(store.contacts.compactMap(Self.item))
            observer.didFinishEnumeratingContent(upTo: store.marker)
        } catch {
            observer.didFinishEnumeratingContentWithError(error)
        }
    }

    /// Any change to the store asks the system to enumerate everything again.
    func enumerateChanges(startingAt syncAnchor: ContactItemSyncAnchor, for observer: any ContactItemChangeObserver) async {
        do {
            let marker = try ContactStore.load().marker
            guard syncAnchor.generationMarker == marker else {
                observer.didFinishEnumeratingChangesWithError(ContactProviderError.changeAnchorExpired)
                return
            }
            observer.didFinishEnumeratingChanges(
                upTo: ContactItemSyncAnchor(generationMarker: marker, offset: 0),
                moreComing: false
            )
        } catch {
            observer.didFinishEnumeratingChangesWithError(error)
        }
    }

    func invalidate() async {}

    /// A card iOS cannot parse is skipped rather than failing the whole list.
    private static func item(_ stored: StoredContact) -> ContactItem? {
        guard let data = stored.vcard.data(using: .utf8),
              let parsed = try? CNContactVCardSerialization.contacts(with: data).first,
              let contact = parsed.mutableCopy() as? CNMutableContact
        else { return nil }
        return .contact(contact, ContactItem.Identifier(stored.id))
    }
}
