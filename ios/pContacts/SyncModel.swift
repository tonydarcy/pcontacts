// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import ContactProvider
import Foundation
import ProtonGo
import SwiftUI

/// Login and sync. Proton calls run in ios/gocrypto (ADR-0030); session
/// secrets live only in the app's own Keychain items (ADR-0031). Nothing
/// here logs contact data or secrets.
@MainActor
final class SyncModel: ObservableObject {
    enum Step {
        case loggedOut, twoFactor, mailboxPassword, ready
    }

    @Published private(set) var step: Step
    @Published private(set) var busy = false
    @Published private(set) var status: LocalizedStringKey?

    private var session: PcryptoSession?
    private var loginPassword = ""
    private var needsMailboxPassword = false

    private enum Saved {
        static let uid = "session-uid"
        static let refresh = "session-refresh"
        static let keyPass = "session-keypass"
    }

    init() {
        step = (try? Keychain.read(Saved.uid)) == nil ? .loggedOut : .ready
    }

    func login(username: String, password: String) {
        run {
            let session = try newSession()
            let state = try await background { try session.login(username, password: password) }
            self.session = session
            self.loginPassword = password
            self.needsMailboxPassword = state.needsMailboxPwd
            if state.needs2FA {
                self.step = .twoFactor
            } else {
                try await self.afterAuthentication()
            }
        }
    }

    func submitTwoFactor(_ code: String) {
        run {
            let session = try self.session.orThrow()
            try await background { try session.submit2FA(code) }
            try await self.afterAuthentication()
        }
    }

    func submitMailboxPassword(_ password: String) {
        run { try await self.unlockAndSync(password) }
    }

    func sync() {
        run {
            let session = try await self.resumedSession()
            try await self.syncContacts(session)
        }
    }

    func logout() {
        run {
            if let session = self.session {
                _ = try? await background { try session.logout() }
            }
            self.session = nil
            [Saved.uid, Saved.refresh, Saved.keyPass].forEach { Keychain.delete($0) }
            ContactStore.erase()
            try? await ContactProviderManager().signalEnumerator()
            self.step = .loggedOut
        }
    }

    private func afterAuthentication() async throws {
        if needsMailboxPassword {
            step = .mailboxPassword
        } else {
            try await unlockAndSync(loginPassword)
        }
    }

    private func unlockAndSync(_ password: String) async throws {
        let session = try self.session.orThrow()
        try await background { try session.unlockKeys(password) }
        loginPassword = ""
        try saveSession(session)
        try await syncContacts(session)
    }

    /// A later launch: resume from the saved refresh token and key passphrase.
    private func resumedSession() async throws -> PcryptoSession {
        if let session { return session }
        let uid = try Keychain.read(Saved.uid).orThrow()
        let refresh = try Keychain.read(Saved.refresh).orThrow()
        let keyPass = try Keychain.read(Saved.keyPass).orThrow()
        let session = try newSession()
        try await background {
            try session.resume(String(decoding: uid, as: UTF8.self), refreshToken: String(decoding: refresh, as: UTF8.self))
            try session.unlock(withKeyPass: keyPass)
        }
        self.session = session
        try saveSession(session)
        return session
    }

    private func syncContacts(_ session: PcryptoSession) async throws {
        let list = try await background { try session.fetchContacts() }
        let contacts = (0..<list.count()).map { StoredContact(id: list.contactID($0), vcard: list.card($0)) }
        try ContactStore.save(contacts)
        // The refresh token may have rotated during the fetch.
        try saveSession(session)
        let manager = try ContactProviderManager()
        try await manager.enable()
        try await manager.signalEnumerator()
        step = .ready
        status = "sync_done \(contacts.count)"
    }

    private func saveSession(_ session: PcryptoSession) throws {
        try Keychain.write(Data(session.savedUID().utf8), Saved.uid)
        try Keychain.write(Data(session.savedRefreshToken().utf8), Saved.refresh)
        let keyPass: Data? = session.keyPass()
        try Keychain.write(try keyPass.orThrow(), Saved.keyPass)
    }

    private func run(_ work: @escaping () async throws -> Void) {
        busy = true
        status = nil
        Task {
            do {
                try await work()
            } catch {
                status = "sync_failed \(error.localizedDescription)"
            }
            busy = false
        }
    }
}

struct MissingValue: Error {}

extension Optional {
    func orThrow() throws -> Wrapped {
        guard let value = self else { throw MissingValue() }
        return value
    }
}

/// gomobile may import the constructor as optional or not; accept either.
private func newSession() throws -> PcryptoSession {
    let session: PcryptoSession? = PcryptoNewSession()
    return try session.orThrow()
}

/// Go calls block on the network, so they run off the main actor.
private func background<T>(_ work: @escaping () throws -> T) async throws -> T {
    try await Task.detached { try work() }.value
}
