// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import SwiftUI

struct ContentView: View {
    @StateObject private var model = SyncModel()
    @State private var username = ""
    @State private var password = ""
    @State private var code = ""

    var body: some View {
        NavigationStack {
            Form {
                switch model.step {
                case .loggedOut:
                    TextField("login_username", text: $username)
                        .textContentType(.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("login_password", text: $password)
                        .textContentType(.password)
                    Button("login_button") { model.login(username: username, password: password) }
                        .disabled(username.isEmpty || password.isEmpty)
                case .twoFactor:
                    TextField("login_2fa_code", text: $code)
                        .textContentType(.oneTimeCode)
                        .keyboardType(.numberPad)
                    Button("login_continue") { model.submitTwoFactor(code) }
                        .disabled(code.isEmpty)
                case .mailboxPassword:
                    SecureField("login_mailbox_password", text: $password)
                    Button("login_continue") { model.submitMailboxPassword(password) }
                        .disabled(password.isEmpty)
                case .ready:
                    Text("sync_explainer")
                    Button("sync_button") { model.sync() }
                    Button("logout_button", role: .destructive) { model.logout() }
                }
                if model.busy {
                    ProgressView()
                }
                if let status = model.status {
                    Text(status)
                        .foregroundStyle(.secondary)
                }
            }
            .disabled(model.busy)
            .navigationTitle("app_name")
        }
        .onChange(of: model.step) {
            password = ""
            code = ""
        }
    }
}
