// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import ContactProvider
import SwiftUI

struct ContentView: View {
    @State private var status: LocalizedStringKey = "provider_status_idle"

    var body: some View {
        VStack(spacing: 16) {
            Text("app_name")
                .font(.largeTitle)
            Text("pipeline_placeholder")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            Button("provider_enable_button") {
                Task { status = await enableTestContacts() }
            }
            .buttonStyle(.borderedProminent)
            Text(status)
                .multilineTextAlignment(.center)
        }
        .padding()
    }

    private func enableTestContacts() async -> LocalizedStringKey {
        SharedGroup.defaults?.set("Test (app group OK)", forKey: SharedGroup.testNameKey)
        do {
            let manager = try ContactProviderManager()
            try await manager.enable()
            try await manager.signalEnumerator()
            return "provider_status_enabled"
        } catch {
            return "provider_status_failed \(String(describing: error))"
        }
    }
}
