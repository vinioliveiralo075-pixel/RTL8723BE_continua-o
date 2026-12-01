// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

import SwiftUI

/// "Join Other Network…": SSID + security + password, for hidden networks or ones out of the list.
struct JoinOtherSheet: View {
    @Bindable var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var ssid = ""
    @State private var secured = true
    @State private var password = ""
    @State private var bssid = ""
    @State private var remember = true
    @State private var working = false

    private var valid: Bool {
        !ssid.trimmingCharacters(in: .whitespaces).isEmpty
            && (!secured || (8...63).contains(password.count))
            && (bssid.isEmpty || AppModel.parseBSSID(bssid) != nil)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Design.Spacing.medium) {
            Label("Join Other Network", systemImage: "wifi.circle")
                .font(.headline)
            Form {
                TextField("Network name", text: $ssid)
                Picker("Security", selection: $secured) {
                    Text("None (open)").tag(false)
                    Text("WPA2 / WPA-WPA2 Personal").tag(true)
                }
                if secured {
                    SecureField("Password", text: $password)
                }
                Toggle("Remember this network (Keychain)", isOn: $remember)
                DisclosureGroup("Advanced") {
                    TextField("BSSID (optional)", text: $bssid, prompt: Text("aa:bb:cc:dd:ee:ff"))
                    Text("A hidden network is looked for in the scan by its strongest access points. "
                         + "Give the BSSID if there are several.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .formStyle(.columns)
            .disabled(working)

            if working {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text(model.stage == .idle ? "Scanning and joining…" : model.stage.label)
                        .font(.callout).foregroundStyle(.secondary)
                }
            } else if let error = model.lastJoinError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Join") { submit() }
                    .primaryActionButtonStyle()
                    .keyboardShortcut(.defaultAction)
                    .disabled(!valid || working || model.isBusy)
            }
        }
        .padding(Design.Spacing.large)
        .frame(width: 420)
        .onAppear { model.lastJoinError = nil }
    }

    private func submit() {
        working = true
        Task {
            let ok = await model.joinOther(ssid: ssid, secured: secured, password: password,
                                           bssid: bssid.isEmpty ? nil : bssid, remember: remember)
            working = false
            if ok { dismiss() }
        }
    }
}
