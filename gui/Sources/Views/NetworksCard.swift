// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

import SwiftUI

/// Nearby networks from the last scan; click one to join.
struct NetworksCard: View {
    @Bindable var model: AppModel

    var body: some View {
        Card(title: "Nearby networks", systemImage: "wifi",
             accessory: AnyView(accessory)) {
            if model.networks.isEmpty {
                empty
            } else {
                VStack(spacing: 0) {
                    ForEach(model.networks) { network in
                        NetworkRow(network: network,
                                   isCurrent: model.phase == .connected && network.bssid == model.bssid,
                                   isKnown: model.isKnown(network.ssid),
                                   join: { model.requestJoin(network) },
                                   forget: { model.forget(network.ssid) },
                                   disconnect: { Task { await model.disconnect() } })
                        if network.id != model.networks.last?.id {
                            Divider().padding(.leading, 40)
                        }
                    }
                }
            }
        }
    }

    private var accessory: some View {
        HStack(spacing: Design.Spacing.small) {
            if let last = model.lastScan {
                Text("Updated \(last.formatted(date: .omitted, time: .shortened))")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
            Button("Join Other…") { model.joinOtherRequested = true }
                .controlSize(.small)
                .disabled(model.isBusy)
            Button {
                Task { await model.scan() }
            } label: {
                if model.isScanning {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .buttonStyle(.borderless)
            .disabled(model.isScanning)
            .help("Scan again")
        }
    }

    private var empty: some View {
        VStack(spacing: Design.Spacing.small) {
            Image(systemName: model.isScanning ? "antenna.radiowaves.left.and.right" : "wifi.exclamationmark")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(.secondary)
                .symbolEffect(.variableColor.iterative, isActive: model.isScanning)
            Text(model.isScanning ? "Scanning…" : "No networks yet")
                .font(.title3.weight(.semibold))
            Text("The first scan also picks the antenna that hears best (about 3 seconds).")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            if !model.isScanning {
                Button("Scan") { Task { await model.scan() } }
                    .primaryActionButtonStyle()
                    .padding(.top, Design.Spacing.tight)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, Design.Spacing.large)
    }
}

private struct NetworkRow: View {
    let network: WiFiNetwork
    let isCurrent: Bool
    let isKnown: Bool
    let join: () -> Void
    let forget: () -> Void
    let disconnect: () -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: Design.Spacing.small) {
            Image(systemName: "wifi", variableValue: network.signalLevel)
                .font(.title3)
                .foregroundStyle(isCurrent ? Color.green : Color.accentColor)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    Text(network.displayName)
                        .font(.body.weight(isCurrent ? .semibold : .regular))
                    if isKnown {
                        Image(systemName: "key.fill").font(.caption2).foregroundStyle(.tertiary)
                            .help("Password saved in the Keychain")
                    }
                    if network.secured {
                        Image(systemName: "lock.fill")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                Text("\(network.securityLabel) · Channel \(network.channel) · \(network.rssi) dBm · \(network.bssid)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if isCurrent {
                StatusBadge(text: "Connected", color: .green)
                Button("Disconnect", action: disconnect)
                    .secondaryActionButtonStyle()
                    .controlSize(.small)
            } else if hovering {
                Button("Join", action: join)
                    .secondaryActionButtonStyle()
                    .controlSize(.small)
                    .disabled(!network.canJoin)
                    .help(network.joinHelp)
            }
        }
        .padding(.vertical, Design.Spacing.tight)
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .contextMenu {
            if isKnown { Button("Forget This Network") { forget() } }
        }
        .onTapGesture(count: 2) { if !isCurrent && network.canJoin { join() } }
    }
}

struct JoinSheet: View {
    let network: WiFiNetwork
    let join: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: Design.Spacing.medium) {
            HStack(spacing: Design.Spacing.small) {
                Image(systemName: "wifi", variableValue: network.signalLevel)
                    .font(.largeTitle)
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Join “\(network.displayName)”")
                        .font(.headline)
                    Text("\(network.securityLabel) · channel \(network.channel)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            SecureField("Password", text: $password)
                .textFieldStyle(.roundedBorder)
                .onSubmit(submit)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Join", action: submit)
                    .primaryActionButtonStyle()
                    .keyboardShortcut(.defaultAction)
                    .disabled(password.count < 8 || password.count > 63)
            }
        }
        .padding(Design.Spacing.large)
        .frame(width: 380)
    }

    private func submit() {
        guard (8...63).contains(password.count) else { return }
        join(password)
        dismiss()
    }
}
