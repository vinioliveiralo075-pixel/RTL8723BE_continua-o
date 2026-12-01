// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group
// Adapted from TetherKitNext (Issen Software Group) / TetherKit (c) 2026 TetherKit contributors.

import AppKit
import SwiftUI

/// The panel behind the menu bar icon (HeliPort style): status, a quick network list with
/// lock / signal, connect or disconnect, Join Other Networkâ€¦, the main window and Quit.
struct MenuBarPanel: View {
    @Bindable var model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: Design.Spacing.small) {
            header
            if let error = model.lastJoinError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            if model.driverLoaded {
                networkList
                Divider()
            }
            actions
        }
        .padding(Design.Spacing.medium)
        .frame(width: 320)
        .task {
            if model.driverLoaded, !model.isScanning, !model.isBusy, model.phase != .connecting,
               model.lastScan.map({ Date().timeIntervalSince($0) > 30 }) ?? true {
                await model.scan()
            }
        }
    }

    // MARK: Status

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: Design.Spacing.tight) {
                Image(systemName: model.menuBarSymbol, variableValue: model.phase == .connected ? model.menuBarSignal : nil)
                    .foregroundStyle(Design.accent(for: model.phase))
                Text(model.phase == .connected ? model.ssid : model.phase.label)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                if let duration = model.connectedDuration {
                    Text(Format.duration(duration))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            switch model.phase {
            case .connected:
                Text("\(model.securityLabel) Â· \(model.rssi) dBm Â· channel \(model.channel)")
                    .font(.caption).foregroundStyle(.secondary)
                Text(model.stage == .online ? "\(model.interfaceName) Â· \(model.ipAddress)" : model.stage.label)
                    .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
            case .connecting:
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(model.stage.label).font(.caption).foregroundStyle(.secondary)
                }
            case .noDriver:
                Text("Open the app to load the driver.").font(.caption).foregroundStyle(.secondary)
            default:
                EmptyView()
            }
        }
    }

    // MARK: Network list

    private var networkList: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text("Networks").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Spacer()
                if model.isScanning { ProgressView().controlSize(.mini) }
            }
            if model.quickList.isEmpty {
                Text(model.isScanning ? "Scanningâ€¦" : "No networks found. Scan to look again.")
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.vertical, Design.Spacing.tight)
            } else {
                ScrollView {
                    VStack(spacing: 0) {
                        ForEach(model.quickList.prefix(15)) { network in
                            MenuNetworkRow(model: model, network: network) {
                                model.requestJoin(network)
                                if model.joinRequest != nil { dismiss(); presentMainWindow(openWindow) }
                            }
                        }
                    }
                }
                .frame(maxHeight: 260)
                if model.hiddenNetworkCount > 0 {
                    Text("+ \(model.hiddenNetworkCount) hidden â€” use Join Other Networkâ€¦")
                        .font(.caption2).foregroundStyle(.tertiary)
                }
            }
        }
    }

    // MARK: Actions

    private var actions: some View {
        VStack(alignment: .leading, spacing: Design.Spacing.tight) {
            HStack {
                if model.phase == .connected {
                    Button("Disconnect") { Task { await model.disconnect() } }
                        .tint(.red)
                } else {
                    Button("Connect") {
                        model.userDisconnected = false
                        Task { await model.autoConnect(reason: "menu bar") }
                    }
                    .disabled(model.knownNetworks.isEmpty)
                    .help(model.knownNetworks.isEmpty ? "Join a network first" : "Connect to the best known network")
                }
                Button("Scan") { Task { await model.scan() } }
                Spacer()
                Toggle("Auto-connect", isOn: $model.autoConnectEnabled)
                    .toggleStyle(.checkbox).controlSize(.small)
            }
            .disabled(!model.driverLoaded || model.isScanning || model.isBusy || model.phase == .connecting)
            Button("Join Other Networkâ€¦") {
                model.joinOtherRequested = true
                dismiss()
                presentMainWindow(openWindow)
            }
            .disabled(!model.driverLoaded)
            HStack {
                Button("Open RTL8723BE Wi-Fi") { dismiss(); presentMainWindow(openWindow) }
                Spacer()
                Button("Quit") { NSApp.terminate(nil) }
            }
        }
        .controlSize(.small)
    }
}

private struct MenuNetworkRow: View {
    var model: AppModel
    let network: WiFiNetwork
    let action: () -> Void
    @State private var hovering = false

    private var isCurrent: Bool { model.phase == .connected && network.ssid == model.ssid }

    var body: some View {
        Button(action: action) {
            HStack(spacing: Design.Spacing.tight) {
                Image(systemName: "checkmark")
                    .font(.caption.weight(.bold))
                    .opacity(isCurrent ? 1 : 0)
                    .frame(width: 14)
                Text(network.ssid).lineLimit(1)
                if model.isKnown(network.ssid) {
                    Image(systemName: "key.fill").font(.caption2).foregroundStyle(.tertiary)
                        .help("Password saved in the Keychain")
                }
                Spacer()
                if network.security == UInt8(kRTLSecWpaWpa2Psk.rawValue) {
                    Text("WPA/WPA2").font(.caption2).foregroundStyle(.secondary)
                }
                if network.secured {
                    Image(systemName: "lock.fill").font(.caption2).foregroundStyle(.secondary)
                }
                Image(systemName: "wifi", variableValue: network.signalLevel)
                    .foregroundStyle(network.canJoin ? Color.primary : Color.secondary)
            }
            .padding(.vertical, 4).padding(.horizontal, 6)
            .contentShape(Rectangle())
            .background(hovering && network.canJoin ? Color.accentColor.opacity(0.18) : Color.clear,
                        in: RoundedRectangle(cornerRadius: 6))
        }
        .buttonStyle(.plain)
        .disabled(!network.canJoin || isCurrent || model.isBusy)
        .opacity(network.canJoin ? 1 : 0.5)
        .help(network.joinHelp.isEmpty ? "\(network.securityLabel) Â· \(network.rssi) dBm" : network.joinHelp)
        .onHover { hovering = $0 }
    }
}
