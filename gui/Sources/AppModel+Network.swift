// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

import AppKit

/// Auto-connect, "Join Other Networkâ€¦" and the menu bar helpers. The IPC is untouched: everything
/// here is built on scan / connect / disconnect.
extension AppModel {
    // MARK: Menu bar icon

    /// 0...1 for the variable-value Wi-Fi symbol (-90 dBm â€¦ -45 dBm).
    var menuBarSignal: Double {
        switch phase {
        case .connected: return min(1, max(0.1, (Double(rssi) + 90) / 45))
        case .connecting, .scanning: return 0.35
        default: return 0
        }
    }

    var menuBarSymbol: String {
        switch phase {
        case .noDriver: return "wifi.exclamationmark"
        case .disconnected: return "wifi.slash"
        default: return "wifi"
        }
    }

    /// Strongest BSS per SSID, hidden entries excluded, best first.
    var quickList: [WiFiNetwork] {
        var seen = Set<String>()
        return networks.filter { !$0.ssid.isEmpty && seen.insert($0.ssid).inserted }
    }

    var hiddenNetworkCount: Int { networks.filter { $0.ssid.isEmpty }.count }

    // MARK: Joining from the lists

    /// Open â†’ join now. Known â†’ use the Keychain password. Otherwise ask for one.
    func requestJoin(_ network: WiFiNetwork) {
        guard network.canJoin else { return }
        if network.isOpen {
            Task { await join(network, password: "") }
        } else if let saved = KeychainStore.password(for: network.ssid) {
            Task { await join(network, password: saved) }
        } else {
            joinRequest = network
        }
    }

    // MARK: Join Other Networkâ€¦

    /// Joins by name. The kext connects by BSSID, so the AP is found in a fresh scan: a visible
    /// SSID is used directly; a hidden one is tried against the strongest scan entries that
    /// have no SSID (or the BSSID given by the user).
    @discardableResult
    func joinOther(ssid: String, secured: Bool, password: String, bssid: String?, remember: Bool) async -> Bool {
        lastJoinError = nil
        let name = ssid.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty, name.utf8.count <= Int(RTL8723BE_MAX_SSID_LEN) else {
            lastJoinError = "Enter the network name (up to 32 bytes)."
            return false
        }
        guard !secured || (8...63).contains(password.count) else {
            lastJoinError = "The password must be 8â€“63 characters."
            return false
        }
        await scan()
        let wanted = secured ? password : ""
        var candidates = networks.filter { $0.ssid == name }.sorted { $0.rssi > $1.rssi }
        var hidden = false
        if candidates.isEmpty {
            hidden = true
            let userBSSID = Self.parseBSSID(bssid ?? "")
            if let userBSSID {
                let match = networks.first { $0.bssidBytes == userBSSID }
                candidates = [WiFiNetwork(ssid: name, bssid: Self.mac(Self.tuple(userBSSID)), bssidBytes: userBSSID,
                                          channel: match?.channel ?? 0, rssi: match?.rssi ?? -70,
                                          secured: secured, security: match?.security ?? UInt8(kRTLSecUnknown.rawValue),
                                          joinSupport: match?.joinSupport ?? 0)]
            } else {
                candidates = networks.filter { $0.ssid.isEmpty && $0.isOpen == !secured && $0.canJoin }
                    .sorted { $0.rssi > $1.rssi }.prefix(3).map {
                        WiFiNetwork(ssid: name, bssid: $0.bssid, bssidBytes: $0.bssidBytes, channel: $0.channel,
                                    rssi: $0.rssi, secured: $0.secured, security: $0.security,
                                    joinSupport: $0.joinSupport)
                    }
            }
        }
        guard !candidates.isEmpty else {
            lastJoinError = "â€œ\(name)â€ was not found. For a hidden network, make sure it is in range "
                + "(the scan found no hidden access point of that type) or enter its BSSID under Advanced."
            log("Join Other: \(lastJoinError ?? "")", .error)
            return false
        }
        for candidate in candidates {
            if !hidden {
                if candidate.isOpen == secured { // security mismatch with what the user chose
                    lastJoinError = secured
                        ? "â€œ\(name)â€ is an open network; choose Security: None."
                        : "â€œ\(name)â€ is secured (\(candidate.securityLabel)); choose a password-based security."
                    return false
                }
                if !candidate.canJoin {
                    lastJoinError = "Can't join â€œ\(name)â€: \(candidate.joinHelp)"
                    return false
                }
            }
            if await join(candidate, password: wanted, remember: remember, hidden: hidden,
                          quiet: true) { return true }
            if lastJoinError?.hasPrefix("Blocked") == true { return false }
        }
        return false
    }

    nonisolated static func parseBSSID(_ text: String) -> [UInt8]? {
        let parts = text.split(whereSeparator: { $0 == ":" || $0 == "-" })
        guard parts.count == 6 else { return nil }
        let bytes = parts.compactMap { UInt8($0, radix: 16) }
        return bytes.count == 6 ? bytes : nil
    }

    nonisolated static func tuple(_ b: [UInt8]) -> (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) {
        (b[0], b[1], b[2], b[3], b[4], b[5])
    }

    // MARK: Auto-connect

    func installWakeObserver() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.log("Mac woke from sleep.")
                self.userDisconnected = false
                self.scheduleAutoConnect(after: 4, reason: "wake from sleep")
            }
        }
    }

    func scheduleAutoConnect(after delay: Double, reason: String) {
        guard autoConnectEnabled, !knownNetworks.isEmpty else { return }
        autoConnectTask?.cancel()
        autoConnectTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled else { return }
            await self?.autoConnect(reason: reason)
        }
    }

    /// Tries the best known network: strongest visible one whose saved security still matches
    /// (a known WPA2 network that now shows as open is skipped), then known hidden networks.
    /// Retries the scan a few times because right after wake the radio may not be ready.
    func autoConnect(reason: String) async {
        for attempt in 0..<3 {
            guard autoConnectEnabled, driverLoaded, !userDisconnected, !isBusy else { return }
            if phase == .connected || phase == .connecting { return }
            if attempt == 0 { log("Auto-connect (\(reason))â€¦") }
            await scan()
            guard phase != .connected else { return }

            let known = Dictionary(knownNetworks.map { ($0.ssid, $0) }, uniquingKeysWith: { a, _ in a })
            let visible = networks.filter { n in
                guard let k = known[n.ssid], n.canJoin else { return false }
                return k.secured != n.isOpen
            }
            for network in visible.sorted(by: { $0.rssi > $1.rssi }) {
                guard !userDisconnected else { return }
                let password = known[network.ssid]?.secured == true ? KeychainStore.password(for: network.ssid) : ""
                guard let password else { continue } // password missing from the Keychain
                if await join(network, password: password, quiet: true) { return }
                if lastJoinError?.hasPrefix("Blocked") == true { return }
            }
            let hiddenKnown = knownNetworks.filter { k in k.hidden && !networks.contains(where: { n in n.ssid == k.ssid }) }
            for k in hiddenKnown {
                guard !userDisconnected else { return }
                let password = k.secured ? KeychainStore.password(for: k.ssid) : ""
                guard let password else { continue }
                if await joinOther(ssid: k.ssid, secured: k.secured, password: password, bssid: nil,
                                   remember: false) { return }
            }
            if attempt < 2 { try? await Task.sleep(for: .seconds(5)) }
        }
        log("Auto-connect: no known network available.")
    }
}
