// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

import Foundation
import Security

/// Wi-Fi passwords live in the login Keychain as generic-password items
/// (service = `KeychainStore.service`, account = SSID). Nothing else is stored there.
enum KeychainStore {
    static let service = "com.rtl8723be.macos.wifi.network"

    private static func query(_ ssid: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: ssid]
    }

    static func password(for ssid: String) -> String? {
        var q = query(ssid)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    static func save(_ password: String, for ssid: String) -> OSStatus {
        let data = Data(password.utf8)
        let status = SecItemUpdate(query(ssid) as CFDictionary,
                                   [kSecValueData as String: data] as CFDictionary)
        if status != errSecItemNotFound { return status }
        var add = query(ssid)
        add[kSecValueData as String] = data
        add[kSecAttrLabel as String] = "RTL8723BE Wi-Fi: \(ssid)"
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        return SecItemAdd(add as CFDictionary, nil)
    }

    @discardableResult
    static func remove(_ ssid: String) -> OSStatus {
        SecItemDelete(query(ssid) as CFDictionary)
    }
}

/// A network the user joined successfully. The password is NOT here; it is in the Keychain.
struct KnownNetwork: Codable, Identifiable, Hashable {
    var id: String { ssid }
    let ssid: String
    /// Needs a password (kept in the Keychain). False for open networks.
    var secured: Bool
    /// Not visible in scans; joined through "Join Other Network…".
    var hidden: Bool
    var lastJoined: Date
}

/// Metadata about known networks (UserDefaults, no secrets).
enum KnownNetworksStore {
    private static let key = "knownNetworks.v1"

    static func load() -> [KnownNetwork] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let list = try? JSONDecoder().decode([KnownNetwork].self, from: data) else { return [] }
        return list
    }

    static func save(_ list: [KnownNetwork]) {
        if let data = try? JSONEncoder().encode(list) { UserDefaults.standard.set(data, forKey: key) }
    }
}
