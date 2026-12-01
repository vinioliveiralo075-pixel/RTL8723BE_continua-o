// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

#include "RTL8723BE_rsn.hpp"

namespace rtl_rsn {

namespace {

constexpr uint8_t kCipherUsable = kCipherWep40 | kCipherWep104 | kCipherTkip | kCipherCcmp;

constexpr uint8_t kTagRsn    = 48;
constexpr uint8_t kTagVendor = 221;

constexpr uint16_t kCapEss        = 0x0001;
constexpr uint16_t kCapPrivacy    = 0x0010;
constexpr uint16_t kCapShortPre   = 0x0020;
constexpr uint16_t kCapShortSlot  = 0x0400;

inline uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }

void clear(RsnInfo &r) {
    r.present = false;
    r.group = kCipherNone;
    r.pairwise = kCipherNone;
    r.akm = kAkmNone;
    r.caps = 0;
}

bool oui_is(const uint8_t *s, uint8_t b0, uint8_t b1, uint8_t b2) {
    return s[0] == b0 && s[1] == b1 && s[2] == b2;
}

// Cipher suite selector (OUI + type). The WPA vendor IE uses 00:50:F2, the RSN
// IE uses 00:0F:AC; the type numbers for WEP40/TKIP/CCMP/WEP104 are the same.
// Type 0 ("use group cipher") is reported as kCipherNone and handled by the caller.
uint8_t cipher_from_suite(const uint8_t *s, bool wpaVendor) {
    const bool ok = wpaVendor ? oui_is(s, 0x00, 0x50, 0xF2) : oui_is(s, 0x00, 0x0F, 0xAC);
    if (!ok) return kCipherOther;
    switch (s[3]) {
    case 0: return kCipherNone;
    case 1: return kCipherWep40;
    case 2: return kCipherTkip;
    case 4: return kCipherCcmp;
    case 5: return kCipherWep104;
    default: return kCipherOther;
    }
}

uint8_t akm_from_suite(const uint8_t *s, bool wpaVendor) {
    if (wpaVendor) {
        if (!oui_is(s, 0x00, 0x50, 0xF2)) return kAkmOther;
        if (s[3] == 1) return kAkm8021X;
        if (s[3] == 2) return kAkmPsk;
        return kAkmOther;
    }
    if (!oui_is(s, 0x00, 0x0F, 0xAC)) return kAkmOther;
    switch (s[3]) {
    case 1: case 3: case 5: return kAkm8021X;   // 802.1X, FT-802.1X, 802.1X-SHA256
    case 2: return kAkmPsk;
    case 4: case 6: return kAkmPskOther;        // FT-PSK, PSK-SHA256
    case 8: case 9: return kAkmSae;             // SAE, FT-SAE
    default: return kAkmOther;
    }
}

// Shared body parser. `off` is the offset of the group cipher suite.
bool parse_suites(const uint8_t *body, size_t len, size_t off, bool wpaVendor, RsnInfo &out) {
    // Defaults the standards give for omitted fields.
    uint8_t group = wpaVendor ? kCipherTkip : kCipherCcmp;
    uint8_t pairwise = wpaVendor ? kCipherTkip : kCipherCcmp;
    uint8_t akm = kAkm8021X;
    uint16_t caps = 0;

    if (off < len) {
        if (len - off < 4) return false;
        group = cipher_from_suite(body + off, wpaVendor);
        if (group == kCipherNone) return false; // "use group" is not valid as group suite
        off += 4;

        if (off < len) {
            if (len - off < 2) return false;
            const size_t count = le16(body + off);
            off += 2;
            if (count == 0 || count > (len - off) / 4) return false;
            pairwise = kCipherNone;
            for (size_t i = 0; i < count; ++i, off += 4) {
                const uint8_t c = cipher_from_suite(body + off, wpaVendor);
                pairwise |= (c == kCipherNone) ? group : c; // "use group cipher"
            }

            if (off < len) {
                if (len - off < 2) return false;
                const size_t acount = le16(body + off);
                off += 2;
                if (acount == 0 || acount > (len - off) / 4) return false;
                akm = kAkmNone;
                for (size_t i = 0; i < acount; ++i, off += 4) {
                    akm |= akm_from_suite(body + off, wpaVendor);
                }
                if (!wpaVendor && len - off >= 2) caps = le16(body + off);
                // Anything after the capabilities (PMKID list, group mgmt suite) is ignored.
            }
        }
    }

    out.present = true;
    out.group = group;
    out.pairwise = pairwise;
    out.akm = akm;
    out.caps = caps;
    return true;
}

} // namespace

bool parse_rsn_ie(const uint8_t *body, size_t len, RsnInfo &out) {
    clear(out);
    if (!body || len < 2) return false;
    if (le16(body) != 1) return false; // RSN version
    RsnInfo tmp;
    clear(tmp);
    if (!parse_suites(body, len, 2, false, tmp)) return false;
    out = tmp;
    return true;
}

bool parse_wpa_ie(const uint8_t *body, size_t len, RsnInfo &out) {
    clear(out);
    // 00:50:F2 + type 1 + version(2)
    if (!body || len < 6) return false;
    if (!oui_is(body, 0x00, 0x50, 0xF2) || body[3] != 0x01) return false;
    if (le16(body + 4) != 1) return false;
    RsnInfo tmp;
    clear(tmp);
    if (!parse_suites(body, len, 6, true, tmp)) return false;
    out = tmp;
    return true;
}

uint8_t classify(const SecurityInfo &info) {
    const bool rsnPsk = info.rsn.present && (info.rsn.akm & (kAkmPsk | kAkmPskOther)) != 0;
    if (info.rsn.present) {
        if (rsnPsk) {
            const bool wpaPsk = info.wpa.present && (info.wpa.akm & kAkmPsk) != 0;
            return wpaPsk ? kSecWpaWpa2Psk : kSecWpa2Psk;
        }
        if (info.rsn.akm & kAkmSae) return kSecWpa3Sae;
        if (info.rsn.akm & kAkm8021X) return kSecEnterprise;
        return kSecUnknown;
    }
    if (info.wpa.present) {
        if (info.wpa.akm & kAkmPsk) return kSecWpaPsk;
        if (info.wpa.akm & kAkm8021X) return kSecEnterprise;
        return kSecUnknown;
    }
    if (info.malformed) return kSecUnknown;
    return info.privacy ? kSecWep : kSecOpen;
}

void analyze_ies(const uint8_t *ies, size_t len, bool privacy, SecurityInfo &out) {
    out.privacy = privacy;
    out.malformed = false;
    clear(out.rsn);
    clear(out.wpa);
    out.type = kSecUnknown;

    if (ies) {
        size_t off = 0;
        while (off + 2 <= len) {
            const uint8_t tag = ies[off];
            const size_t l = ies[off + 1];
            off += 2;
            if (l > len - off) break; // truncated element: stop, never read past the buffer
            const uint8_t *body = ies + off;

            if (tag == kTagRsn) {
                if (!out.rsn.present) {
                    if (!parse_rsn_ie(body, l, out.rsn)) out.malformed = true;
                }
            } else if (tag == kTagVendor && l >= 4 && oui_is(body, 0x00, 0x50, 0xF2) && body[3] == 0x01) {
                if (!out.wpa.present) {
                    if (!parse_wpa_ie(body, l, out.wpa)) out.malformed = true;
                }
            }
            off += l;
        }
    }
    out.type = classify(out);
}

const char *security_name(uint8_t type) {
    return rtl8723be_security_name(type);
}

DriverSupport current_driver_support() {
    DriverSupport s;
    s.open = true;
    s.group = (uint8_t)(kCipherCcmp | kCipherTkip);   // TKIP group key in software (step 3)
    s.pairwise = kCipherCcmp;
    return s;
}

SelectResult select_profile(const SecurityInfo &info, const DriverSupport &support, JoinProfile &out) {
    out.type = kSecUnknown;
    out.group = kCipherNone;
    out.pairwise = kCipherNone;
    out.akm = kAkmNone;
    out.needs_rsn_ie = false;
    out.needs_handshake = false;

    const uint8_t type = classify(info);
    switch (type) {
    case kSecOpen:
        if (!support.open) return kSelectUnsupportedOpen;
        out.type = kSecOpen;
        return kSelectOk;
    case kSecWep:        return kSelectUnsupportedWep;
    case kSecWpaPsk:     return kSelectUnsupportedWpa1Only;
    case kSecEnterprise: return kSelectUnsupportedEnterprise;
    case kSecWpa3Sae:    return kSelectUnsupportedSae;
    case kSecWpa2Psk:
    case kSecWpaWpa2Psk:
        break;
    default:
        return kSelectMalformed;
    }

    // WPA2-only and mixed networks are both joined through the RSN IE.
    const RsnInfo &rsn = info.rsn;
    if (rsn.caps & kRsnCapMfpRequired) return kSelectUnsupportedPmfRequired;
    if (!(rsn.akm & kAkmPsk)) return kSelectUnsupportedAkm;

    // The client must mirror the AP's group cipher.
    if (!(rsn.group & support.group & kCipherUsable)) return kSelectUnsupportedGroupCipher;

    const uint8_t usable = rsn.pairwise & support.pairwise & kCipherUsable;
    uint8_t pairwise;
    if (usable & kCipherCcmp) pairwise = kCipherCcmp;
    else if (usable & kCipherTkip) pairwise = kCipherTkip;
    else return kSelectUnsupportedPairwiseCipher;

    out.type = kSecWpa2Psk;
    out.group = rsn.group;
    out.pairwise = pairwise;
    out.akm = kAkmPsk;
    out.needs_rsn_ie = true;
    out.needs_handshake = true;
    return kSelectOk;
}

const char *select_result_name(SelectResult r) {
    return rtl8723be_join_support_text((uint8_t)r);
}

void scan_security(const uint8_t *ies, size_t len, bool privacy,
                   const DriverSupport &support, ScanSecurity &out) {
    SecurityInfo info;
    analyze_ies(ies, len, privacy, info);

    // The RSN IE describes what a WPA2 client will use; fall back to the WPA vendor IE.
    const RsnInfo *src = info.rsn.present ? &info.rsn : (info.wpa.present ? &info.wpa : nullptr);

    JoinProfile profile;
    out.security = info.type;
    out.join_support = (uint8_t)select_profile(info, support, profile);
    out.group = src ? src->group : (uint8_t)kCipherNone;
    out.pairwise = src ? src->pairwise : (uint8_t)kCipherNone;
    out.akm = src ? src->akm : (uint8_t)kAkmNone;
    out.rsn_caps = info.rsn.present ? info.rsn.caps : (uint16_t)0;
    out.is_wpa2 = (info.type == kSecWpa2Psk || info.type == kSecWpaWpa2Psk) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Connect planning
// ---------------------------------------------------------------------------

static void make_open_profile(JoinProfile &p) {
    p.type = kSecOpen;
    p.group = kCipherNone;
    p.pairwise = kCipherNone;
    p.akm = kAkmNone;
    p.needs_rsn_ie = false;
    p.needs_handshake = false;
}

ConnectDecision plan_connect(size_t ssidLen, size_t passphraseLen, const ApHint &hint,
                             const DriverSupport &support, ConnectPlan &out) {
    make_open_profile(out.profile);
    out.derive_pmk = false;
    out.ignore_passphrase = false;

    if (ssidLen == 0) return kConnectNoSsid;

    const bool knownOpen = hint.known && hint.security == kSecOpen;

    if (passphraseLen == 0) {
        if (hint.known && !knownOpen) return kConnectNeedPassphrase;
        if (!support.open) return kConnectOpenUnsupported;
        return kConnectOk;                                  // open profile already filled in
    }

    if (knownOpen) {
        if (!support.open) return kConnectOpenUnsupported;
        out.ignore_passphrase = true;
        return kConnectOk;
    }

    if (passphraseLen < 8 || passphraseLen > 63) return kConnectBadPassphraseLength;

    // WPA2-PSK. Mirror the AP's group cipher when we can receive it, otherwise CCMP.
    const uint8_t usableGroup = (uint8_t)(support.group & kCipherUsable);
    const uint8_t group = (hint.known && (hint.group & usableGroup)) ? hint.group : (uint8_t)kCipherCcmp;
    uint8_t pairwise = kCipherCcmp;
    if (hint.known && !(hint.pairwise & kCipherCcmp) && (hint.pairwise & support.pairwise & kCipherTkip)) {
        pairwise = kCipherTkip;
    }

    out.profile.type = kSecWpa2Psk;
    out.profile.group = group;
    out.profile.pairwise = pairwise;
    out.profile.akm = kAkmPsk;
    out.profile.needs_rsn_ie = true;
    out.profile.needs_handshake = true;
    out.derive_pmk = true;
    return kConnectOk;
}

const char *connect_decision_name(ConnectDecision d) {
    switch (d) {
    case kConnectOk:                   return "ok";
    case kConnectNoSsid:               return "empty SSID";
    case kConnectNeedPassphrase:       return "this network is secured: a passphrase is required";
    case kConnectBadPassphraseLength:  return "WPA2 passphrase must be 8 to 63 characters";
    case kConnectOpenUnsupported:      return "open networks not supported";
    }
    return "unknown";
}

// ---------------------------------------------------------------------------
// Data path policy
// ---------------------------------------------------------------------------

RxDataAction classify_rx_data(const JoinProfile &profile, bool authorized, bool isProtected, bool isEapol,
                              bool groupAddressed) {
    if (isProtected) {
        // Protected frames only make sense with keys; an open profile has none.
        if (!profile.needs_handshake || !authorized) return kRxDrop;
        const uint8_t cipher = rx_cipher(profile, groupAddressed);
        if (cipher == kCipherCcmp) return kRxDecryptCcmp;
        // TKIP is implemented for the group key only; a TKIP pairwise frame is never accepted.
        if (cipher == kCipherTkip && groupAddressed) return kRxDecryptTkip;
        return kRxDrop;
    }
    if (isEapol) {
        // 802.1X key frames drive the handshake; an open profile never answers them.
        return profile.needs_handshake ? kRxEapol : kRxDrop;
    }
    // Other unprotected data is delivered only on an open link.
    return (!profile.needs_handshake && authorized) ? kRxPlain : kRxDrop;
}

TxDataAction classify_tx_data(const JoinProfile &profile, bool authorized) {
    if (!authorized) return kTxDrop;
    if (!profile.needs_handshake) return kTxPlain;
    return tx_cipher(profile) == kCipherCcmp ? kTxProtect : kTxDrop;
}

uint8_t rx_cipher(const JoinProfile &profile, bool groupAddressed) {
    if (!profile.needs_handshake) return kCipherNone;
    return groupAddressed ? profile.group : profile.pairwise;
}

uint8_t tx_cipher(const JoinProfile &profile) {
    return profile.needs_handshake ? profile.pairwise : (uint8_t)kCipherNone;
}

size_t build_open_data_frame(const uint8_t bssid[6], const uint8_t sa[6], const uint8_t da[6],
                             uint16_t ethertype, const uint8_t *payload, size_t payloadLen,
                             uint8_t *out, size_t cap) {
    const size_t total = 26 + 8 + payloadLen;
    if (!out || !bssid || !sa || !da || (payloadLen && !payload)) return 0;
    if (payloadLen > cap || total > cap) return 0;

    out[0] = 0x88;                 // QoS Data
    out[1] = 0x01;                 // To-DS, not Protected
    out[2] = 0x00; out[3] = 0x00;  // duration
    for (size_t i = 0; i < 6; ++i) {
        out[4 + i] = bssid[i];     // addr1: receiver (AP)
        out[10 + i] = sa[i];       // addr2: transmitter (us)
        out[16 + i] = da[i];       // addr3: destination
    }
    out[22] = 0x00; out[23] = 0x00; // sequence control (hardware fills it)
    out[24] = 0x00; out[25] = 0x00; // QoS control
    out[26] = 0xAA; out[27] = 0xAA; out[28] = 0x03;
    out[29] = 0x00; out[30] = 0x00; out[31] = 0x00;
    out[32] = (uint8_t)(ethertype >> 8);
    out[33] = (uint8_t)(ethertype & 0xFF);
    for (size_t i = 0; i < payloadLen; ++i) out[34 + i] = payload[i];
    return total;
}

JoinProfile default_profile() {
    JoinProfile p;
    p.type = kSecWpa2Psk;
    p.group = kCipherCcmp;
    p.pairwise = kCipherCcmp;
    p.akm = kAkmPsk;
    p.needs_rsn_ie = true;
    p.needs_handshake = true;
    return p;
}

size_t build_assoc_request(const JoinProfile &profile, const uint8_t bssid[6], const uint8_t sa[6],
                           const char *ssid, size_t ssidLen, uint8_t *out, size_t cap) {
    static const uint8_t rates[] = {0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24};
    static const uint8_t extRates[] = {0x32, 0x04, 0x30, 0x48, 0x60, 0x6C};
    if (!out || !bssid || !sa || !ssid || ssidLen == 0 || ssidLen > 32) return 0;

    const size_t base = 24 + 2 + 2 + 2 + ssidLen + sizeof(rates) + sizeof(extRates);
    const size_t need = base + (profile.needs_rsn_ie ? kMaxRsnIeLen : 0);
    if (need > cap) return 0;

    size_t pos = 0;
    out[pos++] = 0x00; out[pos++] = 0x00; out[pos++] = 0x00; out[pos++] = 0x00;
    for (size_t i = 0; i < 6; ++i) out[pos + i] = bssid[i];
    pos += 6;
    for (size_t i = 0; i < 6; ++i) out[pos + i] = sa[i];
    pos += 6;
    for (size_t i = 0; i < 6; ++i) out[pos + i] = bssid[i];
    pos += 6;
    out[pos++] = 0x00; out[pos++] = 0x00;                       // sequence control
    const uint16_t capab = assoc_capability(profile);
    out[pos++] = (uint8_t)(capab & 0xFF); out[pos++] = (uint8_t)(capab >> 8);
    out[pos++] = 0x0A; out[pos++] = 0x00;                       // listen interval
    out[pos++] = 0x00; out[pos++] = (uint8_t)ssidLen;
    for (size_t i = 0; i < ssidLen; ++i) out[pos + i] = (uint8_t)ssid[i];
    pos += ssidLen;
    for (size_t i = 0; i < sizeof(rates); ++i) out[pos + i] = rates[i];
    pos += sizeof(rates);
    for (size_t i = 0; i < sizeof(extRates); ++i) out[pos + i] = extRates[i];
    pos += sizeof(extRates);
    if (profile.needs_rsn_ie) {
        const size_t n = build_rsn_ie(profile, out + pos, cap - pos);
        if (n == 0) return 0;
        pos += n;
    }
    return pos;
}

// ---------------------------------------------------------------------------
// Handshake helpers
// ---------------------------------------------------------------------------

size_t gtk_length_for_cipher(uint8_t group_cipher) {
    if (group_cipher == kCipherCcmp) return 16;
    if (group_cipher == kCipherTkip) return 32;
    return 0;
}

void parse_key_data(const uint8_t *data, size_t len, uint8_t group_cipher, KeyDataInfo &out) {
    out.rsn_ie = 0;
    out.rsn_ie_len = 0;
    out.gtk_found = false;
    out.gtk_bad_len = false;
    out.gtk_id = 0;
    out.gtk_tx = false;
    out.gtk_len = 0;
    for (size_t i = 0; i < kGtkMaxLen; ++i) out.gtk[i] = 0;
    if (!data) return;

    const size_t want = gtk_length_for_cipher(group_cipher);
    size_t off = 0;
    while (off + 2 <= len) {
        const uint8_t id = data[off];
        const size_t l = data[off + 1];
        if (id == 0xDD && l == 0) break;                 // key data padding
        if (off + 2 + l > len) break;                    // truncated element
        const uint8_t *body = data + off + 2;
        if (id == 0x30 && !out.rsn_ie) {
            out.rsn_ie = data + off;
            out.rsn_ie_len = 2 + l;
        } else if (id == 0xDD && l >= 6 && body[0] == 0x00 && body[1] == 0x0F && body[2] == 0xAC &&
                   body[3] == 0x01 && !out.gtk_found) {
            const size_t gl = l - 6;                     // OUI(3) + type(1) + keyid/tx(1) + reserved(1)
            if (want != 0 && gl == want) {
                out.gtk_found = true;
                out.gtk_id = (uint8_t)(body[4] & 0x03);
                out.gtk_tx = (body[4] & 0x04) != 0;
                out.gtk_len = gl;
                for (size_t i = 0; i < gl; ++i) out.gtk[i] = body[6 + i];
            } else {
                out.gtk_bad_len = true;
            }
        }
        off += 2 + l;
    }
}

M3Check check_m3_rsn_ie(const uint8_t *baseline, size_t baseline_len, const uint8_t *m3_rsn, size_t m3_rsn_len) {
    if (!baseline || baseline_len == 0) return kM3NoBaseline;
    if (!m3_rsn || m3_rsn_len == 0) return kM3MissingRsn;
    if (m3_rsn_len != baseline_len) return kM3Mismatch;
    uint8_t diff = 0;
    for (size_t i = 0; i < baseline_len; ++i) diff |= (uint8_t)(baseline[i] ^ m3_rsn[i]);
    return diff == 0 ? kM3Ok : kM3Mismatch;
}

const char *m3_check_name(M3Check c) {
    switch (c) {
    case kM3Ok:          return "RSN IE in message 3 matches the AP's Beacon/Probe Response";
    case kM3NoBaseline:  return "no stored Beacon RSN IE to compare (check skipped)";
    case kM3MissingRsn:  return "message 3 carries no RSN IE";
    case kM3Mismatch:    return "RSN IE in message 3 differs from the Beacon/Probe Response";
    }
    return "unknown";
}

bool find_rsn_ie(const uint8_t *ies, size_t len, const uint8_t **ie, size_t *ie_len) {
    if (!ies) return false;
    size_t off = 0;
    while (off + 2 <= len) {
        const size_t l = ies[off + 1];
        if (off + 2 + l > len) return false;
        if (ies[off] == 48) {
            if (ie) *ie = ies + off;
            if (ie_len) *ie_len = 2 + l;
            return true;
        }
        off += 2 + l;
    }
    return false;
}

bool record_mic_failure(MicFailureTracker &t, uint32_t now_sec) {
    if (t.have && (uint32_t)(now_sec - t.last_sec) <= kCountermeasureSeconds) {
        t.have = false;
        return true;
    }
    t.have = true;
    t.last_sec = now_sec;
    return false;
}

namespace {

// RSN cipher suite type for a single CipherBit, or 0 if it cannot be advertised.
uint8_t rsn_suite_type(uint8_t cipher) {
    switch (cipher) {
    case kCipherWep40:  return 1;
    case kCipherTkip:   return 2;
    case kCipherCcmp:   return 4;
    case kCipherWep104: return 5;
    default:            return 0;
    }
}

} // namespace

size_t build_rsn_ie(const JoinProfile &profile, uint8_t *out, size_t cap) {
    if (!out || !profile.needs_rsn_ie || profile.type != kSecWpa2Psk) return 0;
    if (profile.akm != kAkmPsk) return 0;
    const uint8_t g = rsn_suite_type(profile.group);
    const uint8_t p = rsn_suite_type(profile.pairwise);
    if (g == 0 || p == 0) return 0;
    if (profile.pairwise != kCipherTkip && profile.pairwise != kCipherCcmp) return 0;
    if (cap < kMaxRsnIeLen) return 0;

    const uint8_t ie[kMaxRsnIeLen] = {
        kTagRsn, 0x14,              // element id, 20 bytes follow
        0x01, 0x00,                 // version 1
        0x00, 0x0F, 0xAC, g,        // group cipher suite
        0x01, 0x00,                 // pairwise suite count
        0x00, 0x0F, 0xAC, p,        // pairwise cipher suite
        0x01, 0x00,                 // AKM suite count
        0x00, 0x0F, 0xAC, 0x02,     // AKM: PSK
        0x00, 0x00,                 // RSN capabilities
    };
    for (size_t i = 0; i < kMaxRsnIeLen; ++i) out[i] = ie[i];
    return kMaxRsnIeLen;
}

uint16_t assoc_capability(const JoinProfile &profile) {
    uint16_t cap = (uint16_t)(kCapEss | kCapShortPre | kCapShortSlot);
    if (profile.type != kSecOpen) cap = (uint16_t)(cap | kCapPrivacy);
    return cap;
}

} // namespace rtl_rsn
