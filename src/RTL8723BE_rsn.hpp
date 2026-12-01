// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

// Pure 802.11 security-capability logic: parse the RSN (tag 48) and WPA vendor
// (tag 221, 00:50:F2:01) information elements of a beacon/probe response,
// classify the network, choose a join profile the driver supports, and build
// the RSN IE / capability field for the association request.
//
// This module has no IOKit, no kernel headers and no libc dependency, so the
// same file builds into the kext and into the host-side tests (`make test-rsn`).
//
// STEP 0 STATUS: nothing in the driver calls this yet. The WPA2-PSK/CCMP output
// is pinned byte-for-byte to the RSN IE that RTL8723BE::buildRsnIE() emits today
// (see kGoldenWpa2PskCcmpRsnIe in tests/test_rsn.cpp).

#ifndef _RTL8723BE_RSN_HPP_
#define _RTL8723BE_RSN_HPP_

#include <stdint.h>
#include <stddef.h>

#include "RTL8723BE_ipc.h"   // shared enum values and names (plain C, no kernel headers)

namespace rtl_rsn {

// ---------------------------------------------------------------------------
// Cipher and AKM bit masks
// ---------------------------------------------------------------------------
// The bit values are part of the IPC ABI and come from RTL8723BE_ipc.h.
enum CipherBit : uint8_t {
    kCipherNone   = 0,
    kCipherWep40  = RTL8723BE_CIPHER_WEP40,
    kCipherWep104 = RTL8723BE_CIPHER_WEP104,
    kCipherTkip   = RTL8723BE_CIPHER_TKIP,
    kCipherCcmp   = RTL8723BE_CIPHER_CCMP,
    kCipherOther  = RTL8723BE_CIPHER_OTHER,   // unknown OUI/suite type: present but unusable
};

enum AkmBit : uint8_t {
    kAkmNone      = 0,
    kAkm8021X     = RTL8723BE_AKM_8021X,      // 00-0F-AC:1 (and :3 FT-802.1X, :5 802.1X-SHA256)
    kAkmPsk       = RTL8723BE_AKM_PSK,        // 00-0F-AC:2 only (SHA-1 KDF, HMAC-SHA1-AES MIC)
    kAkmPskOther  = RTL8723BE_AKM_PSK_OTHER,  // PSK variants the driver cannot run: FT-PSK, PSK-SHA256
    kAkmSae       = RTL8723BE_AKM_SAE,        // 00-0F-AC:8 (WPA3-Personal)
    kAkmOther     = RTL8723BE_AKM_OTHER,      // anything else (OWE, unknown OUI, ...)
};

// RSN capabilities field (little endian on the air).
constexpr uint16_t kRsnCapMfpRequired = 0x0040;
constexpr uint16_t kRsnCapMfpCapable  = 0x0080;

// ---------------------------------------------------------------------------
// Network security type. The values are copied verbatim into the IPC structs
// (RTL8723BEDiscoveredAP.security, RTL8723BEStatus.security) and come from
// RTL8723BE_ipc.h, so they cannot drift from what the CLI and app read.
// ---------------------------------------------------------------------------
enum SecurityType : uint8_t {
    kSecOpen         = kRTLSecOpen,
    kSecWep          = kRTLSecWep,
    kSecWpaPsk       = kRTLSecWpaPsk,        // WPA1 only
    kSecWpa2Psk      = kRTLSecWpa2Psk,       // RSN only (includes WPA2/WPA3 transition networks)
    kSecWpaWpa2Psk   = kRTLSecWpaWpa2Psk,    // both IEs present ("mixed mode")
    kSecEnterprise   = kRTLSecEnterprise,    // 802.1X
    kSecWpa3Sae      = kRTLSecWpa3Sae,       // SAE only
    kSecUnknown      = kRTLSecUnknown,       // malformed or unsupported advertisement
};

// ---------------------------------------------------------------------------
// Parsed information elements
// ---------------------------------------------------------------------------
struct RsnInfo {
    bool     present;      // a well-formed IE of this kind was found
    uint8_t  group;        // a single CipherBit (kCipherNone if absent)
    uint8_t  pairwise;     // mask of CipherBit
    uint8_t  akm;          // mask of AkmBit
    uint16_t caps;         // RSN capabilities (0 for the WPA vendor IE)
};

struct SecurityInfo {
    bool     privacy;      // capability Privacy bit (0x0010)
    bool     malformed;    // an RSN or WPA IE was seen but could not be parsed
    RsnInfo  rsn;          // tag 48
    RsnInfo  wpa;          // tag 221, OUI 00:50:F2 type 1
    uint8_t  type;         // SecurityType
};

// Parse the body of an RSN IE (the bytes after tag and length). Fields the
// standard marks optional take their default when omitted (pairwise CCMP,
// AKM 802.1X). Returns false on any length inconsistency and leaves `out`
// with present == false.
bool parse_rsn_ie(const uint8_t *body, size_t len, RsnInfo &out);

// Parse the body of a WPA vendor IE (OUI 00:50:F2, type 1, version 1, ...).
bool parse_wpa_ie(const uint8_t *body, size_t len, RsnInfo &out);

// Walk the information elements of a management frame body (everything after
// the fixed beacon/probe fields), fill `out` and classify it. `privacy` is the
// capability Privacy bit. Always bounds-checked; never reads past `ies + len`.
void analyze_ies(const uint8_t *ies, size_t len, bool privacy, SecurityInfo &out);

// Classify already-parsed elements into a SecurityType.
uint8_t classify(const SecurityInfo &info);

// Short human-readable label for CLI/GUI: "OPEN", "WEP", "WPA-PSK", "WPA2-PSK",
// "WPA/WPA2-PSK", "802.1X", "WPA3-SAE", "UNKNOWN". Same strings as
// rtl8723be_security_name() in RTL8723BE_ipc.h (this simply forwards to it).
const char *security_name(uint8_t type);

// ---------------------------------------------------------------------------
// Join profile selection
// ---------------------------------------------------------------------------

// What the driver can do right now. Growing support later is a matter of
// setting more bits here; the selection logic does not change.
struct DriverSupport {
    bool    open;          // associate with no keys
    uint8_t group;         // CipherBit mask accepted for the group key
    uint8_t pairwise;      // CipherBit mask accepted for the pairwise key
};

// The driver as it is today: open networks and WPA2-PSK / WPA+WPA2-PSK mixed. The pairwise key is
// always CCMP; the group key may be CCMP or TKIP (TKIP group = software RC4 + Michael).
DriverSupport current_driver_support();

struct JoinProfile {
    uint8_t type;          // kSecOpen or kSecWpa2Psk (the RSN IE is used for both
                           // WPA2-only and mixed networks)
    uint8_t group;         // CipherBit the RSN IE advertises as group cipher
    uint8_t pairwise;      // CipherBit the RSN IE advertises as pairwise cipher
    uint8_t akm;           // AkmBit (kAkmPsk) or kAkmNone for open
    bool    needs_rsn_ie;  // false for open networks
    bool    needs_handshake; // false for open networks: link is usable after assoc
};

// Values are RTL8723BEJoinSupport from RTL8723BE_ipc.h (IPC ABI).
enum SelectResult : uint8_t {
    kSelectOk                        = kRTLJoinOk,
    kSelectUnsupportedOpen           = kRTLJoinNoOpen,          // open network but support.open is false
    kSelectUnsupportedWep            = kRTLJoinNoWep,
    kSelectUnsupportedWpa1Only       = kRTLJoinNoWpa1,          // no RSN IE; WPA1 is not implemented
    kSelectUnsupportedEnterprise     = kRTLJoinNoEnterprise,
    kSelectUnsupportedSae            = kRTLJoinNoSae,
    kSelectUnsupportedAkm            = kRTLJoinNoAkm,           // RSN IE without plain PSK (FT-PSK / SHA256 only)
    kSelectUnsupportedPmfRequired    = kRTLJoinNoPmf,           // AP requires management-frame protection
    kSelectUnsupportedGroupCipher    = kRTLJoinNoGroupCipher,   // e.g. TKIP group while support.group is CCMP only
    kSelectUnsupportedPairwiseCipher = kRTLJoinNoPairwiseCipher,
    kSelectMalformed                 = kRTLJoinMalformed,
};

// Pick the profile to join `info` with, or say why it cannot be joined.
// The group cipher must mirror the AP's (a client that advertises a different
// group cipher is rejected at association). The pairwise cipher prefers CCMP.
SelectResult select_profile(const SecurityInfo &info, const DriverSupport &support,
                            JoinProfile &out);

const char *select_result_name(SelectResult r);

// ---------------------------------------------------------------------------
// Scan result glue: what the kext copies into RTL8723BEDiscoveredAP
// ---------------------------------------------------------------------------

struct ScanSecurity {
    uint8_t  security;      // SecurityType
    uint8_t  join_support;  // SelectResult for the supplied DriverSupport
    uint8_t  group;         // CipherBit (RSN IE if present, else WPA IE, else 0)
    uint8_t  pairwise;      // CipherBit mask (same source)
    uint8_t  akm;           // AkmBit mask (same source)
    uint8_t  is_wpa2;       // legacy flag: 1 for WPA2-PSK and WPA/WPA2-PSK, else 0
    uint16_t rsn_caps;      // RSN capabilities (0 without an RSN IE)
};

// One call for the beacon/probe parser. `ies` points just past the fixed fields
// (frame offset 36) and `len` is the number of bytes up to the end of the frame
// body (FCS excluded); `privacy` is the capability Privacy bit.
//
// is_wpa2 keeps its historical meaning, "WPA2-PSK", but is now exact: WEP, WPA1-only,
// 802.1X and SAE-only networks no longer report 1 just because the Privacy bit is set.
void scan_security(const uint8_t *ies, size_t len, bool privacy,
                   const DriverSupport &support, ScanSecurity &out);

// ---------------------------------------------------------------------------
// Connect request planning (what connect() does with the app's SSID/passphrase)
// ---------------------------------------------------------------------------

// What the kext knows about the target BSS from its last scan (looked up by BSSID).
struct ApHint {
    bool    known;       // the BSSID is in the scan list
    uint8_t security;    // SecurityType (meaningful only if known)
    uint8_t group;       // CipherBit advertised as group cipher (0 if unknown)
    uint8_t pairwise;    // CipherBit mask advertised for unicast
};

enum ConnectDecision : uint8_t {
    kConnectOk = 0,
    kConnectNoSsid,               // empty SSID
    kConnectNeedPassphrase,       // the AP is known to be secured but no passphrase was given
    kConnectBadPassphraseLength,  // WPA2 passphrase must be 8..63 characters
    kConnectOpenUnsupported,      // open requested but DriverSupport.open is false
};

struct ConnectPlan {
    JoinProfile profile;
    bool derive_pmk;              // run PBKDF2 and the 4-way handshake (secured profiles)
    bool ignore_passphrase;       // a passphrase was supplied for an open AP and is not used
};

// Decide how to join. The IPC has no "security" field in ConnectParams: an empty passphrase
// means "open network" and a non-empty one means WPA2-PSK, refined by what the scan knows.
//   * empty passphrase, AP known secured          -> kConnectNeedPassphrase
//   * empty passphrase, AP open or unknown        -> open profile (an unknown AP that turns out
//                                                    to be secured simply rejects the association)
//   * passphrase, AP known open                   -> open profile, passphrase ignored
//   * passphrase, anything else                   -> WPA2-PSK, passphrase must be 8..63 long
// The WPA2-PSK group cipher mirrors the AP's when the driver supports it; with today's support
// (CCMP only) it is always CCMP, which keeps the RSN IE identical to what the driver always sent.
ConnectDecision plan_connect(size_t ssidLen, size_t passphraseLen, const ApHint &hint,
                             const DriverSupport &support, ConnectPlan &out);

const char *connect_decision_name(ConnectDecision d);

// The profile every connection starts from and every teardown returns to. It is the secured
// one on purpose: if the glue ever forgets to select a profile, the data path fails closed
// (no clear frames) instead of open.
JoinProfile default_profile();

// Build the (re)association request management frame for `profile`:
//   24-byte header (FC 0x0000, addr1=bssid, addr2=sa, addr3=bssid), capability, listen interval 10,
//   SSID, supported rates, extended rates, then the RSN IE for secured profiles (none for open).
// Returns the length, or 0 if the SSID is empty/too long or the frame does not fit in `cap`.
size_t build_assoc_request(const JoinProfile &profile, const uint8_t bssid[6], const uint8_t sa[6],
                           const char *ssid, size_t ssidLen, uint8_t *out, size_t cap);

// ---------------------------------------------------------------------------
// Data path policy: what RX and TX do with a data frame under a profile
// ---------------------------------------------------------------------------

enum RxDataAction : uint8_t {
    kRxDrop = 0,        // never deliver
    kRxEapol,           // hand to the EAPOL handler (secured profiles only)
    kRxPlain,           // deliver LLC/SNAP + payload as is (open profile)
    kRxDecryptCcmp,     // decrypt with CCMP (pairwise, or a CCMP group key), then deliver
    kRxDecryptTkip,     // decrypt with TKIP: group-addressed frames only (the pairwise key is CCMP)
};

// `authorized`: the link may carry user data (open: associated; secured: keys installed and
// the 4-way handshake done). `isEapol`: the frame is unprotected and carries LLC/SNAP + 0x888E.
// `groupAddressed`: receiver address is a group address (broadcast/multicast), so the group key
// and group cipher apply; otherwise the pairwise ones. A cipher the driver cannot receive is a drop.
RxDataAction classify_rx_data(const JoinProfile &profile, bool authorized, bool isProtected, bool isEapol,
                              bool groupAddressed);

enum TxDataAction : uint8_t {
    kTxDrop = 0,
    kTxPlain,           // open profile: no Protected bit, no CCMP header, no MIC
    kTxProtect,         // secured profile: encrypt with tx_cipher()
};

// Frames to the AP always use the pairwise key, group-addressed destinations included (only the
// AP transmits with the group key). A secured profile whose pairwise cipher is not CCMP is a drop,
// never a clear frame.
TxDataAction classify_tx_data(const JoinProfile &profile, bool authorized);

// Cipher for a received data frame: unicast uses the pairwise cipher, group-addressed frames
// the group cipher. kCipherNone for an open profile. The data path drops frames whose cipher
// it does not implement, so adding TKIP later is a matter of adding a case, not rewiring.
uint8_t rx_cipher(const JoinProfile &profile, bool groupAddressed);
uint8_t tx_cipher(const JoinProfile &profile);

// Build an unprotected QoS Data frame (To-DS) for an open network:
//   FC 0x88 0x01, addr1 = BSSID, addr2 = SA (our MAC), addr3 = DA, seq 0, QoS 0,
//   LLC/SNAP AA AA 03 00 00 00 + ethertype (big endian), then the payload.
// Returns the frame length (34 + payloadLen) or 0 if it does not fit in `cap`.
size_t build_open_data_frame(const uint8_t bssid[6], const uint8_t sa[6], const uint8_t da[6],
                             uint16_t ethertype, const uint8_t *payload, size_t payloadLen,
                             uint8_t *out, size_t cap);

// ---------------------------------------------------------------------------
// Handshake helpers (4-way M3 and the group key handshake)
// ---------------------------------------------------------------------------

// Bytes of group key material the AP sends in the GTK KDE for a group cipher:
// CCMP = 16 (TK); TKIP = 32 (TK 16 || Michael key 8 || Michael key 8). 0 = unsupported cipher.
size_t gtk_length_for_cipher(uint8_t group_cipher);
// Offset of the Michael key the supplicant verifies group frames with inside a TKIP GTK: the first
// MIC key is the one the authenticator (AP) transmits with. We never transmit group frames.
const size_t kTkipGtkRxMicOffset = 16;
const size_t kGtkMaxLen = 32;

struct KeyDataInfo {
    const uint8_t *rsn_ie;      // the first RSN element, complete (tag + length + body), or null
    size_t         rsn_ie_len;
    bool           gtk_found;   // a GTK KDE with the right length for the group cipher
    bool           gtk_bad_len; // a GTK KDE exists but its length does not fit the group cipher
    uint8_t        gtk_id;      // key index 0..3
    bool           gtk_tx;
    uint8_t        gtk[kGtkMaxLen];
    size_t         gtk_len;
};

// Walk the decrypted EAPOL-Key data (elements and KDEs). Stops quietly at padding (dd 00) or a
// truncated element, like the code it replaces. `group_cipher` decides the GTK length.
void parse_key_data(const uint8_t *data, size_t len, uint8_t group_cipher, KeyDataInfo &out);

// Downgrade check for message 3: the RSN IE inside the (MIC-protected) key data must equal the RSN
// IE the AP advertised in its Beacon/Probe Response, otherwise someone altered the advertised
// security. No stored baseline (AP not in the scan, IE too long to store) cannot be checked.
enum M3Check : uint8_t { kM3Ok = 0, kM3NoBaseline, kM3MissingRsn, kM3Mismatch };
M3Check check_m3_rsn_ie(const uint8_t *baseline, size_t baseline_len, const uint8_t *m3_rsn, size_t m3_rsn_len);
const char *m3_check_name(M3Check c);

// First RSN element (tag 48) of an IE blob, complete. false if absent or truncated.
bool find_rsn_ie(const uint8_t *ies, size_t len, const uint8_t **ie, size_t *ie_len);

// TKIP countermeasures (IEEE 802.11i 8.3.2.4): a second Michael failure within 60 s means an
// active attack: disconnect and stay away for 60 s.
const uint32_t kCountermeasureSeconds = 60;
struct MicFailureTracker {
    bool     have;
    uint32_t last_sec;
};
// Record a verified Michael failure at `now_sec` (monotonic seconds). Returns true when
// countermeasures must start (and re-arms the tracker).
bool record_mic_failure(MicFailureTracker &t, uint32_t now_sec);

// ---------------------------------------------------------------------------
// Association request pieces
// ---------------------------------------------------------------------------

// Largest RSN IE build_rsn_ie() can emit (tag + length + 20 body bytes).
constexpr size_t kMaxRsnIeLen = 22;

// Write the RSN IE (tag 48) for `profile` into `out`. Returns the number of bytes
// written, 0 if the profile needs no RSN IE (open) or `cap` is too small or the
// profile cannot be expressed.
size_t build_rsn_ie(const JoinProfile &profile, uint8_t *out, size_t cap);

// Capability Information field for the (re)association request. ESS, short
// preamble and short slot are always set (as today); Privacy only for secured
// profiles. kSecWpa2Psk yields 0x0431, exactly the value the driver sends now;
// open yields 0x0421.
uint16_t assoc_capability(const JoinProfile &profile);

} // namespace rtl_rsn

#endif // _RTL8723BE_RSN_HPP_
