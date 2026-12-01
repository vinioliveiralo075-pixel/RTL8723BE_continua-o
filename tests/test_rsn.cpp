// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group
//
// Host-side tests for src/RTL8723BE_rsn.{hpp,cpp}. Run from the repository root:
//   make test-rsn
// They exercise the production file directly (not a re-implementation).

#include "RTL8723BE_rsn.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace rtl_rsn;
typedef std::vector<uint8_t> Bytes;

// ---------------------------------------------------------------------------
// The real kext function, compiled on the host. The Makefile extracts the body of
// RTL8723BE::parseBeaconOrProbe from src/RTL8723BE.cpp into build/parse_beacon_extract.inc;
// this stub provides the only member it touches. memset/memcpy come from <cstring>.
// ---------------------------------------------------------------------------
struct RTL8723BE {
    uint8_t fCurrentChannel;
    bool parseBeaconOrProbe(const uint8_t *frame, size_t len, RTL8723BEDiscoveredAP &outAP);
};
#include "parse_beacon_extract.inc"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        ++g_checks;                                                                  \
        if (!(cond)) {                                                               \
            ++g_failures;                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
        }                                                                            \
    } while (0)

// ---------------------------------------------------------------------------
// The RSN IE the driver sends today. This is a copy of the literal in
// RTL8723BE::buildRsnIE() (src/RTL8723BE.cpp). Do not edit it to make a test
// pass: changing these bytes changes what WPA2-PSK/CCMP networks see.
// ---------------------------------------------------------------------------
static const uint8_t kGoldenWpa2PskCcmpRsnIe[22] = {
    0x30, 0x14, 0x01, 0x00,
    0x00, 0x0F, 0xAC, 0x04,
    0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04,
    0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02,
    0x00, 0x00
};

// ---------------------------------------------------------------------------
// Helpers to build advertisements
// ---------------------------------------------------------------------------
static void put16(Bytes &b, uint16_t v) { b.push_back((uint8_t)(v & 0xFF)); b.push_back((uint8_t)(v >> 8)); }
static void put_suite(Bytes &b, bool wpa, uint8_t type) {
    b.push_back(0x00);
    b.push_back(wpa ? 0x50 : 0x0F);
    b.push_back(wpa ? 0xF2 : 0xAC);
    b.push_back(type);
}

static Bytes make_rsn_body(uint8_t group, const std::vector<uint8_t> &pairwise,
                           const std::vector<uint8_t> &akm, uint16_t caps, bool withCaps = true) {
    Bytes b;
    put16(b, 1);
    put_suite(b, false, group);
    put16(b, (uint16_t)pairwise.size());
    for (uint8_t p : pairwise) put_suite(b, false, p);
    put16(b, (uint16_t)akm.size());
    for (uint8_t a : akm) put_suite(b, false, a);
    if (withCaps) put16(b, caps);
    return b;
}

static Bytes make_wpa_body(uint8_t group, const std::vector<uint8_t> &pairwise,
                           const std::vector<uint8_t> &akm) {
    Bytes b;
    put_suite(b, true, 1);       // 00:50:F2 type 1 = WPA IE
    put16(b, 1);
    put_suite(b, true, group);
    put16(b, (uint16_t)pairwise.size());
    for (uint8_t p : pairwise) put_suite(b, true, p);
    put16(b, (uint16_t)akm.size());
    for (uint8_t a : akm) put_suite(b, true, a);
    return b;
}

static void append_ie(Bytes &out, uint8_t tag, const Bytes &body) {
    out.push_back(tag);
    out.push_back((uint8_t)body.size());
    out.insert(out.end(), body.begin(), body.end());
}

static Bytes ssid_ie() {
    Bytes out;
    const char *name = "test";
    append_ie(out, 0, Bytes(name, name + 4));
    return out;
}

static SecurityInfo analyze(const Bytes &ies, bool privacy) {
    SecurityInfo info;
    // Exact-size heap copy so AddressSanitizer flags any over-read.
    uint8_t *copy = ies.empty() ? nullptr : new uint8_t[ies.size()];
    if (!ies.empty()) std::memcpy(copy, ies.data(), ies.size());
    analyze_ies(copy, ies.size(), privacy, info);
    delete[] copy;
    return info;
}

static JoinProfile wpa2_ccmp_profile() {
    JoinProfile p;
    p.type = kSecWpa2Psk; p.group = kCipherCcmp; p.pairwise = kCipherCcmp; p.akm = kAkmPsk;
    p.needs_rsn_ie = true; p.needs_handshake = true;
    return p;
}

static bool same(const uint8_t *a, const uint8_t *b, size_t n) { return std::memcmp(a, b, n) == 0; }

// ---------------------------------------------------------------------------
// 1. Golden: zero regression for WPA2-PSK/CCMP
// ---------------------------------------------------------------------------
static void test_golden() {
    uint8_t out[kMaxRsnIeLen + 8];
    std::memset(out, 0xEE, sizeof(out));
    const size_t n = build_rsn_ie(wpa2_ccmp_profile(), out, sizeof(out));
    CHECK(n == 22);
    CHECK(n == sizeof(kGoldenWpa2PskCcmpRsnIe));
    CHECK(same(out, kGoldenWpa2PskCcmpRsnIe, 22));
    CHECK(out[22] == 0xEE); // nothing written past the IE

    // The capability field the association request carries today is 0x0431
    // (bytes 0x31 0x04 in RTL8723BE::handleAuthResponse).
    CHECK(assoc_capability(wpa2_ccmp_profile()) == 0x0431);

    // Exactly-sized and undersized buffers.
    uint8_t exact[22];
    CHECK(build_rsn_ie(wpa2_ccmp_profile(), exact, 22) == 22);
    CHECK(same(exact, kGoldenWpa2PskCcmpRsnIe, 22));
    CHECK(build_rsn_ie(wpa2_ccmp_profile(), exact, 21) == 0);
    CHECK(build_rsn_ie(wpa2_ccmp_profile(), exact, 0) == 0);
    CHECK(build_rsn_ie(wpa2_ccmp_profile(), nullptr, 22) == 0);

    // Cross-check against the literal currently in the driver source, so the test
    // notices if buildRsnIE() is edited. Once buildRsnIE() delegates to this module
    // the literal disappears and the cross-check is skipped (the constant above
    // remains the reference).
    std::ifstream f("src/RTL8723BE.cpp");
    if (!f) {
        std::printf("  golden: source cross-check SKIPPED (run from the repository root)\n");
        return;
    }
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const std::string marker = "static const uint8_t rsn[] = {";
    const size_t at = src.find(marker);
    if (at == std::string::npos) {
        std::printf("  golden: source cross-check SKIPPED (literal no longer in RTL8723BE.cpp)\n");
        return;
    }
    const size_t end = src.find("};", at);
    CHECK(end != std::string::npos);
    Bytes literal;
    size_t pos = at + marker.size();
    while (pos < end) {
        const size_t x = src.find("0x", pos);
        if (x == std::string::npos || x >= end) break;
        literal.push_back((uint8_t)std::strtoul(src.substr(x + 2, 2).c_str(), nullptr, 16));
        pos = x + 4;
    }
    CHECK(literal.size() == 22);
    if (literal.size() == 22) CHECK(same(literal.data(), out, 22));
    std::printf("  golden: source cross-check OK (%zu bytes identical to buildRsnIE literal)\n", literal.size());
}

// ---------------------------------------------------------------------------
// 2. Round trip through the parser and selector
// ---------------------------------------------------------------------------
static void test_roundtrip_wpa2() {
    RsnInfo r;
    CHECK(parse_rsn_ie(kGoldenWpa2PskCcmpRsnIe + 2, 20, r));
    CHECK(r.present && r.group == kCipherCcmp && r.pairwise == kCipherCcmp);
    CHECK(r.akm == kAkmPsk && r.caps == 0);

    Bytes ies = ssid_ie();
    ies.insert(ies.end(), kGoldenWpa2PskCcmpRsnIe, kGoldenWpa2PskCcmpRsnIe + 22);
    SecurityInfo info = analyze(ies, true);
    CHECK(info.type == kSecWpa2Psk);
    CHECK(!info.malformed);

    JoinProfile prof;
    CHECK(select_profile(info, current_driver_support(), prof) == kSelectOk);
    CHECK(prof.type == kSecWpa2Psk && prof.group == kCipherCcmp && prof.pairwise == kCipherCcmp);
    CHECK(prof.akm == kAkmPsk && prof.needs_rsn_ie && prof.needs_handshake);

    uint8_t out[kMaxRsnIeLen];
    CHECK(build_rsn_ie(prof, out, sizeof(out)) == 22);
    CHECK(same(out, kGoldenWpa2PskCcmpRsnIe, 22));
    CHECK(assoc_capability(prof) == 0x0431);
}

// ---------------------------------------------------------------------------
// 3. WPA/WPA2 mixed mode (the step-2 target, group cipher TKIP)
// ---------------------------------------------------------------------------
static void test_mixed_mode() {
    Bytes ies = ssid_ie();
    append_ie(ies, 48, make_rsn_body(2, {2, 4}, {2}, 0x0000));
    append_ie(ies, 221, make_wpa_body(2, {2, 4}, {2}));
    SecurityInfo info = analyze(ies, true);
    CHECK(info.rsn.present && info.wpa.present);
    CHECK(info.rsn.group == kCipherTkip);
    CHECK(info.rsn.pairwise == (kCipherTkip | kCipherCcmp));
    CHECK(info.wpa.group == kCipherTkip);
    CHECK(info.type == kSecWpaWpa2Psk);
    CHECK(std::strcmp(security_name(info.type), "WPA/WPA2-PSK") == 0);

    // Step 3: the driver receives a TKIP group key (software RC4 + Michael), keeps CCMP for
    // unicast and mirrors the AP's TKIP group cipher.
    JoinProfile prof;
    CHECK(select_profile(info, current_driver_support(), prof) == kSelectOk);
    // A driver without TKIP group support (the Step 2 build) still refuses it up front.
    DriverSupport ccmpOnly = current_driver_support();
    ccmpOnly.group = kCipherCcmp;
    JoinProfile refused;
    CHECK(select_profile(info, ccmpOnly, refused) == kSelectUnsupportedGroupCipher);
    CHECK(refused.needs_rsn_ie == false);
    DriverSupport next = current_driver_support();
    CHECK(select_profile(info, next, prof) == kSelectOk);
    CHECK(prof.type == kSecWpa2Psk);
    CHECK(prof.group == kCipherTkip);
    CHECK(prof.pairwise == kCipherCcmp);

    static const uint8_t expected[22] = {
        0x30, 0x14, 0x01, 0x00,
        0x00, 0x0F, 0xAC, 0x02,                  // group TKIP
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04,      // pairwise CCMP
        0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02,      // AKM PSK
        0x00, 0x00
    };
    uint8_t out[kMaxRsnIeLen];
    CHECK(build_rsn_ie(prof, out, sizeof(out)) == 22);
    CHECK(same(out, expected, 22));
    CHECK(assoc_capability(prof) == 0x0431);

    // The IE we build parses back to the profile we chose.
    RsnInfo back;
    CHECK(parse_rsn_ie(out + 2, 20, back));
    CHECK(back.group == kCipherTkip && back.pairwise == kCipherCcmp && back.akm == kAkmPsk);

    // Pairwise preference: CCMP wins; TKIP only when CCMP is not available.
    DriverSupport both = next;
    both.pairwise = (uint8_t)(kCipherCcmp | kCipherTkip);
    CHECK(select_profile(info, both, prof) == kSelectOk && prof.pairwise == kCipherCcmp);

    Bytes tkipOnlyAp = ssid_ie();
    append_ie(tkipOnlyAp, 48, make_rsn_body(2, {2}, {2}, 0));
    SecurityInfo tk = analyze(tkipOnlyAp, true);
    CHECK(tk.type == kSecWpa2Psk);
    CHECK(select_profile(tk, next, prof) == kSelectUnsupportedPairwiseCipher);
    CHECK(select_profile(tk, both, prof) == kSelectOk && prof.pairwise == kCipherTkip);
}

// ---------------------------------------------------------------------------
// 4. Open, WEP, WPA1, 802.1X, WPA3
// ---------------------------------------------------------------------------
static void test_other_types() {
    // Open
    Bytes open = ssid_ie();
    SecurityInfo o = analyze(open, false);
    CHECK(o.type == kSecOpen);
    CHECK(std::strcmp(security_name(o.type), "OPEN") == 0);
    JoinProfile prof;
    CHECK(select_profile(o, current_driver_support(), prof) == kSelectOk);   // step 2: open is supported
    DriverSupport noOpen = current_driver_support();
    noOpen.open = false;
    CHECK(select_profile(o, noOpen, prof) == kSelectUnsupportedOpen);

    DriverSupport withOpen = current_driver_support();
    CHECK(select_profile(o, withOpen, prof) == kSelectOk);
    CHECK(prof.type == kSecOpen);
    CHECK(!prof.needs_rsn_ie && !prof.needs_handshake);
    CHECK(prof.group == kCipherNone && prof.pairwise == kCipherNone && prof.akm == kAkmNone);
    uint8_t out[kMaxRsnIeLen];
    CHECK(build_rsn_ie(prof, out, sizeof(out)) == 0);   // open networks carry no RSN IE
    CHECK(assoc_capability(prof) == 0x0421);            // same as WPA2 minus Privacy

    // WEP: Privacy bit with no RSN/WPA IE
    SecurityInfo w = analyze(open, true);
    CHECK(w.type == kSecWep);
    CHECK(select_profile(w, withOpen, prof) == kSelectUnsupportedWep);

    // WPA1 only
    Bytes wpa1 = ssid_ie();
    append_ie(wpa1, 221, make_wpa_body(2, {2}, {2}));
    SecurityInfo a = analyze(wpa1, true);
    CHECK(a.type == kSecWpaPsk);
    CHECK(select_profile(a, withOpen, prof) == kSelectUnsupportedWpa1Only);

    // WMM vendor IE (00:50:F2 type 2) must not be mistaken for WPA
    Bytes wmm = ssid_ie();
    const uint8_t wmmBody[] = {0x00, 0x50, 0xF2, 0x02, 0x01, 0x01, 0x00, 0x00};
    append_ie(wmm, 221, Bytes(wmmBody, wmmBody + sizeof(wmmBody)));
    SecurityInfo wm = analyze(wmm, false);
    CHECK(!wm.wpa.present && wm.type == kSecOpen);

    // 802.1X (WPA2-Enterprise)
    Bytes ent = ssid_ie();
    append_ie(ent, 48, make_rsn_body(4, {4}, {1}, 0));
    SecurityInfo e = analyze(ent, true);
    CHECK(e.type == kSecEnterprise);
    CHECK(select_profile(e, withOpen, prof) == kSelectUnsupportedEnterprise);

    // WPA3-SAE only
    Bytes sae = ssid_ie();
    append_ie(sae, 48, make_rsn_body(4, {4}, {8}, kRsnCapMfpRequired | kRsnCapMfpCapable));
    SecurityInfo s = analyze(sae, true);
    CHECK(s.type == kSecWpa3Sae);
    CHECK(select_profile(s, withOpen, prof) == kSelectUnsupportedSae);

    // WPA2/WPA3 transition: PSK + SAE with PMF merely capable is joinable as WPA2-PSK
    Bytes tr = ssid_ie();
    append_ie(tr, 48, make_rsn_body(4, {4}, {2, 8}, kRsnCapMfpCapable));
    SecurityInfo t = analyze(tr, true);
    CHECK(t.type == kSecWpa2Psk);
    CHECK(select_profile(t, current_driver_support(), prof) == kSelectOk);
    CHECK(prof.akm == kAkmPsk);

    // ... but not when PMF is required
    Bytes pmf = ssid_ie();
    append_ie(pmf, 48, make_rsn_body(4, {4}, {2, 8}, kRsnCapMfpRequired | kRsnCapMfpCapable));
    SecurityInfo p = analyze(pmf, true);
    CHECK(select_profile(p, current_driver_support(), prof) == kSelectUnsupportedPmfRequired);

    // PSK-SHA256 / FT-PSK only: advertised as PSK-class but the driver cannot run them
    Bytes sha = ssid_ie();
    append_ie(sha, 48, make_rsn_body(4, {4}, {6}, 0));
    SecurityInfo h = analyze(sha, true);
    CHECK(h.type == kSecWpa2Psk);
    CHECK(select_profile(h, current_driver_support(), prof) == kSelectUnsupportedAkm);
    Bytes ft = ssid_ie();
    append_ie(ft, 48, make_rsn_body(4, {4}, {4}, 0));
    CHECK(select_profile(analyze(ft, true), current_driver_support(), prof) == kSelectUnsupportedAkm);
}

// ---------------------------------------------------------------------------
// 5. Defaults, duplicates, unknown suites, malformed input
// ---------------------------------------------------------------------------
static void test_edge_cases() {
    RsnInfo r;

    // RSN IE with only a version: every field takes its standard default.
    Bytes ver; put16(ver, 1);
    CHECK(parse_rsn_ie(ver.data(), ver.size(), r));
    CHECK(r.group == kCipherCcmp && r.pairwise == kCipherCcmp && r.akm == kAkm8021X);

    // Version + group only.
    Bytes grp; put16(grp, 1); put_suite(grp, false, 2);
    CHECK(parse_rsn_ie(grp.data(), grp.size(), r));
    CHECK(r.group == kCipherTkip && r.pairwise == kCipherCcmp && r.akm == kAkm8021X);

    // Version + group + pairwise, no AKM list.
    Bytes pw; put16(pw, 1); put_suite(pw, false, 4); put16(pw, 1); put_suite(pw, false, 4);
    CHECK(parse_rsn_ie(pw.data(), pw.size(), r));
    CHECK(r.akm == kAkm8021X);

    // Capabilities omitted -> 0; trailing PMKID bytes ignored.
    Bytes nocaps = make_rsn_body(4, {4}, {2}, 0, false);
    CHECK(parse_rsn_ie(nocaps.data(), nocaps.size(), r) && r.caps == 0);
    Bytes pmkid = make_rsn_body(4, {4}, {2}, 0x0080);
    put16(pmkid, 1);
    for (int i = 0; i < 16; ++i) pmkid.push_back((uint8_t)i);
    CHECK(parse_rsn_ie(pmkid.data(), pmkid.size(), r) && r.caps == 0x0080 && r.akm == kAkmPsk);

    // "Use group cipher" as the pairwise suite resolves to the group cipher.
    Bytes ug = make_rsn_body(4, {0}, {2}, 0);
    CHECK(parse_rsn_ie(ug.data(), ug.size(), r) && r.pairwise == kCipherCcmp);

    // Unknown OUI in the group suite: present but unusable.
    Bytes odd = make_rsn_body(4, {4}, {2}, 0);
    odd[2] = 0x00; odd[3] = 0x40; odd[4] = 0x96; // vendor OUI
    CHECK(parse_rsn_ie(odd.data(), odd.size(), r) && r.group == kCipherOther);
    Bytes oddIes = ssid_ie();
    append_ie(oddIes, 48, odd);
    JoinProfile prof;
    CHECK(select_profile(analyze(oddIes, true), current_driver_support(), prof) == kSelectUnsupportedGroupCipher);

    // Malformed bodies are rejected and leave `present` false.
    Bytes badVer = make_rsn_body(4, {4}, {2}, 0); badVer[0] = 2;
    CHECK(!parse_rsn_ie(badVer.data(), badVer.size(), r) && !r.present);
    CHECK(!parse_rsn_ie(nullptr, 20, r));
    uint8_t one = 1;
    CHECK(!parse_rsn_ie(&one, 1, r));
    CHECK(!parse_rsn_ie(&one, 0, r));
    Bytes zeroCount; put16(zeroCount, 1); put_suite(zeroCount, false, 4); put16(zeroCount, 0);
    CHECK(!parse_rsn_ie(zeroCount.data(), zeroCount.size(), r));
    Bytes bigCount; put16(bigCount, 1); put_suite(bigCount, false, 4); put16(bigCount, 0xFFFF);
    put_suite(bigCount, false, 4);
    CHECK(!parse_rsn_ie(bigCount.data(), bigCount.size(), r));
    Bytes shortSuite; put16(shortSuite, 1); shortSuite.push_back(0); shortSuite.push_back(0x0F);
    CHECK(!parse_rsn_ie(shortSuite.data(), shortSuite.size(), r));
    Bytes useGroupAsGroup = make_rsn_body(0, {4}, {2}, 0);
    CHECK(!parse_rsn_ie(useGroupAsGroup.data(), useGroupAsGroup.size(), r));

    // Malformed RSN IE and nothing else: UNKNOWN, selection reports it.
    Bytes badIes = ssid_ie();
    append_ie(badIes, 48, badVer);
    SecurityInfo bi = analyze(badIes, true);
    CHECK(bi.malformed && bi.type == kSecUnknown);
    CHECK(select_profile(bi, current_driver_support(), prof) == kSelectMalformed);
    CHECK(std::strcmp(security_name(bi.type), "UNKNOWN") == 0);

    // Malformed RSN IE next to a valid WPA IE degrades to WPA1, never to open/WEP.
    Bytes degraded = ssid_ie();
    append_ie(degraded, 48, badVer);
    append_ie(degraded, 221, make_wpa_body(2, {2}, {2}));
    CHECK(analyze(degraded, true).type == kSecWpaPsk);

    // The first RSN IE wins; a second, different one is ignored.
    Bytes dup = ssid_ie();
    append_ie(dup, 48, make_rsn_body(4, {4}, {2}, 0));
    append_ie(dup, 48, make_rsn_body(2, {2}, {1}, 0));
    SecurityInfo d = analyze(dup, true);
    CHECK(d.type == kSecWpa2Psk && d.rsn.group == kCipherCcmp);

    // Empty / null element lists.
    SecurityInfo n;
    analyze_ies(nullptr, 0, false, n);
    CHECK(n.type == kSecOpen);
    analyze_ies(nullptr, 0, true, n);
    CHECK(n.type == kSecWep);
}

// ---------------------------------------------------------------------------
// 6. Bounds: every truncation of every advertisement, with exact-size heap
//    buffers so AddressSanitizer reports any over-read.
// ---------------------------------------------------------------------------
static void test_truncation() {
    std::vector<Bytes> bodies;
    bodies.push_back(Bytes(kGoldenWpa2PskCcmpRsnIe + 2, kGoldenWpa2PskCcmpRsnIe + 22));
    bodies.push_back(make_rsn_body(2, {2, 4}, {2, 8, 6}, 0x00C0));
    bodies.push_back(make_wpa_body(2, {2, 4}, {2}));

    for (const Bytes &b : bodies) {
        for (size_t n = 0; n <= b.size(); ++n) {
            uint8_t *copy = n ? new uint8_t[n] : nullptr;
            if (n) std::memcpy(copy, b.data(), n);
            RsnInfo r;
            parse_rsn_ie(copy, n, r);
            parse_wpa_ie(copy, n, r);
            delete[] copy;
        }
    }

    Bytes full = ssid_ie();
    append_ie(full, 48, make_rsn_body(2, {2, 4}, {2}, 0));
    append_ie(full, 221, make_wpa_body(2, {2, 4}, {2}));
    for (size_t n = 0; n <= full.size(); ++n) {
        Bytes cut(full.begin(), full.begin() + (long)n);
        SecurityInfo info = analyze(cut, true);
        JoinProfile prof;
        DriverSupport s = current_driver_support();
        s.open = true;
        select_profile(info, s, prof);
        CHECK(info.type <= kSecUnknown);
    }

    // A length byte that points past the buffer stops the walk without reading it.
    const uint8_t lying[] = {48, 200, 0x01, 0x00};
    SecurityInfo info = analyze(Bytes(lying, lying + sizeof(lying)), true);
    CHECK(!info.rsn.present && info.type == kSecWep);
}

// ---------------------------------------------------------------------------
// 7. Builder rejects profiles it cannot express; names are defined; ABI values
// ---------------------------------------------------------------------------
static void test_builder_and_names() {
    uint8_t out[kMaxRsnIeLen];
    JoinProfile p = wpa2_ccmp_profile();

    p.group = kCipherOther;     CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.group = kCipherNone;      CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.group = (uint8_t)(kCipherTkip | kCipherCcmp); CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.pairwise = kCipherWep40;  CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.akm = kAkmSae;            CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.needs_rsn_ie = false;     CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);
    p = wpa2_ccmp_profile();
    p.type = kSecOpen;          CHECK(build_rsn_ie(p, out, sizeof(out)) == 0);

    for (int r = kSelectOk; r <= kSelectMalformed; ++r) {
        const char *name = select_result_name((SelectResult)r);
        CHECK(name && name[0]);
    }
    for (int t = kSecOpen; t <= kSecUnknown; ++t) CHECK(security_name((uint8_t)t)[0] != '\0');
    CHECK(std::strcmp(security_name(200), "UNKNOWN") == 0);

    // These values are copied into the IPC structs in a later step: keep them stable.
    static_assert(kSecOpen == 0 && kSecWep == 1 && kSecWpaPsk == 2 && kSecWpa2Psk == 3 &&
                  kSecWpaWpa2Psk == 4 && kSecEnterprise == 5 && kSecWpa3Sae == 6 &&
                  kSecUnknown == 7, "SecurityType values are ABI");

    // The driver today: WPA2-PSK, CCMP only, no open networks.
    const DriverSupport cur = current_driver_support();
    CHECK(cur.open && cur.group == (kCipherCcmp | kCipherTkip) && cur.pairwise == kCipherCcmp);
}


// ---------------------------------------------------------------------------
// 8. IPC ABI: new fields are appended, nothing that existed has moved.
//    The "old" numbers were measured from the header at commit 4f28a94.
// ---------------------------------------------------------------------------
static_assert(offsetof(RTL8723BEDiscoveredAP, bssid) == 0, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, ssid) == 6, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, channel) == 39, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, rssi) == 40, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, is_wpa2) == 41, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, beacon_interval) == 42, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, capabilities) == 44, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, security) == 46, "ABI: appended after capabilities");
static_assert(offsetof(RTL8723BEDiscoveredAP, join_support) == 47, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, group_cipher) == 48, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, pairwise_ciphers) == 49, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, akm_suites) == 50, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, reserved) == 51, "ABI");
static_assert(offsetof(RTL8723BEDiscoveredAP, rsn_caps) == 52, "ABI");
static_assert(sizeof(RTL8723BEDiscoveredAP) == 54, "DiscoveredAP was 46 bytes");
static_assert(offsetof(RTL8723BEScanResults, count) == 0, "ABI");
static_assert(offsetof(RTL8723BEScanResults, aps) == 4, "ABI");
static_assert(sizeof(RTL8723BEScanResults) == 4 + RTL8723BE_MAX_SCAN_APS * 54, "ScanResults layout");

static_assert(offsetof(RTL8723BEStatus, state) == 0, "ABI");
static_assert(offsetof(RTL8723BEStatus, mac) == 4, "ABI");
static_assert(offsetof(RTL8723BEStatus, bssid) == 10, "ABI");
static_assert(offsetof(RTL8723BEStatus, ssid) == 16, "ABI");
static_assert(offsetof(RTL8723BEStatus, channel) == 49, "ABI");
static_assert(offsetof(RTL8723BEStatus, rssi) == 50, "ABI");
static_assert(offsetof(RTL8723BEStatus, antenna) == 51, "ABI");
static_assert(offsetof(RTL8723BEStatus, tx_packets) == 56, "ABI");
static_assert(offsetof(RTL8723BEStatus, rx_packets) == 64, "ABI");
static_assert(offsetof(RTL8723BEStatus, tx_errors) == 72, "ABI");
static_assert(offsetof(RTL8723BEStatus, rx_errors) == 80, "ABI");
static_assert(offsetof(RTL8723BEStatus, security) == 88, "ABI: appended after rx_errors");
static_assert(offsetof(RTL8723BEStatus, join_support) == 89, "ABI");
static_assert(sizeof(RTL8723BEStatus) == 96, "Status was 88 bytes");

// Structs this step does not touch.
static_assert(sizeof(RTL8723BEConnectParams) == 104, "ConnectParams must not change in step 1");
static_assert(offsetof(RTL8723BEConnectParams, passphrase) == 33, "ABI");
static_assert(offsetof(RTL8723BEConnectParams, bssid) == 98, "ABI");
static_assert(sizeof(RTL8723BEDiag) == 200, "Diag must not change in step 1");

// Enum / mask values are ABI.
static_assert(kRTLSecOpen == 0 && kRTLSecWep == 1 && kRTLSecWpaPsk == 2 && kRTLSecWpa2Psk == 3 &&
              kRTLSecWpaWpa2Psk == 4 && kRTLSecEnterprise == 5 && kRTLSecWpa3Sae == 6 &&
              kRTLSecUnknown == 7, "security values are ABI");
static_assert(kRTLJoinOk == 0 && kRTLJoinNoOpen == 1 && kRTLJoinNoWep == 2 && kRTLJoinNoWpa1 == 3 &&
              kRTLJoinNoEnterprise == 4 && kRTLJoinNoSae == 5 && kRTLJoinNoAkm == 6 &&
              kRTLJoinNoPmf == 7 && kRTLJoinNoGroupCipher == 8 && kRTLJoinNoPairwiseCipher == 9 &&
              kRTLJoinMalformed == 10, "join support values are ABI");
static_assert(RTL8723BE_CIPHER_WEP40 == 0x01 && RTL8723BE_CIPHER_WEP104 == 0x02 &&
              RTL8723BE_CIPHER_TKIP == 0x04 && RTL8723BE_CIPHER_CCMP == 0x08 &&
              RTL8723BE_CIPHER_OTHER == 0x80, "cipher bits are ABI");
static_assert(RTL8723BE_AKM_8021X == 0x01 && RTL8723BE_AKM_PSK == 0x02 &&
              RTL8723BE_AKM_PSK_OTHER == 0x04 && RTL8723BE_AKM_SAE == 0x08 &&
              RTL8723BE_AKM_OTHER == 0x80, "AKM bits are ABI");

// The module's enums are the IPC values, not copies of them.
static_assert((int)kSecWpa2Psk == (int)kRTLSecWpa2Psk && (int)kSecWpaWpa2Psk == (int)kRTLSecWpaWpa2Psk &&
              (int)kSecUnknown == (int)kRTLSecUnknown, "rsn enums follow ipc.h");
static_assert((int)kSelectUnsupportedGroupCipher == (int)kRTLJoinNoGroupCipher &&
              (int)kSelectMalformed == (int)kRTLJoinMalformed, "rsn enums follow ipc.h");
static_assert((int)kCipherCcmp == RTL8723BE_CIPHER_CCMP && (int)kAkmPsk == RTL8723BE_AKM_PSK,
              "rsn masks follow ipc.h");

static void test_ipc_names() {
    for (int t = 0; t <= 255; ++t) {
        CHECK(std::strcmp(security_name((uint8_t)t), rtl8723be_security_name((uint8_t)t)) == 0);
    }
    for (int r = kSelectOk; r <= kSelectMalformed; ++r) {
        CHECK(std::strcmp(select_result_name((SelectResult)r), rtl8723be_join_support_text((uint8_t)r)) == 0);
    }
    CHECK(std::strcmp(rtl8723be_join_support_text(kRTLJoinOk), "ok") == 0);
    CHECK(std::strcmp(rtl8723be_join_support_text(200), "unknown") == 0);
}

// ---------------------------------------------------------------------------
// 9. scan_security(): what lands in RTL8723BEDiscoveredAP
// ---------------------------------------------------------------------------
static ScanSecurity scan(const Bytes &ies, bool privacy, const DriverSupport &s) {
    ScanSecurity out;
    uint8_t *copy = ies.empty() ? nullptr : new uint8_t[ies.size()];
    if (!ies.empty()) std::memcpy(copy, ies.data(), ies.size());
    scan_security(copy, ies.size(), privacy, s, out);
    delete[] copy;
    return out;
}

static void test_scan_security() {
    const DriverSupport now = current_driver_support();
    DriverSupport withOpen = now;
    withOpen.open = true;

    // WPA2-PSK / CCMP: every field must be what the old code implied (is_wpa2 == 1) plus the new data.
    Bytes wpa2 = ssid_ie();
    wpa2.insert(wpa2.end(), kGoldenWpa2PskCcmpRsnIe, kGoldenWpa2PskCcmpRsnIe + 22);
    ScanSecurity a = scan(wpa2, true, now);
    CHECK(a.is_wpa2 == 1);
    CHECK(a.security == kRTLSecWpa2Psk);
    CHECK(a.join_support == kRTLJoinOk);
    CHECK(a.group == RTL8723BE_CIPHER_CCMP && a.pairwise == RTL8723BE_CIPHER_CCMP);
    CHECK(a.akm == RTL8723BE_AKM_PSK && a.rsn_caps == 0);

    // Mixed mode: still counts as WPA2-PSK for the legacy flag, join_support explains the group cipher.
    Bytes mixed = ssid_ie();
    append_ie(mixed, 48, make_rsn_body(2, {2, 4}, {2}, 0));
    append_ie(mixed, 221, make_wpa_body(2, {2, 4}, {2}));
    ScanSecurity m = scan(mixed, true, now);
    CHECK(m.is_wpa2 == 1 && m.security == kRTLSecWpaWpa2Psk);
    CHECK(m.join_support == kRTLJoinOk);                              // step 3: TKIP group is received
    CHECK(m.group == RTL8723BE_CIPHER_TKIP);
    CHECK(m.pairwise == (RTL8723BE_CIPHER_TKIP | RTL8723BE_CIPHER_CCMP));
    DriverSupport tkipGroup = now;
    tkipGroup.group = (uint8_t)(kCipherCcmp | kCipherTkip);
    CHECK(scan(mixed, true, tkipGroup).join_support == kRTLJoinOk);

    // WPA1 only: the old code reported is_wpa2 == 1 (Privacy bit); now 0. Cipher data comes from the WPA IE.
    Bytes wpa1 = ssid_ie();
    append_ie(wpa1, 221, make_wpa_body(2, {2}, {2}));
    ScanSecurity w1 = scan(wpa1, true, now);
    CHECK(w1.is_wpa2 == 0 && w1.security == kRTLSecWpaPsk && w1.join_support == kRTLJoinNoWpa1);
    CHECK(w1.group == RTL8723BE_CIPHER_TKIP && w1.akm == RTL8723BE_AKM_PSK && w1.rsn_caps == 0);

    // WEP (Privacy, no IE): old code said is_wpa2 == 1; now 0 with no cipher data.
    ScanSecurity wep = scan(ssid_ie(), true, now);
    CHECK(wep.is_wpa2 == 0 && wep.security == kRTLSecWep && wep.join_support == kRTLJoinNoWep);
    CHECK(wep.group == 0 && wep.pairwise == 0 && wep.akm == 0);

    // Open: is_wpa2 0 as before; join depends on the driver support flag.
    ScanSecurity open = scan(ssid_ie(), false, now);
    CHECK(open.is_wpa2 == 0 && open.security == kRTLSecOpen && open.join_support == kRTLJoinOk);
    DriverSupport noOpenSup = now;
    noOpenSup.open = false;
    CHECK(scan(ssid_ie(), false, noOpenSup).join_support == kRTLJoinNoOpen);
    CHECK(scan(ssid_ie(), false, withOpen).join_support == kRTLJoinOk);

    // 802.1X and SAE-only: old code said is_wpa2 == 1 (RSN tag); now 0.
    Bytes ent = ssid_ie();
    append_ie(ent, 48, make_rsn_body(4, {4}, {1}, 0));
    ScanSecurity e = scan(ent, true, now);
    CHECK(e.is_wpa2 == 0 && e.security == kRTLSecEnterprise && e.akm == RTL8723BE_AKM_8021X);
    Bytes sae = ssid_ie();
    append_ie(sae, 48, make_rsn_body(4, {4}, {8}, kRsnCapMfpRequired | kRsnCapMfpCapable));
    ScanSecurity sa = scan(sae, true, now);
    CHECK(sa.is_wpa2 == 0 && sa.security == kRTLSecWpa3Sae && sa.rsn_caps == 0x00C0);

    // WPA2/WPA3 transition stays WPA2-PSK; with PMF required it is flagged but still PSK-class.
    Bytes tr = ssid_ie();
    append_ie(tr, 48, make_rsn_body(4, {4}, {2, 8}, kRsnCapMfpCapable));
    ScanSecurity t = scan(tr, true, now);
    CHECK(t.is_wpa2 == 1 && t.join_support == kRTLJoinOk && t.rsn_caps == 0x0080);
    Bytes pmf = ssid_ie();
    append_ie(pmf, 48, make_rsn_body(4, {4}, {2, 8}, kRsnCapMfpRequired | kRsnCapMfpCapable));
    ScanSecurity pm = scan(pmf, true, now);
    CHECK(pm.is_wpa2 == 1 && pm.join_support == kRTLJoinNoPmf);

    // Malformed RSN IE only: UNKNOWN, not open and not WPA2.
    Bytes bad = ssid_ie();
    Bytes badBody = make_rsn_body(4, {4}, {2}, 0); badBody[0] = 2;
    append_ie(bad, 48, badBody);
    ScanSecurity b = scan(bad, true, now);
    CHECK(b.is_wpa2 == 0 && b.security == kRTLSecUnknown && b.join_support == kRTLJoinMalformed);

    // Empty element list.
    ScanSecurity nul;
    scan_security(nullptr, 0, false, now, nul);
    CHECK(nul.security == kRTLSecOpen && nul.is_wpa2 == 0);
}

// ---------------------------------------------------------------------------
// 10. The real RTL8723BE::parseBeaconOrProbe on complete beacon frames
// ---------------------------------------------------------------------------
static const uint8_t kBssid[6] = {0xE0, 0x28, 0x6D, 0x42, 0x1A, 0x80};

static Bytes make_beacon(uint16_t interval, uint16_t caps, const Bytes &ies) {
    Bytes f(36, 0);
    f[0] = 0x80;                                   // beacon
    std::memcpy(&f[10], kBssid, 6);                // addr2
    std::memcpy(&f[16], kBssid, 6);                // addr3 = BSSID (what the parser reads)
    f[32] = (uint8_t)(interval & 0xFF); f[33] = (uint8_t)(interval >> 8);
    f[34] = (uint8_t)(caps & 0xFF);     f[35] = (uint8_t)(caps >> 8);
    f.insert(f.end(), ies.begin(), ies.end());
    return f;
}

static bool parse(const Bytes &frame, uint8_t curChannel, RTL8723BEDiscoveredAP &ap, size_t len) {
    // Exact-size heap copy so AddressSanitizer flags any read past `len`.
    uint8_t *copy = len ? new uint8_t[len] : nullptr;
    if (len) std::memcpy(copy, frame.data(), len);
    RTL8723BE drv;
    drv.fCurrentChannel = curChannel;
    std::memset(&ap, 0xA5, sizeof(ap));            // prove the function initializes every field
    const bool ok = drv.parseBeaconOrProbe(copy, len, ap);
    delete[] copy;
    return ok;
}

static Bytes beacon_ies(const char *ssid, uint8_t channel, const Bytes *rsnBody, const Bytes *wpaBody) {
    Bytes ies;
    append_ie(ies, 0, Bytes(ssid, ssid + std::strlen(ssid)));
    const uint8_t rates[] = {0x82, 0x84, 0x8B, 0x96};
    append_ie(ies, 1, Bytes(rates, rates + sizeof(rates)));
    if (channel) append_ie(ies, 3, Bytes(1, channel));
    if (rsnBody) append_ie(ies, 48, *rsnBody);
    if (wpaBody) append_ie(ies, 221, *wpaBody);
    return ies;
}

static void test_real_parser() {
    RTL8723BEDiscoveredAP ap;

    // WPA2-PSK / CCMP beacon: the pure-WPA2 path must be unchanged.
    Bytes rsn = make_rsn_body(4, {4}, {2}, 0);
    Bytes f = make_beacon(100, 0x0411, beacon_ies("HomeWPA2", 11, &rsn, nullptr));
    CHECK(parse(f, 6, ap, f.size()));
    CHECK(std::memcmp(ap.bssid, kBssid, 6) == 0);
    CHECK(std::strcmp(ap.ssid, "HomeWPA2") == 0);
    CHECK(ap.channel == 11);                       // DS Parameter Set wins over fCurrentChannel
    CHECK(ap.beacon_interval == 100 && ap.capabilities == 0x0411);
    CHECK(ap.is_wpa2 == 1 && ap.security == kRTLSecWpa2Psk && ap.join_support == kRTLJoinOk);
    CHECK(ap.group_cipher == RTL8723BE_CIPHER_CCMP && ap.pairwise_ciphers == RTL8723BE_CIPHER_CCMP);
    CHECK(ap.akm_suites == RTL8723BE_AKM_PSK && ap.rsn_caps == 0 && ap.reserved == 0);

    // No DS Parameter Set: falls back to the channel the radio is on.
    Bytes f2 = make_beacon(100, 0x0411, beacon_ies("NoDs", 0, &rsn, nullptr));
    CHECK(parse(f2, 6, ap, f2.size()) && ap.channel == 6 && ap.is_wpa2 == 1);

    // Mixed-mode beacon.
    Bytes mrsn = make_rsn_body(2, {2, 4}, {2}, 0);
    Bytes mwpa = make_wpa_body(2, {2, 4}, {2});
    Bytes fm = make_beacon(100, 0x0411, beacon_ies("OldRouter", 1, &mrsn, &mwpa));
    CHECK(parse(fm, 1, ap, fm.size()));
    CHECK(ap.is_wpa2 == 1 && ap.security == kRTLSecWpaWpa2Psk && ap.join_support == kRTLJoinOk);
    CHECK(ap.group_cipher == RTL8723BE_CIPHER_TKIP);

    // Open and WEP beacons.
    Bytes fo = make_beacon(100, 0x0401, beacon_ies("CoffeeShop", 6, nullptr, nullptr));
    CHECK(parse(fo, 6, ap, fo.size()) && ap.is_wpa2 == 0 && ap.security == kRTLSecOpen);
    Bytes fw = make_beacon(100, 0x0411, beacon_ies("OldWEP", 6, nullptr, nullptr));
    CHECK(parse(fw, 6, ap, fw.size()) && ap.is_wpa2 == 0 && ap.security == kRTLSecWep);

    // Hidden SSID (zero-length element).
    Bytes fh = make_beacon(100, 0x0411, beacon_ies("", 6, &rsn, nullptr));
    CHECK(parse(fh, 6, ap, fh.size()) && ap.ssid[0] == '\0' && ap.is_wpa2 == 1);

    // SSID longer than 32 bytes is ignored, as before.
    Bytes fl = make_beacon(100, 0x0411, beacon_ies("0123456789012345678901234567890123456789", 6, &rsn, nullptr));
    CHECK(parse(fl, 6, ap, fl.size()) && ap.ssid[0] == '\0');

    // Short frames are rejected.
    CHECK(!parse(f, 6, ap, 35));
    CHECK(!parse(f, 6, ap, 0));

    // Every truncation of a full frame is safe (exact-size buffers) and never reports WPA2 by accident.
    for (size_t n = 36; n <= fm.size(); ++n) {
        CHECK(parse(fm, 1, ap, n));
        CHECK(ap.security <= kRTLSecUnknown);
    }
    // A frame cut inside the RSN IE no longer looks like WPA2: it degrades to WEP/WPA1 based on what is intact.
    const size_t cutInRsn = 36 + (beacon_ies("HomeWPA2", 11, nullptr, nullptr).size()) + 5;
    CHECK(parse(f, 6, ap, cutInRsn));
    CHECK(ap.security == kRTLSecWep && ap.is_wpa2 == 0);
}

// ---------------------------------------------------------------------------
// 11. Static wiring checks for what cannot be built on the host (the kext itself, the CLI, the Makefile)
// ---------------------------------------------------------------------------
static std::string slurp(const char *path, bool &ok) {
    std::ifstream f(path);
    ok = (bool)f;
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}


// ---------------------------------------------------------------------------
// Step 2: connect planning, data path policy, open data frame
// ---------------------------------------------------------------------------
static ApHint hint_none() { ApHint h; h.known = false; h.security = 0; h.group = 0; h.pairwise = 0; return h; }
static ApHint hint_of(uint8_t sec, uint8_t group = 0, uint8_t pairwise = 0) {
    ApHint h; h.known = true; h.security = sec; h.group = group; h.pairwise = pairwise; return h;
}

static void test_plan_connect() {
    const DriverSupport sup = current_driver_support();
    ConnectPlan plan;

    // Pure WPA2-PSK: the profile must be exactly what the driver always used.
    CHECK(plan_connect(5, 12, hint_none(), sup, plan) == kConnectOk);
    CHECK(plan.profile.type == kSecWpa2Psk && plan.profile.group == kCipherCcmp &&
          plan.profile.pairwise == kCipherCcmp && plan.profile.akm == kAkmPsk);
    CHECK(plan.profile.needs_rsn_ie && plan.profile.needs_handshake && plan.derive_pmk && !plan.ignore_passphrase);
    uint8_t ie[kMaxRsnIeLen];
    CHECK(build_rsn_ie(plan.profile, ie, sizeof(ie)) == 22);
    static const uint8_t golden[22] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x04,
                                       0x01,0x00,0x00,0x0F,0xAC,0x02,0x00,0x00};
    CHECK(std::memcmp(ie, golden, 22) == 0);
    CHECK(assoc_capability(plan.profile) == 0x0431);

    // Known WPA2 AP: same result. Known mixed AP (group TKIP): mirrors the group cipher.
    CHECK(plan_connect(5, 12, hint_of(kSecWpa2Psk, kCipherCcmp, kCipherCcmp), sup, plan) == kConnectOk);
    CHECK(build_rsn_ie(plan.profile, ie, sizeof(ie)) == 22 && std::memcmp(ie, golden, 22) == 0);
    CHECK(plan_connect(5, 12, hint_of(kSecWpaWpa2Psk, kCipherTkip, kCipherTkip | kCipherCcmp), sup, plan) == kConnectOk);
    CHECK(plan.profile.group == kCipherTkip && plan.profile.pairwise == kCipherCcmp);   // mirrors the AP
    DriverSupport ccmpOnly = sup; ccmpOnly.group = kCipherCcmp;     // the Step 2 build: stays CCMP
    CHECK(plan_connect(5, 12, hint_of(kSecWpaWpa2Psk, kCipherTkip, kCipherTkip | kCipherCcmp), ccmpOnly, plan) == kConnectOk);
    CHECK(plan.profile.group == kCipherCcmp);
    DriverSupport tk = sup;
    CHECK(plan_connect(5, 12, hint_of(kSecWpaWpa2Psk, kCipherTkip, kCipherTkip | kCipherCcmp), tk, plan) == kConnectOk);
    CHECK(plan.profile.group == kCipherTkip && plan.profile.pairwise == kCipherCcmp);
    CHECK(build_rsn_ie(plan.profile, ie, sizeof(ie)) == 22 && ie[7] == 0x02 && ie[13] == 0x04);

    // Open
    CHECK(plan_connect(4, 0, hint_none(), sup, plan) == kConnectOk);
    CHECK(plan.profile.type == kSecOpen && !plan.profile.needs_rsn_ie && !plan.profile.needs_handshake && !plan.derive_pmk);
    CHECK(build_rsn_ie(plan.profile, ie, sizeof(ie)) == 0);
    CHECK(assoc_capability(plan.profile) == 0x0421);
    CHECK(plan_connect(4, 0, hint_of(kSecOpen), sup, plan) == kConnectOk && plan.profile.type == kSecOpen);
    // Passphrase on a known-open AP is ignored (and reported), never used as a key.
    CHECK(plan_connect(4, 9, hint_of(kSecOpen), sup, plan) == kConnectOk && plan.ignore_passphrase && !plan.derive_pmk);

    // Refusals; the plan is left as a safe open profile (never a half-built secured one).
    CHECK(plan_connect(0, 12, hint_none(), sup, plan) == kConnectNoSsid);
    CHECK(plan_connect(0, 0, hint_none(), sup, plan) == kConnectNoSsid);
    CHECK(plan_connect(4, 0, hint_of(kSecWpa2Psk, kCipherCcmp, kCipherCcmp), sup, plan) == kConnectNeedPassphrase);
    CHECK(plan_connect(4, 0, hint_of(kSecWep), sup, plan) == kConnectNeedPassphrase);
    CHECK(plan_connect(4, 7, hint_none(), sup, plan) == kConnectBadPassphraseLength);
    CHECK(plan_connect(4, 64, hint_none(), sup, plan) == kConnectBadPassphraseLength);
    CHECK(plan_connect(4, 8, hint_none(), sup, plan) == kConnectOk && plan.derive_pmk);      // boundaries
    CHECK(plan_connect(4, 63, hint_none(), sup, plan) == kConnectOk && plan.derive_pmk);
    DriverSupport noOpen = sup; noOpen.open = false;
    CHECK(plan_connect(4, 0, hint_none(), noOpen, plan) == kConnectOpenUnsupported);
    CHECK(plan_connect(4, 9, hint_of(kSecOpen), noOpen, plan) == kConnectOpenUnsupported);
    CHECK(plan_connect(4, 12, hint_none(), noOpen, plan) == kConnectOk);                     // WPA2 unaffected
    for (int d = kConnectOk; d <= kConnectOpenUnsupported; ++d)
        CHECK(std::strlen(connect_decision_name((ConnectDecision)d)) >= 2);
}

static void test_data_policy() {
    ConnectPlan open, wpa2;
    CHECK(plan_connect(4, 0, hint_none(), current_driver_support(), open) == kConnectOk);
    CHECK(plan_connect(4, 12, hint_none(), current_driver_support(), wpa2) == kConnectOk);
    const JoinProfile &O = open.profile, &W = wpa2.profile;

    // RX, open profile: plain data delivered once associated; protected frames and EAPOL never.
    CHECK(classify_rx_data(O, true, false, false, false) == kRxPlain);
    CHECK(classify_rx_data(O, false, false, false, false) == kRxDrop);     // not associated yet
    CHECK(classify_rx_data(O, true, true, false, false) == kRxDrop);     // no keys: protected frames are junk
    CHECK(classify_rx_data(O, true, false, true, false)  == kRxDrop);     // we never answer 802.1X
    // RX, WPA2: unchanged behaviour. Unprotected data is NEVER delivered (downgrade protection).
    CHECK(classify_rx_data(W, false, false, true, false)  == kRxEapol);
    CHECK(classify_rx_data(W, true, false, true, false)  == kRxEapol);    // rekey/M-frames after install
    CHECK(classify_rx_data(W, true, true, false, false) == kRxDecryptCcmp);
    CHECK(classify_rx_data(W, false, true, false, false) == kRxDrop);     // keys not installed
    CHECK(classify_rx_data(W, true, false, false, false) == kRxDrop);     // plain data on a secured link
    CHECK(classify_rx_data(W, false, false, false, false) == kRxDrop);

    // TX
    CHECK(classify_tx_data(O, true)  == kTxPlain);
    CHECK(classify_tx_data(O, false) == kTxDrop);
    CHECK(classify_tx_data(W, true)  == kTxProtect);
    CHECK(classify_tx_data(W, false) == kTxDrop);                   // WPA2 never sends clear data

    // Cipher selection (the hook TKIP plugs into)
    CHECK(rx_cipher(W, false) == kCipherCcmp && rx_cipher(W, true) == kCipherCcmp);
    CHECK(tx_cipher(W) == kCipherCcmp);
    CHECK(rx_cipher(O, false) == kCipherNone && rx_cipher(O, true) == kCipherNone && tx_cipher(O) == kCipherNone);
    JoinProfile mixed = W; mixed.group = kCipherTkip;               // pairwise CCMP + group TKIP
    CHECK(rx_cipher(mixed, false) == kCipherCcmp && rx_cipher(mixed, true) == kCipherTkip);
    CHECK(tx_cipher(mixed) == kCipherCcmp);
}

static void test_open_frame() {
    const uint8_t bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
    const uint8_t sa[6]    = {0x02,0xAA,0xBB,0xCC,0xDD,0xEE};
    const uint8_t da[6]    = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    const uint8_t payload[4] = {1,2,3,4};
    uint8_t buf[64];
    std::memset(buf, 0xEE, sizeof(buf));
    CHECK(build_open_data_frame(bssid, sa, da, 0x0806, payload, 4, buf, sizeof(buf)) == 38);
    static const uint8_t want[38] = {
        0x88,0x01, 0,0, 0x02,0x11,0x22,0x33,0x44,0x55, 0x02,0xAA,0xBB,0xCC,0xDD,0xEE,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, 0,0, 0,0, 0xAA,0xAA,0x03,0,0,0, 0x08,0x06, 1,2,3,4};
    CHECK(std::memcmp(buf, want, 38) == 0);
    CHECK((buf[1] & 0x40) == 0);                 // Protected bit must be clear
    CHECK(buf[38] == 0xEE);                      // no write past the frame

    // Capacity edges with exact-size heap buffers (ASan catches overruns)
    for (size_t cap = 0; cap < 38; ++cap) {
        std::vector<uint8_t> v(cap ? cap : 1);
        CHECK(build_open_data_frame(bssid, sa, da, 0x0800, payload, 4, v.data(), cap) == 0);
    }
    std::vector<uint8_t> exact(38);
    CHECK(build_open_data_frame(bssid, sa, da, 0x0800, payload, 4, exact.data(), 38) == 38);
    CHECK(build_open_data_frame(bssid, sa, da, 0x0800, nullptr, 0, exact.data(), 34) == 34);
    CHECK(build_open_data_frame(bssid, sa, da, 0x0800, nullptr, 4, exact.data(), 38) == 0);
    CHECK(build_open_data_frame(bssid, sa, da, 0x0800, payload, (size_t)-1, exact.data(), 38) == 0);  // overflow-safe
    CHECK(build_open_data_frame(nullptr, sa, da, 0x0800, payload, 4, exact.data(), 38) == 0);
}


// Reference copy of the association request code the driver had BEFORE step 2
// (RTL8723BE::handleAuthResponse). WPA2 output of the new builder must match it byte for byte.
static Bytes legacy_wpa2_assoc(const uint8_t bssid[6], const uint8_t mac[6], const std::string &ssid) {
    static const uint8_t rates[] = {0x01, 0x08, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24};
    static const uint8_t extRates[] = {0x32, 0x04, 0x30, 0x48, 0x60, 0x6C};
    static const uint8_t rsn[] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x04,
                                  0x01,0x00,0x00,0x0F,0xAC,0x02,0x00,0x00};
    Bytes f(2048, 0);
    size_t pos = 0;
    f[pos++] = 0x00; f[pos++] = 0x00; f[pos++] = 0x00; f[pos++] = 0x00;
    std::memcpy(&f[pos], bssid, 6); pos += 6;
    std::memcpy(&f[pos], mac, 6); pos += 6;
    std::memcpy(&f[pos], bssid, 6); pos += 6;
    f[pos++] = 0x00; f[pos++] = 0x00;
    f[pos++] = 0x31; f[pos++] = 0x04;
    f[pos++] = 0x0A; f[pos++] = 0x00;
    f[pos++] = 0x00; f[pos++] = (uint8_t)ssid.size();
    std::memcpy(&f[pos], ssid.data(), ssid.size()); pos += ssid.size();
    std::memcpy(&f[pos], rates, sizeof(rates)); pos += sizeof(rates);
    std::memcpy(&f[pos], extRates, sizeof(extRates)); pos += sizeof(extRates);
    std::memcpy(&f[pos], rsn, sizeof(rsn)); pos += sizeof(rsn);
    f.resize(pos);
    return f;
}

static void test_assoc_request() {
    const uint8_t bssid[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
    const uint8_t mac[6]   = {0x02,0xAA,0xBB,0xCC,0xDD,0xEE};

    // default_profile() is the secured one (fail closed) and equals the WPA2 profile.
    const JoinProfile d = default_profile();
    CHECK(d.type == kSecWpa2Psk && d.needs_handshake && d.needs_rsn_ie &&
          d.group == kCipherCcmp && d.pairwise == kCipherCcmp && d.akm == kAkmPsk);
    CHECK(classify_tx_data(d, true) == kTxProtect);            // never clear by accident
    CHECK(classify_rx_data(d, true, false, false, false) == kRxDrop);

    // Differential against the legacy inline code, several SSID lengths (1..32).
    for (size_t n = 1; n <= 32; ++n) {
        std::string ssid(n, 'a');
        for (size_t i = 0; i < n; ++i) ssid[i] = (char)('A' + (i * 7 + n) % 26);
        Bytes want = legacy_wpa2_assoc(bssid, mac, ssid);
        std::vector<uint8_t> got(2048);
        size_t len = build_assoc_request(d, bssid, mac, ssid.data(), ssid.size(), got.data(), got.size());
        CHECK(len == want.size());
        if (len == want.size()) CHECK(std::memcmp(got.data(), want.data(), len) == 0);
    }

    // Open: same frame without the Privacy bit and without the RSN IE.
    ConnectPlan plan;
    CHECK(plan_connect(4, 0, hint_none(), current_driver_support(), plan) == kConnectOk);
    Bytes wpa = legacy_wpa2_assoc(bssid, mac, "cafe");
    std::vector<uint8_t> o(512);
    size_t olen = build_assoc_request(plan.profile, bssid, mac, "cafe", 4, o.data(), o.size());
    CHECK(olen == wpa.size() - 22);
    CHECK(o[24] == 0x21 && o[25] == 0x04);                     // ESS | short preamble | short slot, no Privacy
    CHECK((o[24] & 0x10) == 0);
    CHECK(std::memcmp(o.data(), wpa.data(), 24) == 0);          // header identical
    CHECK(std::memcmp(o.data() + 26, wpa.data() + 26, olen - 26) == 0);   // everything after the capability
    bool hasRsn = false;
    for (size_t i = 36; i + 1 < olen; ) { if (o[i] == 48 || o[i] == 221) hasRsn = true; i += 2 + o[i + 1]; }
    CHECK(!hasRsn);

    // Bounds: exact fit succeeds, one byte less fails, with exact-size heap buffers (ASan).
    std::vector<uint8_t> exactOpen(olen);
    CHECK(build_assoc_request(plan.profile, bssid, mac, "cafe", 4, exactOpen.data(), olen) == olen);
    std::vector<uint8_t> shortOpen(olen - 1);
    CHECK(build_assoc_request(plan.profile, bssid, mac, "cafe", 4, shortOpen.data(), olen - 1) == 0);
    std::vector<uint8_t> shortSec(wpa.size() - 1);
    CHECK(build_assoc_request(d, bssid, mac, "cafe", 4, shortSec.data(), shortSec.size()) == 0);
    CHECK(build_assoc_request(d, bssid, mac, "", 0, o.data(), o.size()) == 0);
    CHECK(build_assoc_request(d, bssid, mac, std::string(33, 'x').c_str(), 33, o.data(), o.size()) == 0);
    CHECK(build_assoc_request(d, bssid, mac, "cafe", 4, nullptr, 100) == 0);
}


// ---------------------------------------------------------------------------
// Step 3: mixed mode policy, key data parsing, M3 downgrade check, countermeasures
// ---------------------------------------------------------------------------
static Bytes gtk_kde(uint8_t keyinfo, const Bytes &gtk) {
    Bytes b = {0xDD, (uint8_t)(6 + gtk.size()), 0x00, 0x0F, 0xAC, 0x01, keyinfo, 0x00};
    b.insert(b.end(), gtk.begin(), gtk.end());
    return b;
}

static void test_mixed_policy() {
    ConnectPlan plan;
    CHECK(plan_connect(5, 12, hint_of(kSecWpaWpa2Psk, kCipherTkip, kCipherTkip | kCipherCcmp),
                       current_driver_support(), plan) == kConnectOk);
    const JoinProfile M = plan.profile;               // group TKIP, pairwise CCMP
    CHECK(M.group == kCipherTkip && M.pairwise == kCipherCcmp && M.needs_handshake && M.needs_rsn_ie);
    uint8_t ie[kMaxRsnIeLen];
    CHECK(build_rsn_ie(M, ie, sizeof(ie)) == 22 && ie[7] == 0x02 && ie[13] == 0x04 && ie[19] == 0x02);

    // RX: unicast stays CCMP, group-addressed TKIP goes to the TKIP path.
    CHECK(classify_rx_data(M, true, true, false, false) == kRxDecryptCcmp);
    CHECK(classify_rx_data(M, true, true, false, true)  == kRxDecryptTkip);
    CHECK(classify_rx_data(M, false, true, false, true) == kRxDrop);      // keys not installed
    CHECK(classify_rx_data(M, true, false, false, true) == kRxDrop);      // clear group data never delivered
    CHECK(classify_rx_data(M, true, false, true, false) == kRxEapol);
    // A TKIP *pairwise* frame is never accepted, even if the profile said TKIP.
    JoinProfile tkipPw = M; tkipPw.pairwise = kCipherTkip;
    CHECK(classify_rx_data(tkipPw, true, true, false, false) == kRxDrop);
    CHECK(classify_rx_data(tkipPw, true, true, false, true)  == kRxDecryptTkip);
    // Pure WPA2 (group CCMP) is unchanged for both address types.
    const JoinProfile W = default_profile();
    CHECK(classify_rx_data(W, true, true, false, false) == kRxDecryptCcmp);
    CHECK(classify_rx_data(W, true, true, false, true)  == kRxDecryptCcmp);
    // Unsupported group cipher (WEP): drop.
    JoinProfile wep = W; wep.group = kCipherWep40;
    CHECK(classify_rx_data(wep, true, true, false, true) == kRxDrop);
    // Open is untouched by the group flag.
    ConnectPlan op;
    CHECK(plan_connect(4, 0, hint_none(), current_driver_support(), op) == kConnectOk);
    CHECK(classify_rx_data(op.profile, true, false, false, true) == kRxPlain);
    CHECK(classify_rx_data(op.profile, true, true, false, true) == kRxDrop);

    // TX always uses the pairwise (CCMP) key, even to a group-addressed destination.
    CHECK(classify_tx_data(M, true) == kTxProtect && tx_cipher(M) == kCipherCcmp);
    CHECK(classify_tx_data(tkipPw, true) == kTxDrop);                     // never a clear fallback
    CHECK(classify_tx_data(W, true) == kTxProtect);
    CHECK(rx_cipher(M, true) == kCipherTkip && rx_cipher(M, false) == kCipherCcmp);

    // WPA1-only and TKIP-only-pairwise networks are still refused up front.
    Bytes wpa1 = ssid_ie();
    append_ie(wpa1, 221, make_wpa_body(2, {2}, {2}));
    CHECK(scan(wpa1, true, current_driver_support()).join_support == kRTLJoinNoWpa1);
    Bytes tkipOnly = ssid_ie();
    append_ie(tkipOnly, 48, make_rsn_body(2, {2}, {2}, 0));
    CHECK(scan(tkipOnly, true, current_driver_support()).join_support == kRTLJoinNoPairwiseCipher);
}

static void test_key_data() {
    const Bytes gtk16(16, 0x11), gtk32(32, 0x22);
    Bytes rsn = {0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04,
                 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00};
    KeyDataInfo k;

    CHECK(gtk_length_for_cipher(kCipherCcmp) == 16 && gtk_length_for_cipher(kCipherTkip) == 32);
    CHECK(gtk_length_for_cipher(kCipherWep40) == 0 && gtk_length_for_cipher(0) == 0);
    CHECK(kTkipGtkRxMicOffset == 16 && kGtkMaxLen == 32);

    // CCMP group: exactly the 22-byte KDE the old code accepted, plus RSN IE, plus padding.
    Bytes kd = rsn; Bytes g = gtk_kde(0x01, gtk16); kd.insert(kd.end(), g.begin(), g.end());
    kd.push_back(0xDD); kd.push_back(0x00); kd.push_back(0x00);                  // key data padding
    parse_key_data(kd.data(), kd.size(), kCipherCcmp, k);
    CHECK(k.rsn_ie == kd.data() && k.rsn_ie_len == 22);
    CHECK(k.gtk_found && !k.gtk_bad_len && k.gtk_len == 16 && k.gtk_id == 1 && !k.gtk_tx);
    CHECK(std::memcmp(k.gtk, gtk16.data(), 16) == 0 && k.gtk[16] == 0);

    // TKIP group: 32-byte GTK, key id 2 with the Tx bit.
    Bytes kt = rsn; Bytes gt = gtk_kde(0x06, gtk32); kt.insert(kt.end(), gt.begin(), gt.end());
    parse_key_data(kt.data(), kt.size(), kCipherTkip, k);
    CHECK(k.gtk_found && k.gtk_len == 32 && k.gtk_id == 2 && k.gtk_tx && std::memcmp(k.gtk, gtk32.data(), 32) == 0);
    // Length must fit the cipher: a 16-byte KDE for a TKIP group (or 32 for CCMP) is rejected, not truncated.
    parse_key_data(kd.data(), kd.size(), kCipherTkip, k);
    CHECK(!k.gtk_found && k.gtk_bad_len && k.gtk_len == 0 && k.gtk[0] == 0);
    parse_key_data(kt.data(), kt.size(), kCipherCcmp, k);
    CHECK(!k.gtk_found && k.gtk_bad_len);
    parse_key_data(kd.data(), kd.size(), kCipherWep40, k);
    CHECK(!k.gtk_found && k.gtk_bad_len);

    // Group key handshake: the KDE alone, no RSN IE.
    parse_key_data(g.data(), g.size(), kCipherCcmp, k);
    CHECK(k.rsn_ie == nullptr && k.gtk_found);
    // Other KDEs and elements are skipped; a foreign OUI is not a GTK.
    Bytes other = {0xDD, 0x06, 0x00, 0x50, 0xF2, 0x04, 0x01, 0x02};
    Bytes mix = other; mix.insert(mix.end(), kd.begin(), kd.end());
    parse_key_data(mix.data(), mix.size(), kCipherCcmp, k);
    CHECK(k.gtk_found && k.rsn_ie == mix.data() + other.size());
    Bytes foreign = {0xDD, 0x16, 0x00, 0x0F, 0xAD, 0x01, 0x00, 0x00};
    foreign.insert(foreign.end(), gtk16.begin(), gtk16.end());
    parse_key_data(foreign.data(), foreign.size(), kCipherCcmp, k);
    CHECK(!k.gtk_found && !k.gtk_bad_len);
    // Only the first RSN IE / first GTK count.
    Bytes dup = kd; dup.insert(dup.end(), kt.begin(), kt.end());
    parse_key_data(dup.data(), dup.size(), kCipherCcmp, k);
    CHECK(k.rsn_ie == dup.data() && k.gtk_found && k.gtk[0] == 0x11);

    // Truncation at every length: no read past the end (exact-size heap copies, ASan) and a
    // truncated KDE is never reported as found.
    for (size_t n = 0; n <= kt.size(); ++n) {
        std::vector<uint8_t> heap(kt.begin(), kt.begin() + n);
        parse_key_data(heap.empty() ? nullptr : heap.data(), n, kCipherTkip, k);
        if (n < kt.size()) CHECK(!k.gtk_found);
        else CHECK(k.gtk_found);
        if (n < 22) CHECK(k.rsn_ie == nullptr);
    }
    parse_key_data(nullptr, 0, kCipherCcmp, k);
    CHECK(!k.gtk_found && k.rsn_ie == nullptr);
    // Padding stops the walk: nothing after dd 00 is read.
    Bytes padded = {0xDD, 0x00}; padded.insert(padded.end(), g.begin(), g.end());
    parse_key_data(padded.data(), padded.size(), kCipherCcmp, k);
    CHECK(!k.gtk_found);
}

static void test_m3_check() {
    const Bytes beacon = {0x30, 0x14, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04,
                          0x01, 0x00, 0x00, 0x0F, 0xAC, 0x02, 0x00, 0x00};
    CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), beacon.data(), beacon.size()) == kM3Ok);
    Bytes copy = beacon;
    CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), copy.data(), copy.size()) == kM3Ok);
    // Every single-byte change is caught (e.g. a stripped CCMP or a flipped AKM)
    for (size_t i = 0; i < copy.size(); ++i) {
        Bytes bad = beacon; bad[i] ^= 0x01;
        CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), bad.data(), bad.size()) == kM3Mismatch);
    }
    // Different length (extra suite appended) is a mismatch
    Bytes longer = beacon; longer.push_back(0); longer[1] = 0x15;
    CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), longer.data(), longer.size()) == kM3Mismatch);
    Bytes shorter(beacon.begin(), beacon.end() - 1);
    CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), shorter.data(), shorter.size()) == kM3Mismatch);
    // Missing RSN IE in M3 = downgrade; no baseline = cannot be checked (skipped, never a failure)
    CHECK(check_m3_rsn_ie(beacon.data(), beacon.size(), nullptr, 0) == kM3MissingRsn);
    CHECK(check_m3_rsn_ie(nullptr, 0, beacon.data(), beacon.size()) == kM3NoBaseline);
    CHECK(check_m3_rsn_ie(beacon.data(), 0, beacon.data(), beacon.size()) == kM3NoBaseline);
    CHECK(check_m3_rsn_ie(nullptr, 0, nullptr, 0) == kM3NoBaseline);
    for (int c = kM3Ok; c <= kM3Mismatch; ++c) CHECK(std::strlen(m3_check_name((M3Check)c)) > 10);

    // find_rsn_ie: from an IE blob, complete element, truncation safe
    Bytes ies = ssid_ie();
    append_ie(ies, 221, make_wpa_body(2, {2, 4}, {2}));
    Bytes rsnBody = make_rsn_body(2, {2, 4}, {2}, 0);
    append_ie(ies, 48, rsnBody);
    const uint8_t *p = nullptr; size_t n = 0;
    CHECK(find_rsn_ie(ies.data(), ies.size(), &p, &n) && n == 2 + rsnBody.size() && p[0] == 48 && p[1] == rsnBody.size());
    CHECK(std::memcmp(p + 2, rsnBody.data(), rsnBody.size()) == 0);
    for (size_t k = 0; k < ies.size(); ++k) {                        // truncation: never reads past k
        std::vector<uint8_t> heap(ies.begin(), ies.begin() + k);
        const uint8_t *q = nullptr; size_t m = 0;
        bool f = find_rsn_ie(heap.empty() ? nullptr : heap.data(), k, &q, &m);
        if (f) CHECK(q + m <= heap.data() + heap.size());
        if (k < ies.size()) CHECK(!f);
    }
    Bytes noRsn = ssid_ie();
    CHECK(!find_rsn_ie(noRsn.data(), noRsn.size(), &p, &n) && !find_rsn_ie(nullptr, 0, &p, &n));
}

static void test_countermeasures() {
    MicFailureTracker t = {false, 0};
    CHECK(!record_mic_failure(t, 1000));                 // first failure: just remembered
    CHECK(t.have && t.last_sec == 1000);
    CHECK(record_mic_failure(t, 1060));                  // second within 60 s: countermeasures
    CHECK(!t.have);                                      // re-armed
    CHECK(!record_mic_failure(t, 1061));
    CHECK(!record_mic_failure(t, 1061 + 61));            // 61 s later: only a new first failure
    CHECK(t.last_sec == 1122);
    CHECK(record_mic_failure(t, 1122));                  // same second counts
    CHECK(!record_mic_failure(t, 5)); CHECK(record_mic_failure(t, 6));
    // clock wrap: the subtraction is modular, a later "smaller" value is still 1 s apart
    CHECK(!record_mic_failure(t, 0xFFFFFFFFu)); CHECK(record_mic_failure(t, 0));
    CHECK(kCountermeasureSeconds == 60);
}

static size_t count_of(const std::string &h, const std::string &n) {
    size_t c = 0, at = 0;
    while ((at = h.find(n, at)) != std::string::npos) { ++c; at += n.size(); }
    return c;
}

static void test_wiring() {
    bool ok = false;
    const std::string kext = slurp("src/RTL8723BE.cpp", ok);
    if (!ok) { std::printf("  wiring: SKIPPED (run from the repository root)\n"); return; }
    CHECK(kext.find("rtl_rsn::scan_security(") != std::string::npos);
    CHECK(kext.find("else if (tag == 48)") == std::string::npos);        // old Privacy/RSN shortcut is gone
    CHECK(kext.find("st->security = me->fScanResults.aps[i].security;") != std::string::npos);
    CHECK(kext.find("st->security = kRTLSecUnknown;") != std::string::npos);

    const std::string hpp = slurp("src/RTL8723BE.hpp", ok);
    CHECK(hpp.find("#include \"RTL8723BE_rsn.hpp\"") != std::string::npos);

    const std::string mk = slurp("Makefile", ok);
    const size_t objs = mk.find("KEXT_OBJS");
    CHECK(objs != std::string::npos && mk.find("build/RTL8723BE_rsn.o", objs) != std::string::npos);
    CHECK(mk.find("build/RTL8723BE_rsn.o") < mk.find("-include $(KEXT_OBJS:.o=.d)"));

    const std::string cli = slurp("tools/rtl8723be_cli.cpp", ok);
    CHECK(cli.find("rtl8723be_security_name(ap.security)") != std::string::npos);
    CHECK(cli.find("ap.is_wpa2 ? \"WPA2-PSK\"") == std::string::npos);   // old mislabel is gone

    // Step 2: the connection path now goes through the module (golden/differential tests above
    // prove the WPA2 bytes are unchanged), and the old literal is gone.
    CHECK(kext.find("static const uint8_t rsn[] = {") == std::string::npos);
    CHECK(kext.find("rtl_rsn::build_rsn_ie(fProfile") != std::string::npos);
    CHECK(kext.find("rtl_rsn::build_assoc_request(fProfile") != std::string::npos);
    CHECK(kext.find("rtl_rsn::plan_connect(") != std::string::npos);
    CHECK(kext.find("rtl_rsn::classify_rx_data(fProfile") != std::string::npos);
    CHECK(kext.find("rtl_rsn::classify_tx_data(fProfile") != std::string::npos);
    CHECK(kext.find("rtl_rsn::build_open_data_frame(") != std::string::npos);
    // Step 3: the RX cipher choice lives inside classify_rx_data; the kext only dispatches on its answer.
    CHECK(kext.find("case rtl_rsn::kRxDecryptTkip: handleTkipGroupFrame(") != std::string::npos);
    CHECK(kext.find("case rtl_rsn::kRxDecryptCcmp: break;") != std::string::npos);
    CHECK(kext.find("rtl_rsn::tx_cipher(") != std::string::npos);
    CHECK(kext.find("rtl_rsn::parse_key_data(") != std::string::npos && kext.find("rtl_rsn::check_m3_rsn_ie(") != std::string::npos);
    CHECK(kext.find("rtl_rsn::record_mic_failure(") != std::string::npos && kext.find("rtl_rsn::find_rsn_ie(") != std::string::npos);
    CHECK(kext.find("handleGroupKeyMessage(e, eapolLen, keyInfo)") != std::string::npos);
    CHECK(kext.find("passLen < 8 || passLen > 63) {\n        return kIOReturnBadArgument;") == std::string::npos);
    // Fail closed: profile starts and returns to the secured default.
    CHECK(count_of(kext, "fProfile = rtl_rsn::default_profile();") >= 2);
    // The old unconditional gates must be gone from the data path...
    // (the only remaining copy of this gate is the group key handshake's, which needs installed keys)
    CHECK(count_of(kext, "if (fState != kRTLStateConnected || !fKeyInstalled) return;") == 1);
    CHECK(kext.find("fState != kRTLStateConnected || !fKeyInstalled) {") == std::string::npos);
    // ...and the key-install gate for secured profiles still exists in one place.
    CHECK(kext.find("return fProfile.needs_handshake ? fKeyInstalled : true;") != std::string::npos);
    CHECK(kext.find("if (!fProfile.needs_handshake) return;   // open network") != std::string::npos);
    CHECK(hpp.find("fGTK[32]") != std::string::npos && hpp.find("rtl_rsn::JoinProfile") != std::string::npos);
    // Sonoma: the deployment target is a single overridable variable defaulting to 14.0.
    CHECK(mk.find("KEXT_MIN_OS ?= 14.0") != std::string::npos);
    CHECK(mk.find("26.5") == std::string::npos);
    std::printf("  wiring: OK (kext, CLI and Makefile use the module; WPA2 bytes pinned by golden/differential tests)\n");
}

int main() {
    std::printf("RTL8723BE RSN/security module tests\n");
    test_golden();
    test_roundtrip_wpa2();
    test_mixed_mode();
    test_other_types();
    test_edge_cases();
    test_truncation();
    test_builder_and_names();
    test_ipc_names();
    test_scan_security();
    test_real_parser();
    test_plan_connect();
    test_data_policy();
    test_open_frame();
    test_assoc_request();
    test_mixed_policy();
    test_key_data();
    test_m3_check();
    test_countermeasures();
    test_wiring();

    if (g_failures) {
        std::fprintf(stderr, "RSN module: %d of %d checks FAILED\n", g_failures, g_checks);
        return 1;
    }
    std::printf("RSN module: PASS (%d checks)\n", g_checks);
    return 0;
}
