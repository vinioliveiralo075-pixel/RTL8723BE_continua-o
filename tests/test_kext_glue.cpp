// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group
//
// Host test of the real kext glue. The bodies of RTL8723BE::{processRxFrame, outputPacket,
// handleAuthResponse, handleAssocResponse, handleOpenDataFrame, deliverEthernet, linkAuthorized,
// completeLink, buildRsnIE} are extracted verbatim from src/RTL8723BE.cpp by the Makefile
// (build/glue_extract.inc) and compiled here against a stub class, so what runs is the production
// code, with the IOKit/hardware calls replaced by recorders. Run via `make test-glue` from the
// repository root.
//
// The point: pure WPA2-PSK/CCMP must behave exactly as before step 2, and the open profile must
// be associated, receive and send in the clear, and never touch the handshake.

#include "RTL8723BE_rsn.hpp"
#include "RTL8723BE_crypto.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>

typedef unsigned int UInt32;
typedef void *mbuf_t;
#define IOLog(...) (std::getenv("GLUE_LOG") ? (void)std::fprintf(stderr, __VA_ARGS__) : (void)0)
#define kIOReturnOutputSuccess 0
#define kIOReturnOutputDropped 1
#define kIONetworkLinkActive 2u
#define kIONetworkLinkValid 1u
#define REG_MSR 0x0102
#define REG_BSSID 0x0618
#define kIOReturnNotPermitted 0x2
#define Q_MGNT 0
#define Q_BE 1
#define DESC_RATE1M 0
#define DESC_RATE24M 1

static int g_failures = 0, g_checks = 0;
#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; \
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static uint64_t g_fake_ns = 5ull * 1000000000ull;                 // fake monotonic clock
static void clock_get_uptime(uint64_t *a) { *a = g_fake_ns; }
static void absolutetime_to_nanoseconds(uint64_t a, uint64_t *n) { *n = a; }
static void read_random(void *buf, size_t n) { for (size_t i = 0; i < n; ++i) ((uint8_t *)buf)[i] = (uint8_t)(0xA0 + i); }

struct Delivered { std::vector<uint8_t> eth; };
struct Sent { int queue; std::vector<uint8_t> frame; };
struct NetIf { void *self; };

struct RTL8723BE {
    // state
    int fState = kRTLStateDisconnected;
    rtl_rsn::JoinProfile fProfile = rtl_rsn::default_profile();
    bool fKeyInstalled = false;
    uint8_t fMyMAC[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    uint8_t fConnectedBSSID[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    char fConnectedSSID[33] = "cafe";
    uint16_t fAid = 0;
    uint8_t fPTK[64] = {0};
    uint8_t fGTK[32] = {0};
    uint8_t fGtkLen = 0;
    uint64_t fTxPN = 1, fRxPtkPN[16] = {0}, fRxGtkPN[4] = {0};
    uint8_t fTxFrame[2048], fTxPlain[1600], fRxPlain[2048], fOutEth[1514], fOutFrame[2048];
    uint8_t fCurRxRate = 0;
    uint8_t fCurrentChannel = 6;
    uint8_t fANonce[32] = {0}, fSNonce[32] = {0}, fPMK[32] = {0};
    uint64_t fLastReplayCounter = 0;
    uint8_t fGtkKeyId = 0;
    static const size_t kApRsnIeMax = 128;
    uint8_t fApRsnIe[RTL8723BE_MAX_SCAN_APS][kApRsnIeMax];
    uint8_t fApRsnIeLen[RTL8723BE_MAX_SCAN_APS] = {0};
    uint8_t fBaselineRsn[kApRsnIeMax];
    uint8_t fBaselineRsnLen = 0;
    rtl_rsn::MicFailureTracker fMicTracker = {false, 0};
    bool fMicBlockActive = false;
    uint32_t fMicBlockUntil = 0;
    uint32_t fTkipMicFail = 0, fTkipIcvFail = 0;
    // counters
    uint32_t fRxMgmt = 0, fRxBeacons = 0, fRxData = 0, fRxCtrl = 0, fRxDropped = 0;
    uint32_t fUcDataRx = 0, fUcDelivered = 0, fUcReplay = 0, fUcMicFail = 0, fBcDelivered = 0, fBcMicFail = 0;
    uint32_t fLastUcFcPn = 0, fLastUcRateLen = 0;
    uint64_t fRxBytes = 0, fTxBytes = 0, fTxErrors = 0;
    struct Stats { uint64_t inputPackets = 0, outputPackets = 0, outputErrors = 0; } statsObj;
    Stats *fNetStats = &statsObj;
    // recorders
    std::vector<Delivered> delivered;
    std::vector<Sent> sent;
    int eapolCalls = 0, deauthCalls = 0, ledCalls = 0, linkCalls = 0;
    uint32_t lastLinkFlags = 0;
    uint8_t msr = 0;
    bool failTx = false;
    bool fHwReady = true;
    RTL8723BEScanResults fScanResults = {};
    // stub "netif"
    struct NetIfStub {
        RTL8723BE *owner;
        void inputPacket(mbuf_t m, UInt32 len) {
            const uint8_t *d = (const uint8_t *)m;
            owner->delivered.push_back({std::vector<uint8_t>(d, d + len)});
        }
    } netifObj{this};
    NetIfStub *fNetif = &netifObj;
    std::vector<std::vector<uint8_t>> mbufs;
    mbuf_t pendingOut = nullptr;
    size_t pendingOutLen = 0;
    std::vector<uint8_t> outPkt;

    // --- functions the extracted code calls ---
    mbuf_t allocatePacket(UInt32 n) { mbufs.emplace_back(n); return mbufs.back().data(); }
    void freePacket(mbuf_t) {}
    uint8_t *mbuf_data(mbuf_t m) { return (uint8_t *)m; }
    uint8_t mmio_read8(uint32_t) { return msr; }
    void mmio_write8(uint32_t, uint8_t v) { msr = v; }
    void setLinkStatus(uint32_t flags, void *) { lastLinkFlags = flags; ++linkCalls; }
    void *getSelectedMedium() { return nullptr; }
    void refreshLED(bool) { ++ledCalls; }
    bool transmitRawFrame(int q, const uint8_t *f, size_t n, int) {
        if (failTx) return false;
        sent.push_back({q, std::vector<uint8_t>(f, f + n)});
        return true;
    }
    bool parseBeaconOrProbe(const uint8_t *frame, size_t len, RTL8723BEDiscoveredAP &outAP);
    void handleDeauthFrame(const uint8_t *, size_t) { ++deauthCalls; }
    // production functions added in step 3
    void handleEAPOLFrame(const uint8_t *frame, size_t len, size_t hdrLen);
    void deauthTeardown();
    void sendKeyReply(const uint8_t *replayCtr, uint8_t keyInfoHi, uint8_t keyInfoLo);
    void handleGroupKeyMessage(const uint8_t *e, size_t eapolLen, uint16_t keyInfo);
    void handleTkipGroupFrame(const uint8_t *frame, size_t len, size_t hdrLen, uint8_t subtype);
    void deliverDecrypted(const uint8_t *frame, size_t plainLen, bool multicast);
    void recordApRsnIe(uint32_t idx, const uint8_t *frame, size_t len);
    uint32_t uptimeSeconds() const;

    // outputPacket helpers
    size_t mbuf_pkthdr_len(mbuf_t) { return outPkt.size(); }
    void mbuf_copydata(mbuf_t, size_t, size_t n, uint8_t *dst) { std::memcpy(dst, outPkt.data(), n); }

    // production functions (extracted)
    bool linkAuthorized() const;
    void completeLink();
    size_t buildRsnIE(uint8_t *out);
    void deliverEthernet(const uint8_t *da, const uint8_t *sa, uint16_t ethertype,
                         const uint8_t *payload, size_t payloadLen, bool multicast);
    void handleOpenDataFrame(const uint8_t *frame, size_t len, size_t hdrLen);
    void handleAuthResponse(const uint8_t *frame, size_t len);
    void handleAssocResponse(const uint8_t *frame, size_t len);
    void processRxFrame(const uint8_t *frame, size_t len, int8_t rssi);
    UInt32 outputPacket(mbuf_t m, void *param);
};
#include "glue_extract.inc"

typedef std::vector<uint8_t> Bytes;

// ---- frame builders -------------------------------------------------------------------------
static Bytes from_ds_data(const RTL8723BE &d, bool prot, bool qos, const uint8_t *da, const uint8_t *sa,
                          const Bytes &body) {
    Bytes f;
    f.push_back(qos ? 0x88 : 0x08);
    f.push_back((uint8_t)(0x02 | (prot ? 0x40 : 0)));     // From-DS
    f.push_back(0); f.push_back(0);
    f.insert(f.end(), da, da + 6);                        // addr1 = DA
    f.insert(f.end(), d.fConnectedBSSID, d.fConnectedBSSID + 6);   // addr2 = BSSID
    f.insert(f.end(), sa, sa + 6);                        // addr3 = SA
    f.push_back(0); f.push_back(0);
    if (qos) { f.push_back(0); f.push_back(0); }
    f.insert(f.end(), body.begin(), body.end());
    return f;
}
static Bytes llc(uint16_t et, const Bytes &payload) {
    Bytes b = {0xAA, 0xAA, 0x03, 0, 0, 0, (uint8_t)(et >> 8), (uint8_t)(et & 0xFF)};
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}
static void make_open(RTL8723BE &d) {
    rtl_rsn::ApHint h = {false, 0, 0, 0};
    rtl_rsn::ConnectPlan p;
    rtl_rsn::plan_connect(4, 0, h, rtl_rsn::current_driver_support(), p);
    d.fProfile = p.profile;
}
static Bytes assoc_resp(const RTL8723BE &d, uint16_t status, uint16_t aid) {
    Bytes f(30, 0);
    f[0] = 0x10;
    std::memcpy(&f[4], d.fMyMAC, 6);
    std::memcpy(&f[10], d.fConnectedBSSID, 6);
    std::memcpy(&f[16], d.fConnectedBSSID, 6);
    f[26] = (uint8_t)(status & 0xFF); f[27] = (uint8_t)(status >> 8);
    f[28] = (uint8_t)(aid & 0xFF); f[29] = (uint8_t)(0xC0 | (aid >> 8));
    return f;
}


static rtl_rsn::ApHint hint_of_mixed() {
    rtl_rsn::ApHint h;
    h.known = true; h.security = rtl_rsn::kSecWpaWpa2Psk;
    h.group = rtl_rsn::kCipherTkip; h.pairwise = rtl_rsn::kCipherTkip | rtl_rsn::kCipherCcmp;
    return h;
}

// ---- tests ------------------------------------------------------------------------------------
static void test_open_association() {
    RTL8723BE d;
    make_open(d);
    d.fState = kRTLStateAuthenticating;
    Bytes auth(30, 0);
    auth[26] = 2;                                           // transaction 2, status 0
    d.handleAuthResponse(auth.data(), auth.size());
    CHECK(d.fState == kRTLStateAssociating);
    CHECK(d.sent.size() == 1 && d.sent[0].queue == Q_MGNT);
    const Bytes &req = d.sent[0].frame;
    CHECK(req.size() > 30 && req[24] == 0x21 && req[25] == 0x04);        // no Privacy bit
    for (size_t i = 36; i + 1 < req.size(); ) { CHECK(req[i] != 48 && req[i] != 221); i += 2 + req[i + 1]; }

    Bytes ok = assoc_resp(d, 0, 5);
    d.handleAssocResponse(ok.data(), ok.size());
    CHECK(d.fState == kRTLStateConnected);                  // straight to Connected: no handshake
    CHECK(d.fAid == 5 && (d.msr & 0x03) == 0x02);
    CHECK(d.lastLinkFlags == (kIONetworkLinkActive | kIONetworkLinkValid) && d.ledCalls == 1);
    CHECK(!d.fKeyInstalled && d.linkAuthorized());

    // Rejected association: stays down
    RTL8723BE r;
    make_open(r);
    r.fState = kRTLStateAssociating;
    Bytes bad = assoc_resp(r, 17, 0);
    r.handleAssocResponse(bad.data(), bad.size());
    CHECK(r.fState == kRTLStateDisconnected && r.linkCalls == 0);
}

static void test_wpa2_association_unchanged() {
    RTL8723BE d;                                            // default profile = WPA2
    d.fState = kRTLStateAuthenticating;
    Bytes auth(30, 0);
    auth[26] = 2;
    d.handleAuthResponse(auth.data(), auth.size());
    CHECK(d.sent.size() == 1);
    const Bytes &req = d.sent[0].frame;
    CHECK(req[24] == 0x31 && req[25] == 0x04);                           // Privacy bit set
    static const uint8_t golden[22] = {0x30,0x14,0x01,0x00,0x00,0x0F,0xAC,0x04,0x01,0x00,0x00,0x0F,0xAC,0x04,
                                       0x01,0x00,0x00,0x0F,0xAC,0x02,0x00,0x00};
    CHECK(req.size() >= 22 && std::memcmp(&req[req.size() - 22], golden, 22) == 0);
    uint8_t ie[32];
    CHECK(d.buildRsnIE(ie) == 22 && std::memcmp(ie, golden, 22) == 0);

    Bytes ok = assoc_resp(d, 0, 9);
    d.handleAssocResponse(ok.data(), ok.size());
    CHECK(d.fState == kRTLStateHandshake);                  // NOT connected before the handshake
    CHECK(d.linkCalls == 0 && d.ledCalls == 0 && !d.linkAuthorized());
}

static void test_open_rx() {
    RTL8723BE d;
    make_open(d);
    d.fState = kRTLStateConnected;
    const uint8_t me[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const uint8_t srv[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    const uint8_t bc[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    // unicast IPv4, QoS and non-QoS
    Bytes f = from_ds_data(d, false, true, me, srv, llc(0x0800, {1, 2, 3, 4, 5}));
    d.processRxFrame(f.data(), f.size(), -40);
    CHECK(d.delivered.size() == 1);
    if (d.delivered.size() == 1) {
        const Bytes &e = d.delivered[0].eth;
        Bytes want = {0x02,0xAA,0xBB,0xCC,0xDD,0xEE, 0x02,0x99,0x88,0x77,0x66,0x55, 0x08,0x00, 1,2,3,4,5};
        CHECK(e == want);
    }
    Bytes g = from_ds_data(d, false, false, me, srv, llc(0x86DD, {9, 9}));
    d.processRxFrame(g.data(), g.size(), -40);
    CHECK(d.delivered.size() == 2 && d.delivered[1].eth.size() == 16);
    CHECK(d.fUcDelivered == 2);

    // broadcast ARP delivered; our own reflected broadcast is not
    Bytes b = from_ds_data(d, false, true, bc, srv, llc(0x0806, {7}));
    d.processRxFrame(b.data(), b.size(), -40);
    CHECK(d.delivered.size() == 3 && d.fBcDelivered == 1);
    Bytes echo = from_ds_data(d, false, true, bc, me, llc(0x0806, {7}));
    d.processRxFrame(echo.data(), echo.size(), -40);
    CHECK(d.delivered.size() == 3);

    // never delivered on an open link: EAPOL, protected frames, bad LLC, frames from another BSS, short
    Bytes eap = from_ds_data(d, false, true, me, srv, llc(0x888E, {1, 2, 3}));
    d.processRxFrame(eap.data(), eap.size(), -40);
    Bytes prot = from_ds_data(d, true, true, me, srv, Bytes(40, 0x55));
    d.processRxFrame(prot.data(), prot.size(), -40);
    Bytes badLlc = from_ds_data(d, false, true, me, srv, Bytes{0x01, 0x02, 0x03, 0, 0, 0, 0x08, 0x00, 1});
    d.processRxFrame(badLlc.data(), badLlc.size(), -40);
    Bytes other = from_ds_data(d, false, true, me, srv, llc(0x0800, {1}));
    other[10] ^= 0xFF;                                      // another BSSID
    d.processRxFrame(other.data(), other.size(), -40);
    Bytes nulld = from_ds_data(d, false, true, me, srv, llc(0x0800, {1}));
    nulld[0] = 0xC8;                                        // QoS Null subtype (bit 2 set)
    d.processRxFrame(nulld.data(), nulld.size(), -40);
    Bytes tiny = from_ds_data(d, false, true, me, srv, Bytes{0xAA, 0xAA, 0x03});
    d.processRxFrame(tiny.data(), tiny.size(), -40);
    CHECK(d.delivered.size() == 3 && d.eapolCalls == 0);

    // exact-size heap copy of the shortest valid frame (empty payload): ASan guards over-reads
    Bytes minimal = from_ds_data(d, false, true, me, srv, llc(0x0800, {}));
    std::vector<uint8_t> heap(minimal.begin(), minimal.end());
    d.processRxFrame(heap.data(), heap.size(), -40);
    CHECK(d.delivered.size() == 4);

    // not associated yet -> nothing is delivered
    d.fState = kRTLStateAssociating;
    d.processRxFrame(f.data(), f.size(), -40);
    CHECK(d.delivered.size() == 4);
}

static void test_wpa2_rx_policy_unchanged() {
    const uint8_t me[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const uint8_t srv[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};

    // WPA2: unprotected data is never delivered, in any state, even when the keys are installed.
    RTL8723BE d;
    d.fState = kRTLStateConnected;
    d.fKeyInstalled = true;
    Bytes plain = from_ds_data(d, false, true, me, srv, llc(0x0800, {1, 2, 3}));
    d.processRxFrame(plain.data(), plain.size(), -40);
    CHECK(d.delivered.empty());
    // EAPOL still goes to the handshake handler (also before the keys are installed)
    Bytes eap = from_ds_data(d, false, true, me, srv, llc(0x888E, std::vector<uint8_t>(110, 0)));
    d.processRxFrame(eap.data(), eap.size(), -40);
    d.fKeyInstalled = false;
    d.fState = kRTLStateHandshake;
    d.processRxFrame(eap.data(), eap.size(), -40);
    CHECK(d.sent.empty() && d.delivered.empty());          // garbage "EAPOL" is ignored by the real handler

    // CCMP: encrypt a frame with the production crypto, receive it, get the plaintext back.
    RTL8723BE c;
    c.fState = kRTLStateConnected;
    c.fKeyInstalled = true;
    for (int i = 0; i < 16; ++i) c.fPTK[32 + i] = (uint8_t)(0x10 + i);
    const Bytes payload = {0xDE, 0xAD, 0xBE, 0xEF, 0x01};
    Bytes hdr = from_ds_data(c, true, true, me, srv, Bytes{});
    uint64_t pn = 7;
    Bytes ccmp = {(uint8_t)pn, 0, 0, 0x20, 0, 0, 0, 0};
    uint8_t nonce[13], aad[30];
    Bytes frame = hdr;
    frame.insert(frame.end(), ccmp.begin(), ccmp.end());
    rtl_crypto::ccmp_build_nonce(frame.data(), hdr.size(), pn, nonce);
    size_t aadLen = rtl_crypto::ccmp_build_aad(frame.data(), hdr.size(), aad);
    Bytes pt = llc(0x0800, payload), ct(pt.size()), mic(8);
    CHECK(rtl_crypto::ccmp_encrypt(c.fPTK + 32, nonce, aad, aadLen, pt.data(), pt.size(), ct.data(), mic.data()));
    frame.insert(frame.end(), ct.begin(), ct.end());
    frame.insert(frame.end(), mic.begin(), mic.end());
    c.processRxFrame(frame.data(), frame.size(), -40);
    CHECK(c.delivered.size() == 1);
    if (c.delivered.size() == 1) {
        Bytes want(srv, srv + 0);
        want.assign(me, me + 6); want.insert(want.end(), srv, srv + 6);
        want.push_back(0x08); want.push_back(0x00);
        want.insert(want.end(), payload.begin(), payload.end());
        CHECK(c.delivered[0].eth == want);
    }
    c.processRxFrame(frame.data(), frame.size(), -40);      // replay: dropped
    CHECK(c.delivered.size() == 1 && c.fUcReplay == 1);
    Bytes tampered = frame;
    tampered[tampered.size() - 1] ^= 1;
    ccmp[0] = 8;                                            // fresh PN so only the MIC can fail
    tampered[hdr.size()] = 8;
    c.processRxFrame(tampered.data(), tampered.size(), -40);
    CHECK(c.delivered.size() == 1 && c.fUcMicFail == 1);

    // keys not installed: protected frame dropped
    RTL8723BE n;
    n.fState = kRTLStateConnected;
    n.fKeyInstalled = false;
    n.processRxFrame(frame.data(), frame.size(), -40);
    CHECK(n.delivered.empty());
    // a protected frame on an open link is dropped too
    RTL8723BE o;
    make_open(o);
    o.fState = kRTLStateConnected;
    o.processRxFrame(frame.data(), frame.size(), -40);
    CHECK(o.delivered.empty());

    // A secured profile whose pairwise cipher is not implemented drops (the TKIP hook, step 3)
    RTL8723BE t;
    t.fState = kRTLStateConnected;
    t.fKeyInstalled = true;
    t.fProfile.pairwise = rtl_rsn::kCipherTkip;
    for (int i = 0; i < 16; ++i) t.fPTK[32 + i] = (uint8_t)(0x10 + i);
    t.processRxFrame(frame.data(), frame.size(), -40);
    CHECK(t.delivered.empty());
}

static void set_out(RTL8723BE &d, uint16_t et, const Bytes &payload, const uint8_t *dst) {
    d.outPkt.assign(dst, dst + 6);
    d.outPkt.insert(d.outPkt.end(), d.fMyMAC, d.fMyMAC + 6);
    d.outPkt.push_back((uint8_t)(et >> 8)); d.outPkt.push_back((uint8_t)et);
    d.outPkt.insert(d.outPkt.end(), payload.begin(), payload.end());
}

static void test_tx() {
    const uint8_t dst[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};

    // open: clear QoS data, no Protected bit, no CCMP header, nothing after the payload
    RTL8723BE o;
    make_open(o);
    o.fState = kRTLStateConnected;
    set_out(o, 0x0800, {1, 2, 3, 4, 5, 6}, dst);
    CHECK(o.outputPacket(o.outPkt.data(), nullptr) == kIOReturnOutputSuccess);
    CHECK(o.sent.size() == 1 && o.sent[0].queue == Q_BE);
    if (o.sent.size() == 1) {
        const Bytes &f = o.sent[0].frame;
        CHECK(f.size() == 26 + 8 + 6);
        CHECK(f[0] == 0x88 && f[1] == 0x01);
        CHECK(std::memcmp(&f[4], o.fConnectedBSSID, 6) == 0 && std::memcmp(&f[10], o.fMyMAC, 6) == 0 &&
              std::memcmp(&f[16], dst, 6) == 0);
        const Bytes tail = {0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00, 1, 2, 3, 4, 5, 6};
        CHECK(Bytes(f.begin() + 26, f.end()) == tail);
    }
    CHECK(o.fTxPN == 1);                                    // no CCMP packet number consumed
    // open: EAPOL from user space is refused; not associated -> dropped; TX failure counted
    set_out(o, 0x888E, {1}, dst);
    CHECK(o.outputPacket(o.outPkt.data(), nullptr) == kIOReturnOutputDropped);
    set_out(o, 0x0800, {1}, dst);
    o.failTx = true;
    CHECK(o.outputPacket(o.outPkt.data(), nullptr) == kIOReturnOutputDropped && o.fTxErrors == 1);
    o.failTx = false;
    o.fState = kRTLStateAssociating;
    CHECK(o.outputPacket(o.outPkt.data(), nullptr) == kIOReturnOutputDropped);

    // WPA2: protected, CCMP header, PN consumed; dropped until the keys are installed
    RTL8723BE w;
    w.fState = kRTLStateConnected;
    w.fKeyInstalled = false;
    set_out(w, 0x0800, {1, 2, 3, 4, 5, 6}, dst);
    CHECK(w.outputPacket(w.outPkt.data(), nullptr) == kIOReturnOutputDropped && w.sent.empty());
    w.fKeyInstalled = true;
    CHECK(w.outputPacket(w.outPkt.data(), nullptr) == kIOReturnOutputSuccess);
    CHECK(w.sent.size() == 1);
    if (w.sent.size() == 1) {
        const Bytes &f = w.sent[0].frame;
        CHECK(f[0] == 0x88 && f[1] == 0x41);                // To-DS | Protected
        CHECK(f.size() == 26 + 8 + (8 + 6) + 8);            // header + CCMP hdr + LLC/payload + MIC
        CHECK(f[26] == 1 && f[29] == 0x20);                 // PN 1, ExtIV
    }
    CHECK(w.fTxPN == 2);
    // WPA2 with an unimplemented pairwise cipher must not send anything (and not in the clear)
    RTL8723BE t;
    t.fState = kRTLStateConnected;
    t.fKeyInstalled = true;
    t.fProfile.pairwise = rtl_rsn::kCipherTkip;
    set_out(t, 0x0800, {1}, dst);
    CHECK(t.outputPacket(t.outPkt.data(), nullptr) == kIOReturnOutputDropped && t.sent.empty());
}


// ---- step 3: synthetic authenticator, handshake, downgrade check, TKIP group, rekey -------------
// EAPOL-Key frames are built with the production crypto exactly as an AP would: PTK by PRF-512,
// MIC by HMAC-SHA1-128, key data by AES key wrap.
struct Authenticator {
    uint8_t pmk[32], anonce[32], ptk[64];
    Authenticator() {
        for (int i = 0; i < 32; ++i) { pmk[i] = (uint8_t)(0x40 + i); anonce[i] = (uint8_t)(0x90 + 3 * i); }
        std::memset(ptk, 0, sizeof(ptk));
    }
    void derive(const RTL8723BE &d) {
        rtl_crypto::prf_512(pmk, "Pairwise key expansion", d.fConnectedBSSID, d.fMyMAC, anonce, d.fSNonce, ptk);
    }
};

static Bytes pad_key_data(Bytes kd) {
    if (kd.size() % 8 || kd.size() < 16) {
        kd.push_back(0xDD);
        while (kd.size() % 8 || kd.size() < 16) kd.push_back(0x00);
    }
    return kd;
}

// EAPOL-Key (descriptor 2) as a complete From-DS data frame from the AP.
static Bytes eapol_frame(const RTL8723BE &d, const Authenticator &a, uint16_t keyInfo, uint64_t replay,
                         const Bytes &keyData, bool wrap, bool badMic = false) {
    Bytes kd = keyData;
    if (wrap) {
        Bytes padded = pad_key_data(keyData);
        kd.assign(padded.size() + 8, 0);
        CHECK(rtl_crypto::aes_key_wrap(a.ptk + 16, padded.data(), padded.size(), kd.data()));
    }
    Bytes k(99 + kd.size(), 0);
    k[0] = 0x02; k[1] = 0x03;
    const size_t body = 95 + kd.size();
    k[2] = (uint8_t)(body >> 8); k[3] = (uint8_t)body;
    k[4] = 0x02;
    k[5] = (uint8_t)(keyInfo >> 8); k[6] = (uint8_t)keyInfo;
    k[8] = 0x10;
    for (int i = 0; i < 8; ++i) k[9 + i] = (uint8_t)(replay >> (56 - 8 * i));
    std::memcpy(&k[17], a.anonce, 32);
    k[97] = (uint8_t)(kd.size() >> 8); k[98] = (uint8_t)kd.size();
    if (!kd.empty()) std::memcpy(&k[99], kd.data(), kd.size());
    if (keyInfo & 0x0100) {
        uint8_t dig[20];
        rtl_crypto::hmac_sha1(a.ptk, 16, k.data(), k.size(), dig);
        std::memcpy(&k[81], dig, 16);
        if (badMic) k[81] ^= 0x01;
    }
    const uint8_t me[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    return from_ds_data(d, false, false, me, d.fConnectedBSSID, llc(0x888E, k));
}

static bool mic_ok(const Authenticator &a, Bytes k) {         // verify the MIC of an EAPOL-Key body
    uint8_t got[16];
    std::memcpy(got, &k[81], 16);
    std::memset(&k[81], 0, 16);
    uint8_t dig[20];
    rtl_crypto::hmac_sha1(a.ptk, 16, k.data(), k.size(), dig);
    return std::memcmp(got, dig, 16) == 0;
}
static Bytes sent_eapol(const Sent &s) { return Bytes(s.frame.begin() + 32, s.frame.end()); }

static Bytes rsn_for(const rtl_rsn::JoinProfile &p) {
    uint8_t ie[rtl_rsn::kMaxRsnIeLen];
    size_t n = rtl_rsn::build_rsn_ie(p, ie, sizeof(ie));
    return Bytes(ie, ie + n);
}
static rtl_rsn::JoinProfile mixed_profile() {
    rtl_rsn::ConnectPlan plan;
    CHECK(rtl_rsn::plan_connect(5, 12, hint_of_mixed(), rtl_rsn::current_driver_support(), plan) == rtl_rsn::kConnectOk);
    return plan.profile;
}

static Bytes gtk_kde_of(uint8_t keyinfo, const Bytes &gtk) {
    Bytes b = {0xDD, (uint8_t)(6 + gtk.size()), 0x00, 0x0F, 0xAC, 0x01, keyinfo, 0x00};
    b.insert(b.end(), gtk.begin(), gtk.end());
    return b;
}

// Runs M1 -> M2 -> M3 -> M4 against the real handler. `m3Data` is the plaintext key data of M3.
static void run_handshake(RTL8723BE &d, Authenticator &a, const Bytes &m3Data, bool m3Wrapped = true) {
    d.fState = kRTLStateHandshake;
    std::memcpy(d.fPMK, a.pmk, 32);
    Bytes m1 = eapol_frame(d, a, 0x008A, 1, Bytes(), false);
    d.processRxFrame(m1.data(), m1.size(), -40);
    a.derive(d);
    Bytes m3 = eapol_frame(d, a, 0x13CA, 2, m3Data, m3Wrapped);
    d.processRxFrame(m3.data(), m3.size(), -40);
}

static Bytes qos_hdr_frame(const RTL8723BE &d, const uint8_t *da, const uint8_t *sa, uint8_t tid, bool prot) {
    Bytes h = from_ds_data(d, prot, true, da, sa, Bytes());
    h[24] = tid;
    return h;
}
static Bytes ccmp_frame(const RTL8723BE &d, const uint8_t *key, uint8_t keyId, uint64_t pn, const uint8_t *da,
                        const uint8_t *sa, const Bytes &llcPayload) {
    Bytes frame = qos_hdr_frame(d, da, sa, 0, true);
    const size_t hdrLen = frame.size();
    Bytes ccmp = {(uint8_t)pn, (uint8_t)(pn >> 8), 0, (uint8_t)(0x20 | (keyId << 6)),
                  (uint8_t)(pn >> 16), (uint8_t)(pn >> 24), (uint8_t)(pn >> 32), (uint8_t)(pn >> 40)};
    frame.insert(frame.end(), ccmp.begin(), ccmp.end());
    uint8_t nonce[13], aad[30];
    rtl_crypto::ccmp_build_nonce(frame.data(), hdrLen, pn, nonce);
    size_t aadLen = rtl_crypto::ccmp_build_aad(frame.data(), hdrLen, aad);
    Bytes ct(llcPayload.size()), mic(8);
    CHECK(rtl_crypto::ccmp_encrypt(key, nonce, aad, aadLen, llcPayload.data(), llcPayload.size(), ct.data(), mic.data()));
    frame.insert(frame.end(), ct.begin(), ct.end());
    frame.insert(frame.end(), mic.begin(), mic.end());
    return frame;
}
static Bytes tkip_frame(const RTL8723BE &d, const uint8_t *gtk, uint8_t keyId, uint64_t tsc, const uint8_t *da,
                        const uint8_t *sa, const Bytes &llcPayload, bool badMic = false, bool badIcv = false,
                        uint8_t tid = 3, const uint8_t *micKey = nullptr) {
    Bytes frame = qos_hdr_frame(d, da, sa, tid, true);
    const uint32_t iv32 = (uint32_t)(tsc >> 16);
    const uint16_t iv16 = (uint16_t)(tsc & 0xFFFF);
    Bytes iv = {(uint8_t)(iv16 >> 8), (uint8_t)(((iv16 >> 8) | 0x20) & 0x7F), (uint8_t)iv16,
                (uint8_t)(0x20 | (keyId << 6)), (uint8_t)iv32, (uint8_t)(iv32 >> 8), (uint8_t)(iv32 >> 16),
                (uint8_t)(iv32 >> 24)};
    uint8_t mic[8];
    rtl_crypto::tkip_michael_mic(micKey ? micKey : gtk + 16, da, sa, tid, llcPayload.data(), llcPayload.size(), mic);
    if (badMic) mic[0] ^= 0x01;
    Bytes plain = llcPayload;
    plain.insert(plain.end(), mic, mic + 8);
    Bytes enc(plain.size() + 4);
    CHECK(rtl_crypto::tkip_encrypt(gtk, d.fConnectedBSSID, iv32, iv16, plain.data(), plain.size(), enc.data()));
    if (badIcv) enc[enc.size() - 1] ^= 0x01;
    frame.insert(frame.end(), iv.begin(), iv.end());
    frame.insert(frame.end(), enc.begin(), enc.end());
    return frame;
}
static const uint8_t kMe[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
static const uint8_t kSrv[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
static const uint8_t kBc[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static Bytes eth_of(const uint8_t *da, const uint8_t *sa, uint16_t et, const Bytes &payload) {
    Bytes e(da, da + 6);
    e.insert(e.end(), sa, sa + 6);
    e.push_back((uint8_t)(et >> 8)); e.push_back((uint8_t)et);
    e.insert(e.end(), payload.begin(), payload.end());
    return e;
}

static void test_pure_wpa2_handshake() {
    RTL8723BE d;                                            // default (pure WPA2) profile
    Authenticator a;
    const Bytes rsn = rsn_for(d.fProfile);
    CHECK(rsn.size() == 22);
    d.fBaselineRsnLen = (uint8_t)rsn.size();
    std::memcpy(d.fBaselineRsn, rsn.data(), rsn.size());
    const Bytes gtk(16, 0x5A);
    Bytes kd = rsn; Bytes kde = gtk_kde_of(0x01, gtk); kd.insert(kd.end(), kde.begin(), kde.end());
    run_handshake(d, a, kd);

    // M2 as before step 3: Pairwise|MIC|v2 key info, our RSN IE, valid MIC under the new PTK
    CHECK(d.sent.size() == 2);
    if (d.sent.size() == 2) {
        Bytes m2 = sent_eapol(d.sent[0]);
        CHECK(m2.size() == 99 + 22 && m2[5] == 0x01 && m2[6] == 0x0A && m2[97] == 0 && m2[98] == 22);
        CHECK(Bytes(m2.begin() + 99, m2.end()) == rsn && mic_ok(a, m2));
        Bytes m4 = sent_eapol(d.sent[1]);
        CHECK(m4.size() == 99 && m4[5] == 0x03 && m4[6] == 0x0A && m4[16] == 2 && mic_ok(a, m4));
    }
    CHECK(d.fState == kRTLStateConnected && d.fKeyInstalled && d.linkAuthorized());
    CHECK(d.fGtkLen == 16 && d.fGtkKeyId == 1 && std::memcmp(d.fGTK, gtk.data(), 16) == 0);
    CHECK(std::memcmp(d.fPTK, a.ptk, 64) == 0 && d.ledCalls == 1);

    // Group CCMP: only the installed key index is accepted
    Bytes pay = llc(0x0806, {1, 2, 3});
    Bytes g1 = ccmp_frame(d, d.fGTK, 1, 5, kBc, kSrv, pay);
    d.processRxFrame(g1.data(), g1.size(), -40);
    CHECK(d.delivered.size() == 1 && d.delivered[0].eth == eth_of(kBc, kSrv, 0x0806, {1, 2, 3}));
    Bytes g2 = ccmp_frame(d, d.fGTK, 2, 6, kBc, kSrv, pay);
    d.processRxFrame(g2.data(), g2.size(), -40);
    CHECK(d.delivered.size() == 1);                         // key index 2 is not the installed one
    d.processRxFrame(g1.data(), g1.size(), -40);
    CHECK(d.delivered.size() == 1);                         // replay
    Bytes u1 = ccmp_frame(d, d.fPTK + 32, 0, 9, kMe, kSrv, llc(0x0800, {9}));
    d.processRxFrame(u1.data(), u1.size(), -40);
    CHECK(d.delivered.size() == 2 && d.fUcDelivered == 1);

    // Retransmitted M3 (new replay counter): keys and TX PN preserved, M4 answered again
    d.fTxPN = 77;
    Bytes m3b = eapol_frame(d, a, 0x13CA, 3, kd, true);
    d.processRxFrame(m3b.data(), m3b.size(), -40);
    CHECK(d.fTxPN == 77 && d.sent.size() == 3 && d.fState == kRTLStateConnected);

    // ---- group key handshake (rekey) ----
    const Bytes gtk2(16, 0x77);
    Bytes r1 = eapol_frame(d, a, 0x1382, 10, gtk_kde_of(0x02, gtk2), true);
    d.processRxFrame(r1.data(), r1.size(), -40);
    CHECK(d.sent.size() == 4);
    if (d.sent.size() == 4) {
        Bytes m = sent_eapol(d.sent[3]);
        CHECK(m.size() == 99 && m[5] == 0x03 && m[6] == 0x02 && m[16] == 10 && mic_ok(a, m));   // group msg 2
    }
    CHECK(d.fGtkKeyId == 2 && d.fGtkLen == 16 && std::memcmp(d.fGTK, gtk2.data(), 16) == 0);
    Bytes n1 = ccmp_frame(d, d.fGTK, 2, 1, kBc, kSrv, pay);   // PN restarts with the new key
    d.processRxFrame(n1.data(), n1.size(), -40);
    CHECK(d.delivered.size() == 3);
    Bytes old = ccmp_frame(d, gtk.data(), 1, 50, kBc, kSrv, pay);
    d.processRxFrame(old.data(), old.size(), -40);
    CHECK(d.delivered.size() == 3);                         // the old key index is gone

    // Not applied: replayed counter, bad MIC, wrong descriptor version, wrong key length, no encryption
    const size_t sentBefore = d.sent.size();
    const Bytes gtk3(16, 0x33);
    Bytes dup = eapol_frame(d, a, 0x1382, 10, gtk_kde_of(0x03, gtk3), true);
    d.processRxFrame(dup.data(), dup.size(), -40);
    Bytes bad = eapol_frame(d, a, 0x1382, 11, gtk_kde_of(0x03, gtk3), true, true);
    d.processRxFrame(bad.data(), bad.size(), -40);
    Bytes v1 = eapol_frame(d, a, 0x1381, 12, gtk_kde_of(0x03, gtk3), true);
    d.processRxFrame(v1.data(), v1.size(), -40);
    Bytes noenc = eapol_frame(d, a, 0x0382, 13, gtk_kde_of(0x03, gtk3), false);
    d.processRxFrame(noenc.data(), noenc.size(), -40);
    Bytes wrongLen = eapol_frame(d, a, 0x1382, 14, gtk_kde_of(0x03, Bytes(32, 0x44)), true);
    d.processRxFrame(wrongLen.data(), wrongLen.size(), -40);   // a TKIP-sized GTK on a CCMP group
    CHECK(d.sent.size() == sentBefore && d.fGtkKeyId == 2 && std::memcmp(d.fGTK, gtk2.data(), 16) == 0);
    // ... and it works again afterwards with a fresh counter
    Bytes ok2 = eapol_frame(d, a, 0x1382, 20, gtk_kde_of(0x03, gtk3), true);
    d.processRxFrame(ok2.data(), ok2.size(), -40);
    CHECK(d.sent.size() == sentBefore + 1 && d.fGtkKeyId == 3 && d.fGTK[0] == 0x33);

    // Rekey that reuses the SAME key index: the new GTK restarts its packet numbers, so PN 1 must
    // be accepted again even after the old key reached PN 100 (and the old key must be gone).
    const size_t delBefore = d.delivered.size();
    Bytes hi = ccmp_frame(d, d.fGTK, 3, 100, kBc, kSrv, pay);
    d.processRxFrame(hi.data(), hi.size(), -40);
    CHECK(d.delivered.size() == delBefore + 1);
    const Bytes gtk4(16, 0x44);
    Bytes same = eapol_frame(d, a, 0x1382, 30, gtk_kde_of(0x03, gtk4), true);
    d.processRxFrame(same.data(), same.size(), -40);
    CHECK(d.fGtkKeyId == 3 && d.fGTK[0] == 0x44);
    Bytes lo = ccmp_frame(d, d.fGTK, 3, 1, kBc, kSrv, pay);
    d.processRxFrame(lo.data(), lo.size(), -40);
    CHECK(d.delivered.size() == delBefore + 2);
    Bytes stale = ccmp_frame(d, gtk3.data(), 3, 101, kBc, kSrv, pay);       // old key, same index
    d.processRxFrame(stale.data(), stale.size(), -40);
    CHECK(d.delivered.size() == delBefore + 2);

    // A group message before the keys are installed is ignored
    RTL8723BE h;
    Authenticator ha;
    h.fState = kRTLStateHandshake;
    std::memcpy(ha.ptk, a.ptk, 64);
    Bytes early = eapol_frame(h, ha, 0x1382, 5, gtk_kde_of(0x01, gtk), true);
    h.processRxFrame(early.data(), early.size(), -40);
    CHECK(h.sent.empty() && h.fGtkLen == 0);
}

static void test_m3_downgrade() {
    const Bytes gtk(16, 0x5A);
    for (int variant = 0; variant < 5; ++variant) {
        RTL8723BE d;
        Authenticator a;
        const Bytes rsn = rsn_for(d.fProfile);
        d.fBaselineRsnLen = (uint8_t)rsn.size();
        std::memcpy(d.fBaselineRsn, rsn.data(), rsn.size());
        Bytes m3rsn = rsn;
        Bytes kd;
        bool expectAbort = true;
        switch (variant) {
        case 0: expectAbort = false; kd = m3rsn; break;                                    // identical
        case 1: m3rsn[19] ^= 0x01; kd = m3rsn; break;                                       // AKM changed
        case 2: m3rsn[13] = 0x02; kd = m3rsn; break;                                        // pairwise CCMP -> TKIP
        case 3: break;                                                                      // no RSN IE at all
        case 4: d.fBaselineRsnLen = 0; expectAbort = false; kd = m3rsn; m3rsn[19] ^= 1; kd = m3rsn; break;  // no baseline: skipped
        }
        Bytes kde = gtk_kde_of(0x01, gtk);
        kd.insert(kd.end(), kde.begin(), kde.end());
        run_handshake(d, a, kd);
        if (expectAbort) {
            CHECK(d.fState == kRTLStateDisconnected && !d.fKeyInstalled && d.fGtkLen == 0);
            CHECK(d.sent.size() == 2 && d.sent[1].frame[0] == 0xC0);       // M2 then a deauth; never an M4
            bool allZero = true;
            for (uint8_t b : d.fPTK) if (b) allZero = false;
            CHECK(allZero && d.linkCalls == 1);                              // keys wiped, link only went down
            Bytes pay = llc(0x0800, {1});
            Bytes u = ccmp_frame(d, a.ptk + 32, 0, 1, kMe, kSrv, pay);
            d.processRxFrame(u.data(), u.size(), -40);
            CHECK(d.delivered.empty());
        } else {
            CHECK(d.fState == kRTLStateConnected && d.fKeyInstalled && d.sent.size() == 2);
        }
    }
    // Key data that cannot be decrypted (not wrapped) while a baseline exists = treated as missing RSN IE
    RTL8723BE d;
    Authenticator a;
    const Bytes rsn = rsn_for(d.fProfile);
    d.fBaselineRsnLen = (uint8_t)rsn.size();
    std::memcpy(d.fBaselineRsn, rsn.data(), rsn.size());
    d.fState = kRTLStateHandshake;
    std::memcpy(d.fPMK, a.pmk, 32);
    Bytes m1 = eapol_frame(d, a, 0x008A, 1, Bytes(), false);
    d.processRxFrame(m1.data(), m1.size(), -40);
    a.derive(d);
    Bytes junk(32, 0x11);
    Bytes m3 = eapol_frame(d, a, 0x13CA, 2, junk, false);
    d.processRxFrame(m3.data(), m3.size(), -40);
    CHECK(d.fState == kRTLStateDisconnected && !d.fKeyInstalled);
}

static void test_mixed_tkip_group() {
    RTL8723BE d;
    Authenticator a;
    d.fProfile = mixed_profile();
    CHECK(d.fProfile.group == rtl_rsn::kCipherTkip && d.fProfile.pairwise == rtl_rsn::kCipherCcmp);
    const Bytes rsn = rsn_for(d.fProfile);
    d.fBaselineRsnLen = (uint8_t)rsn.size();
    std::memcpy(d.fBaselineRsn, rsn.data(), rsn.size());
    Bytes gtk(32);
    for (int i = 0; i < 32; ++i) gtk[i] = (uint8_t)(0xC0 + i);
    Bytes kd = rsn; Bytes kde = gtk_kde_of(0x01, gtk); kd.insert(kd.end(), kde.begin(), kde.end());
    run_handshake(d, a, kd);

    // M2 carries the mixed RSN IE (group TKIP, pairwise CCMP); association request too
    CHECK(d.sent.size() == 2);
    if (d.sent.size() == 2) {
        Bytes m2 = sent_eapol(d.sent[0]);
        CHECK(Bytes(m2.begin() + 99, m2.end()) == rsn && rsn[7] == 0x02 && rsn[13] == 0x04 && mic_ok(a, m2));
    }
    CHECK(d.fState == kRTLStateConnected && d.fGtkLen == 32 && d.fGtkKeyId == 1);
    CHECK(std::memcmp(d.fGTK, gtk.data(), 32) == 0);

    // TKIP group frames: delivered with the Michael key at GTK[16..23]
    const Bytes pay = llc(0x0800, {1, 2, 3, 4, 5, 6, 7});
    Bytes t1 = tkip_frame(d, d.fGTK, 1, 1, kBc, kSrv, pay);
    d.processRxFrame(t1.data(), t1.size(), -40);
    CHECK(d.delivered.size() == 1 && d.delivered[0].eth == eth_of(kBc, kSrv, 0x0800, {1, 2, 3, 4, 5, 6, 7}));
    d.processRxFrame(t1.data(), t1.size(), -40);
    CHECK(d.delivered.size() == 1);                                           // replay (same TSC)
    Bytes t2 = tkip_frame(d, d.fGTK, 1, 0x0000FFFF0001ull + 1, kBc, kSrv, pay);   // TSC with iv32 != 0
    d.processRxFrame(t2.data(), t2.size(), -40);
    CHECK(d.delivered.size() == 2);
    Bytes tOld = tkip_frame(d, d.fGTK, 1, 5, kBc, kSrv, pay);
    d.processRxFrame(tOld.data(), tOld.size(), -40);
    CHECK(d.delivered.size() == 2);                                           // lower TSC than the last good one
    Bytes tKey = tkip_frame(d, d.fGTK, 2, 0x20000, kBc, kSrv, pay);
    d.processRxFrame(tKey.data(), tKey.size(), -40);
    CHECK(d.delivered.size() == 2 && d.fTkipIcvFail == 0 && d.fTkipMicFail == 0);   // other key index: silently dropped
    Bytes tIcv = tkip_frame(d, d.fGTK, 1, 0x100000010ull, kBc, kSrv, pay, false, true);
    d.processRxFrame(tIcv.data(), tIcv.size(), -40);
    CHECK(d.delivered.size() == 2 && d.fTkipIcvFail == 1 && d.fTkipMicFail == 0);  // bad ICV is not a Michael failure
    Bytes tMicKey = tkip_frame(d, d.fGTK, 1, 0x100000011ull, kBc, kSrv, pay, false, false, 3, d.fGTK + 24);
    d.processRxFrame(tMicKey.data(), tMicKey.size(), -40);
    CHECK(d.delivered.size() == 2 && d.fTkipMicFail == 1);                    // the other Michael key (GTK[24..31]) is wrong
    CHECK(d.fState == kRTLStateConnected && !d.fMicBlockActive);
    // short / truncated TKIP frames at every length: no crash, no delivery (ASan on exact-size copies)
    for (size_t n = 0; n < t1.size(); ++n) {
        std::vector<uint8_t> heap(t1.begin(), t1.begin() + n);
        d.processRxFrame(heap.empty() ? nullptr : heap.data(), n, -40);
    }
    CHECK(d.delivered.size() == 2);

    // Unicast stays CCMP: a TKIP-protected unicast frame is never accepted
    Bytes uT = tkip_frame(d, d.fPTK + 32, 0, 0x40000, kMe, kSrv, pay);
    d.processRxFrame(uT.data(), uT.size(), -40);
    CHECK(d.delivered.size() == 2);
    Bytes uC = ccmp_frame(d, d.fPTK + 32, 0, 3, kMe, kSrv, pay);
    d.processRxFrame(uC.data(), uC.size(), -40);
    CHECK(d.delivered.size() == 3);
    // A CCMP-protected group frame on a TKIP group is not decrypted with the TKIP key either
    Bytes gC = ccmp_frame(d, d.fGTK, 1, 8, kBc, kSrv, pay);
    d.processRxFrame(gC.data(), gC.size(), -40);
    CHECK(d.delivered.size() == 3);

    // TX in mixed mode: CCMP with the pairwise key, also to a broadcast destination
    Bytes outPay = {1, 2, 3, 4};
    d.outPkt.assign(kBc, kBc + 6);
    d.outPkt.insert(d.outPkt.end(), kMe, kMe + 6);
    d.outPkt.push_back(0x08); d.outPkt.push_back(0x06);
    d.outPkt.insert(d.outPkt.end(), outPay.begin(), outPay.end());
    const size_t sentN = d.sent.size();
    CHECK(d.outputPacket(d.outPkt.data(), nullptr) == kIOReturnOutputSuccess);
    CHECK(d.sent.size() == sentN + 1 && d.sent.back().frame[1] == 0x41 && d.sent.back().frame[29] == 0x20);

    // Group key handshake on a TKIP group: 32-byte GTK, new key index, MIC key follows the new GTK
    Bytes gtk2(32);
    for (int i = 0; i < 32; ++i) gtk2[i] = (uint8_t)(0x10 + i);
    Bytes r1 = eapol_frame(d, a, 0x1382, 10, gtk_kde_of(0x02, gtk2), true);
    d.processRxFrame(r1.data(), r1.size(), -40);
    CHECK(d.fGtkLen == 32 && d.fGtkKeyId == 2 && std::memcmp(d.fGTK, gtk2.data(), 32) == 0);
    CHECK(sent_eapol(d.sent.back())[6] == 0x02 && mic_ok(a, sent_eapol(d.sent.back())));
    Bytes t3 = tkip_frame(d, d.fGTK, 2, 1, kBc, kSrv, pay);
    d.processRxFrame(t3.data(), t3.size(), -40);
    CHECK(d.delivered.size() == 4);                                           // TSC restarted with the new GTK
    const size_t keep = d.sent.size();
    Bytes wrong = eapol_frame(d, a, 0x1382, 11, gtk_kde_of(0x03, Bytes(16, 0x99)), true);   // CCMP-sized GTK on TKIP
    d.processRxFrame(wrong.data(), wrong.size(), -40);
    CHECK(d.sent.size() == keep && d.fGtkLen == 32 && d.fGtkKeyId == 2);

    // A 16-byte GTK in M3 for a TKIP group: no usable GTK, unicast still works, group is off
    RTL8723BE w;
    Authenticator wa;
    w.fProfile = mixed_profile();
    Bytes kd2 = rsn; Bytes bad16 = gtk_kde_of(0x01, Bytes(16, 0x66)); kd2.insert(kd2.end(), bad16.begin(), bad16.end());
    w.fBaselineRsnLen = (uint8_t)rsn.size(); std::memcpy(w.fBaselineRsn, rsn.data(), rsn.size());
    run_handshake(w, wa, kd2);
    CHECK(w.fState == kRTLStateConnected && w.fGtkLen == 0);
    Bytes wt = tkip_frame(w, d.fGTK, 1, 1, kBc, kSrv, pay);
    w.processRxFrame(wt.data(), wt.size(), -40);
    CHECK(w.delivered.empty());
}

static void test_countermeasures_glue() {
    auto setup = [](RTL8723BE &d, Authenticator &a) {
        d.fProfile = mixed_profile();
        Bytes gtk(32, 0x31);
        Bytes kd = rsn_for(d.fProfile); Bytes kde = gtk_kde_of(0x01, gtk); kd.insert(kd.end(), kde.begin(), kde.end());
        run_handshake(d, a, kd);
    };
    const Bytes pay = llc(0x0800, {1, 2, 3});
    // two Michael failures 10 s apart: disconnect + block
    {
        RTL8723BE d; Authenticator a; setup(d, a);
        CHECK(d.fState == kRTLStateConnected);
        g_fake_ns = 100ull * 1000000000ull;
        Bytes f1 = tkip_frame(d, d.fGTK, 1, 1, kBc, kSrv, pay, true);
        d.processRxFrame(f1.data(), f1.size(), -40);
        CHECK(d.fTkipMicFail == 1 && d.fState == kRTLStateConnected && !d.fMicBlockActive);
        g_fake_ns = 110ull * 1000000000ull;
        Bytes f2 = tkip_frame(d, d.fGTK, 1, 2, kBc, kSrv, pay, true);
        d.processRxFrame(f2.data(), f2.size(), -40);
        CHECK(d.fTkipMicFail == 2 && d.fState == kRTLStateDisconnected && d.fMicBlockActive);
        CHECK(d.fMicBlockUntil == 170 && d.sent.back().frame[0] == 0xC0 && !d.fKeyInstalled && d.fGtkLen == 0);
        Bytes f3 = tkip_frame(d, d.fGTK, 1, 3, kBc, kSrv, pay);
        d.processRxFrame(f3.data(), f3.size(), -40);
        CHECK(d.delivered.empty());
    }
    // a good frame between the failures does not reset the window; failures 61 s apart do not trigger
    {
        RTL8723BE d; Authenticator a; setup(d, a);
        g_fake_ns = 1000ull * 1000000000ull;
        Bytes f1 = tkip_frame(d, d.fGTK, 1, 1, kBc, kSrv, pay, true);
        d.processRxFrame(f1.data(), f1.size(), -40);
        Bytes ok = tkip_frame(d, d.fGTK, 1, 2, kBc, kSrv, pay);
        d.processRxFrame(ok.data(), ok.size(), -40);
        CHECK(d.delivered.size() == 1);
        g_fake_ns = 1061ull * 1000000000ull;
        Bytes f2 = tkip_frame(d, d.fGTK, 1, 3, kBc, kSrv, pay, true);
        d.processRxFrame(f2.data(), f2.size(), -40);
        CHECK(d.fTkipMicFail == 2 && d.fState == kRTLStateConnected && !d.fMicBlockActive);
    }
    // an ICV failure alone never counts
    {
        RTL8723BE d; Authenticator a; setup(d, a);
        for (int i = 0; i < 5; ++i) {
            Bytes f = tkip_frame(d, d.fGTK, 1, 10 + i, kBc, kSrv, pay, false, true);
            d.processRxFrame(f.data(), f.size(), -40);
        }
        CHECK(d.fTkipIcvFail == 5 && d.fTkipMicFail == 0 && d.fState == kRTLStateConnected);
    }
    g_fake_ns = 5ull * 1000000000ull;
}

static Bytes beacon_frame(const uint8_t *bssid, const Bytes &rsnIe, bool withRsn) {
    Bytes f = {0x80, 0x00, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    f.insert(f.end(), bssid, bssid + 6);
    f.insert(f.end(), bssid, bssid + 6);
    f.push_back(0); f.push_back(0);
    for (int i = 0; i < 8; ++i) f.push_back(0);                  // timestamp
    f.push_back(100); f.push_back(0);                            // interval
    f.push_back(0x11); f.push_back(0x04);                        // capabilities (ESS | Privacy)
    f.push_back(0); f.push_back(4); f.insert(f.end(), {'t', 'e', 's', 't'});
    f.push_back(3); f.push_back(1); f.push_back(6);              // DS parameter set
    if (withRsn) f.insert(f.end(), rsnIe.begin(), rsnIe.end());
    return f;
}

static void test_scan_rsn_storage() {
    RTL8723BE d;
    const uint8_t b1[6] = {2, 1, 1, 1, 1, 1}, b2[6] = {2, 2, 2, 2, 2, 2}, b3[6] = {2, 3, 3, 3, 3, 3};
    const Bytes rsn = rsn_for(d.fProfile);
    Bytes f1 = beacon_frame(b1, rsn, true);
    d.processRxFrame(f1.data(), f1.size(), -50);
    CHECK(d.fScanResults.count == 1 && d.fApRsnIeLen[0] == 22 && Bytes(d.fApRsnIe[0], d.fApRsnIe[0] + 22) == rsn);
    CHECK(d.fScanResults.aps[0].security == kRTLSecWpa2Psk && d.fScanResults.aps[0].join_support == kRTLJoinOk);
    Bytes f2 = beacon_frame(b2, rsn, false);                    // no RSN IE: nothing to compare later
    d.processRxFrame(f2.data(), f2.size(), -50);
    CHECK(d.fScanResults.count == 2 && d.fApRsnIeLen[1] == 0);
    // same BSSID again with a different RSN IE replaces it (index stays aligned)
    Bytes rsn2 = rsn; rsn2[19] = 0x01;
    Bytes f1b = beacon_frame(b1, rsn2, true);
    d.processRxFrame(f1b.data(), f1b.size(), -50);
    CHECK(d.fScanResults.count == 2 && d.fApRsnIe[0][19] == 0x01 && d.fApRsnIeLen[0] == 22);
    // an RSN IE that cannot be stored whole is recorded as unknown, never truncated
    Bytes huge = {0x30, 0xC8, 0x01, 0x00};
    huge.resize(2 + 0xC8, 0);
    Bytes f3 = beacon_frame(b3, huge, true);
    d.processRxFrame(f3.data(), f3.size(), -50);
    CHECK(d.fScanResults.count == 3 && d.fApRsnIeLen[2] == 0);
    // a re-seen AP that now has no RSN IE clears its entry
    Bytes f1c = beacon_frame(b1, rsn, false);
    d.processRxFrame(f1c.data(), f1c.size(), -50);
    CHECK(d.fApRsnIeLen[0] == 0);
    // the table is bounded by RTL8723BE_MAX_SCAN_APS and indices stay in range
    for (int i = 0; i < RTL8723BE_MAX_SCAN_APS + 5; ++i) {
        uint8_t b[6] = {2, 9, 9, 9, (uint8_t)i, 7};
        Bytes f = beacon_frame(b, rsn, true);
        d.processRxFrame(f.data(), f.size(), -50);
    }
    CHECK(d.fScanResults.count == RTL8723BE_MAX_SCAN_APS);
}

int main() {
    std::printf("RTL8723BE kext glue tests (production functions extracted from src/RTL8723BE.cpp)\n");
    test_open_association();
    test_wpa2_association_unchanged();
    test_open_rx();
    test_wpa2_rx_policy_unchanged();
    test_tx();
    test_pure_wpa2_handshake();
    test_m3_downgrade();
    test_mixed_tkip_group();
    test_countermeasures_glue();
    test_scan_rsn_storage();
    if (g_failures) {
        std::fprintf(stderr, "kext glue: %d of %d checks FAILED\n", g_failures, g_checks);
        return 1;
    }
    std::printf("kext glue: PASS (%d checks)\n", g_checks);
    return 0;
}
