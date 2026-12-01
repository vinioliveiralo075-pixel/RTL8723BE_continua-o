// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Issen Software Group

#ifndef _RTL8723BE_CRYPTO_HPP_
#define _RTL8723BE_CRYPTO_HPP_

#include <stdint.h>
#include <stddef.h>

namespace rtl_crypto {

// SHA-1 digest calculation (20 bytes output)
void sha1(const uint8_t* data, size_t len, uint8_t digest[20]);

// Streaming SHA-1 context
struct SHA1_CTX {
    uint32_t state[5];
    uint64_t count;
    uint8_t  buffer[64];
};

void sha1_init(SHA1_CTX* ctx);
void sha1_update(SHA1_CTX* ctx, const uint8_t* data, size_t len);
void sha1_final(SHA1_CTX* ctx, uint8_t digest[20]);

// HMAC-SHA1 (20 bytes output)
void hmac_sha1(const uint8_t* key, size_t key_len,
               const uint8_t* data, size_t data_len,
               uint8_t mac[20]);

// PBKDF2-HMAC-SHA1 (RFC 2898 / RFC 6070)
void pbkdf2_sha1(const char* passphrase, size_t pass_len,
                 const uint8_t* salt, size_t salt_len,
                 uint32_t iterations,
                 uint8_t* out_key, size_t out_len);

// IEEE 802.11i PRF-512 for WPA2 PTK derivation (64 bytes output)
void prf_512(const uint8_t pmk[32],
             const char* label,
             const uint8_t addr1[6], const uint8_t addr2[6],
             const uint8_t nonce1[32], const uint8_t nonce2[32],
             uint8_t out_ptk[64]);

// AES-128 Single Block Cipher (FIPS 197)
class AES128 {
public:
    AES128();
    explicit AES128(const uint8_t key[16]);
    void set_key(const uint8_t key[16]);
    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const;
    void decrypt_block(const uint8_t in[16], uint8_t out[16]) const;

private:
    uint32_t round_keys_[44];
};

// RFC 3394 AES Key Wrap & Unwrap
bool aes_key_wrap(const uint8_t kek[16], const uint8_t* plain, size_t plain_len, uint8_t* wrapped);
bool aes_key_unwrap(const uint8_t kek[16], const uint8_t* wrapped, size_t wrapped_len, uint8_t* plain, size_t plain_capacity);

// IEEE 802.11 CCMP (AES-128 CCM Mode, RFC 3610)
// Nonce is 13 bytes: Priority (1 byte) || Addr2 (6 bytes) || PN (6 bytes)
// MIC is 8 bytes
bool ccmp_encrypt(const uint8_t key[16],
                  const uint8_t nonce[13],
                  const uint8_t* aad, size_t aad_len,
                  const uint8_t* plaintext, size_t plain_len,
                  uint8_t* ciphertext,
                  uint8_t mic[8]);

bool ccmp_decrypt(const uint8_t key[16],
                  const uint8_t nonce[13],
                  const uint8_t* aad, size_t aad_len,
                  const uint8_t* ciphertext, size_t cipher_len,
                  const uint8_t mic[8],
                  uint8_t* plaintext);

// Build the CCMP AAD for a data MPDU header (IEEE 802.11-2012 11.4.3.3.2):
// masked FC || A1 || A2 || A3 || masked SC || [A4] || [masked QC]. The Duration
// field is NOT part of the AAD. Returns the AAD length (22..30), 0 on bad input.
size_t ccmp_build_aad(const uint8_t* hdr, size_t hdr_len, uint8_t aad[30]);

// Build the 13-byte CCMP nonce: priority (TID) || A2 || PN5..PN0.
void ccmp_build_nonce(const uint8_t* hdr, size_t hdr_len, uint64_t pn, uint8_t nonce[13]);

// CRC32 (IEEE 802.11 FCS)
uint32_t crc32_80211(const uint8_t* data, size_t len);


// ---------------------------------------------------------------------------
// TKIP (IEEE 802.11i-2004 clause 8.3.2) and its primitives, all in software.
// Used for the TKIP *group* key of WPA/WPA2 mixed networks (the driver keeps CCMP pairwise).
// ---------------------------------------------------------------------------

// RC4 stream cipher. `in` and `out` may be the same buffer. Returns false for an empty or
// over-long key (> 256 bytes); `out` is untouched then.
bool rc4_crypt(const uint8_t* key, size_t key_len, const uint8_t* in, uint8_t* out, size_t len);

// Michael message integrity code (8-byte key, 8-byte MIC), streaming so the kernel stack stays small.
struct MichaelCtx {
    uint32_t l, r;
    uint8_t  buf[4];
    uint8_t  fill;
};
void michael_init(MichaelCtx* ctx, const uint8_t key[8]);
void michael_update(MichaelCtx* ctx, const uint8_t* data, size_t len);
void michael_final(MichaelCtx* ctx, uint8_t mic[8]);
// One-shot over a contiguous message (this is what the IEEE 802.11i Michael vectors use).
void michael_mic(const uint8_t key[8], const uint8_t* data, size_t len, uint8_t mic[8]);

// TKIP MSDU MIC: Michael over DA || SA || priority || 0 0 0 || data.
void tkip_michael_mic(const uint8_t key[8], const uint8_t da[6], const uint8_t sa[6], uint8_t priority,
                      const uint8_t* data, size_t len, uint8_t mic[8]);

// TKIP key mixing. Phase 1: TK, transmitter address and the upper 32 bits of the TSC give the
// 80-bit TTAK. Phase 2: TTAK, TK and the lower 16 bits of the TSC give the 16-byte RC4 key.
void tkip_phase1(const uint8_t tk[16], const uint8_t ta[6], uint32_t iv32, uint16_t p1k[5]);
void tkip_phase2(const uint8_t tk[16], const uint16_t p1k[5], uint16_t iv16, uint8_t rc4key[16]);

// TKIP MPDU body. `plain` is data || MIC (the caller computes the Michael MIC); the output is
// that plus a 4-byte ICV (CRC-32, little endian), RC4-encrypted with the mixed per-packet key.
// out must hold plain_len + 4 bytes.
bool tkip_encrypt(const uint8_t tk[16], const uint8_t ta[6], uint32_t iv32, uint16_t iv16,
                  const uint8_t* plain, size_t plain_len, uint8_t* out);
// Inverse: `cipher` is the encrypted body including the ICV (cipher_len >= 4); plain receives
// cipher_len - 4 bytes. Returns false (and wipes plain) when the ICV does not match.
bool tkip_decrypt(const uint8_t tk[16], const uint8_t ta[6], uint32_t iv32, uint16_t iv16,
                  const uint8_t* cipher, size_t cipher_len, uint8_t* plain);

} // namespace rtl_crypto

#endif // _RTL8723BE_CRYPTO_HPP_
