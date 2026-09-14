/*
 * test_kat.c — C1 基礎原語的 RFC 官方測試向量（Known Answer Test）
 *
 * 逐一驗證 SHA-256、HMAC-SHA256、Base64、ChaCha20-Poly1305、X25519，
 * 全部通過才回傳 0。用於在往上疊 HMAC/TOTP/ECC 服務前，先確保原語正確。
 *
 * 向量來源：
 *   - SHA-256   : FIPS 180-4 範例
 *   - HMAC-SHA256: RFC 4231 Test Case 1/2
 *   - Base64    : RFC 4648 §10 測試向量
 *   - ChaCha20-Poly1305: RFC 8439 §2.8.2 AEAD 範例
 *   - Poly1305  : RFC 8439 §2.5.2
 *   - X25519    : RFC 7748 §5.2
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include "../src/sha256.h"
#include "../src/hmac_sha256.h"
#include "../src/base64.h"
#include "../src/chacha20_poly1305.h"
#include "../src/x25519.h"
#include "../src/der_x25519.h"
#include "../src/ecc_service.h"

/* 全域通過/失敗計數 */
static int g_pass = 0;
static int g_fail = 0;

/* 將單一 16 進位字元轉為數值 */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

/* 將 16 進位字串解析為位元組陣列，回傳位元組數 */
static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap)
{
    size_t n = 0;         /* 已輸出位元組數 */
    size_t i = 0;         /* 掃描索引 */
    size_t len = strlen(hex);

    while (i + 1 < len + 1 && hex[i] != '\0') {
        int hi, lo;
        hi = hex_nibble(hex[i]);
        lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) { break; }
        if (n >= out_cap) { break; }
        out[n++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    return n;
}

/* 比對兩段位元組並記錄結果 */
static void check_bytes(const char *name, const uint8_t *got, const uint8_t *exp, size_t len)
{
    if (memcmp(got, exp, len) == 0) {
        printf("  [PASS] %s\n", name);
        g_pass++;
    } else {
        size_t i;
        printf("  [FAIL] %s\n", name);
        printf("         got: ");
        for (i = 0; i < len; i++) { printf("%02x", got[i]); }
        printf("\n         exp: ");
        for (i = 0; i < len; i++) { printf("%02x", exp[i]); }
        printf("\n");
        g_fail++;
    }
}

/* 比對兩段字串並記錄結果 */
static void check_str(const char *name, const char *got, const char *exp)
{
    if (strcmp(got, exp) == 0) {
        printf("  [PASS] %s\n", name);
        g_pass++;
    } else {
        printf("  [FAIL] %s  got=\"%s\" exp=\"%s\"\n", name, got, exp);
        g_fail++;
    }
}

/* ---------- SHA-256 ---------- */
static void test_sha256(void)
{
    uint8_t digest[SHA256_DIGEST_LEN];
    uint8_t exp[SHA256_DIGEST_LEN];

    printf("SHA-256 (FIPS 180-4):\n");

    /* "abc" */
    sha256((const uint8_t *)"abc", 3, digest);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp, sizeof(exp));
    check_bytes("sha256(\"abc\")", digest, exp, SHA256_DIGEST_LEN);

    /* 空字串 */
    sha256((const uint8_t *)"", 0, digest);
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", exp, sizeof(exp));
    check_bytes("sha256(\"\")", digest, exp, SHA256_DIGEST_LEN);

    /* 兩區塊訊息（56 字元，測試填充跨區塊） */
    sha256((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, digest);
    hex_to_bytes("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", exp, sizeof(exp));
    check_bytes("sha256(56-byte msg)", digest, exp, SHA256_DIGEST_LEN);
}

/* ---------- HMAC-SHA256 ---------- */
static void test_hmac(void)
{
    uint8_t key[131];
    uint8_t out[HMAC_SHA256_LEN];
    uint8_t exp[HMAC_SHA256_LEN];
    size_t klen;

    printf("HMAC-SHA256 (RFC 4231):\n");

    /* Test Case 1：key = 0x0b x20, data = "Hi There" */
    memset(key, 0x0b, 20);
    hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    hex_to_bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", exp, sizeof(exp));
    check_bytes("HMAC case 1", out, exp, HMAC_SHA256_LEN);

    /* Test Case 2：key = "Jefe", data = "what do ya want for nothing?" */
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
    hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp, sizeof(exp));
    check_bytes("HMAC case 2", out, exp, HMAC_SHA256_LEN);

    /* Test Case 6：key = 0xaa x131（超過區塊長度，測試金鑰壓縮） */
    memset(key, 0xaa, 131);
    klen = 131;
    hmac_sha256(key, klen,
                (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
    hex_to_bytes("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", exp, sizeof(exp));
    check_bytes("HMAC case 6 (long key)", out, exp, HMAC_SHA256_LEN);
}

/* ---------- Base64 ---------- */
static void test_base64(void)
{
    char out[64];
    uint8_t dec[64];
    size_t dlen;

    printf("Base64 (RFC 4648):\n");

    base64_encode((const uint8_t *)"", 0, out, sizeof(out));
    check_str("b64(\"\")", out, "");
    base64_encode((const uint8_t *)"f", 1, out, sizeof(out));
    check_str("b64(\"f\")", out, "Zg==");
    base64_encode((const uint8_t *)"fo", 2, out, sizeof(out));
    check_str("b64(\"fo\")", out, "Zm8=");
    base64_encode((const uint8_t *)"foo", 3, out, sizeof(out));
    check_str("b64(\"foo\")", out, "Zm9v");
    base64_encode((const uint8_t *)"foob", 4, out, sizeof(out));
    check_str("b64(\"foob\")", out, "Zm9vYg==");
    base64_encode((const uint8_t *)"fooba", 5, out, sizeof(out));
    check_str("b64(\"fooba\")", out, "Zm9vYmE=");
    base64_encode((const uint8_t *)"foobar", 6, out, sizeof(out));
    check_str("b64(\"foobar\")", out, "Zm9vYmFy");

    /* 解碼往返：foobar */
    base64_decode("Zm9vYmFy", dec, sizeof(dec), &dlen);
    if (dlen == 6 && memcmp(dec, "foobar", 6) == 0) {
        printf("  [PASS] b64 decode round-trip\n"); g_pass++;
    } else {
        printf("  [FAIL] b64 decode round-trip\n"); g_fail++;
    }
}

/* ---------- ChaCha20-Poly1305 AEAD ---------- */
static void test_chacha_poly(void)
{
    uint8_t key[32];
    uint8_t nonce[12];
    uint8_t aad[12];
    uint8_t plain[114];
    uint8_t ct[114];
    uint8_t tag[16];
    uint8_t exp_ct[114];
    uint8_t exp_tag[16];
    uint8_t dec[114];
    int rc;

    printf("ChaCha20-Poly1305 AEAD (RFC 8439 2.8.2):\n");

    hex_to_bytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key, sizeof(key));
    hex_to_bytes("070000004041424344454647", nonce, sizeof(nonce));
    hex_to_bytes("50515253c0c1c2c3c4c5c6c7", aad, sizeof(aad));
    memcpy(plain,
           "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
           114);

    hex_to_bytes(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116", exp_ct, sizeof(exp_ct));
    hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", exp_tag, sizeof(exp_tag));

    chacha20_poly1305_encrypt(key, nonce, aad, sizeof(aad), plain, sizeof(plain), ct, tag);
    check_bytes("AEAD ciphertext", ct, exp_ct, sizeof(exp_ct));
    check_bytes("AEAD tag", tag, exp_tag, sizeof(exp_tag));

    /* 解密往返 */
    rc = chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag, dec);
    if (rc == 0 && memcmp(dec, plain, sizeof(plain)) == 0) {
        printf("  [PASS] AEAD decrypt round-trip\n"); g_pass++;
    } else {
        printf("  [FAIL] AEAD decrypt round-trip (rc=%d)\n", rc); g_fail++;
    }

    /* 竄改標籤應驗證失敗 */
    tag[0] ^= 0x01;
    rc = chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct, sizeof(ct), tag, dec);
    if (rc != 0) {
        printf("  [PASS] AEAD rejects tampered tag\n"); g_pass++;
    } else {
        printf("  [FAIL] AEAD accepted tampered tag\n"); g_fail++;
    }
}

/* ---------- X25519 ---------- */
static void test_x25519(void)
{
    uint8_t scalar[32];
    uint8_t point[32];
    uint8_t out[32];
    uint8_t exp[32];

    printf("X25519 (RFC 7748 5.2):\n");

    /* 測試向量 1 */
    hex_to_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", scalar, sizeof(scalar));
    hex_to_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", point, sizeof(point));
    x25519_scalarmult(out, scalar, point);
    hex_to_bytes("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", exp, sizeof(exp));
    check_bytes("X25519 vector 1", out, exp, 32);

    /* 測試向量 2 */
    hex_to_bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", scalar, sizeof(scalar));
    hex_to_bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", point, sizeof(point));
    x25519_scalarmult(out, scalar, point);
    hex_to_bytes("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", exp, sizeof(exp));
    check_bytes("X25519 vector 2", out, exp, 32);

    /* Diffie-Hellman 交換一致性：Alice/Bob 共享密鑰相同 */
    {
        uint8_t a_priv[32], b_priv[32], a_pub[32], b_pub[32], ss1[32], ss2[32];
        int i;
        for (i = 0; i < 32; i++) { a_priv[i] = (uint8_t)(i + 1); b_priv[i] = (uint8_t)(0x40 + i); }
        x25519_base(a_pub, a_priv);
        x25519_base(b_pub, b_priv);
        x25519_scalarmult(ss1, a_priv, b_pub);
        x25519_scalarmult(ss2, b_priv, a_pub);
        if (memcmp(ss1, ss2, 32) == 0) {
            printf("  [PASS] X25519 DH agreement\n"); g_pass++;
        } else {
            printf("  [FAIL] X25519 DH agreement\n"); g_fail++;
        }
    }
}

/* ---------- DER↔raw 前綴與往返 ---------- */
static void test_der(void)
{
    uint8_t raw[32];
    uint8_t pub_der[DER_X25519_PUB_LEN];
    uint8_t priv_der[DER_X25519_PRIV_LEN];
    uint8_t raw_back[32];
    int i;

    printf("DER X25519 (前綴與往返):\n");

    /* 準備一組固定裸金鑰位元組 */
    for (i = 0; i < 32; i++) { raw[i] = (uint8_t)(0x10 + i); }

    /* 公鑰：raw → X.509 DER，前 12 位元組須等於固定前綴 */
    der_x25519_public_from_raw(raw, pub_der);
    check_bytes("pub DER prefix", pub_der, DER_X25519_PUB_PREFIX, DER_X25519_PUB_PREFIX_LEN);
    /* X.509 DER → raw 往返一致 */
    der_x25519_public_to_raw(pub_der, DER_X25519_PUB_LEN, raw_back);
    check_bytes("pub DER round-trip", raw_back, raw, 32);

    /* 私鑰：raw → PKCS#8 DER，前 16 位元組須等於固定前綴 */
    der_x25519_private_from_raw(raw, priv_der);
    check_bytes("priv DER prefix", priv_der, DER_X25519_PRIV_PREFIX, DER_X25519_PRIV_PREFIX_LEN);
    /* PKCS#8 DER → raw 往返一致 */
    der_x25519_private_to_raw(priv_der, DER_X25519_PRIV_LEN, raw_back);
    check_bytes("priv DER round-trip", raw_back, raw, 32);
}

/* ---------- ECC 加解密往返 ---------- */
static void test_ecc(void)
{
    uint8_t recv_priv[32], recv_pub[32];   /* 接收端金鑰對 */
    uint8_t eph_priv[32];                  /* 臨時私鑰 */
    uint8_t nonce[12];                     /* nonce */
    const char *msg = "QR reverse validation ECC round-trip";
    char packet_b64[512];                  /* 加密封包 */
    uint8_t dec[128];                      /* 解出明文 */
    size_t dec_len;                        /* 明文長度 */
    int i, rc;

    printf("ECC 服務（加解密往返）:\n");

    /* 準備固定金鑰與 nonce（純 C 自我一致性驗證） */
    for (i = 0; i < 32; i++) {
        recv_priv[i] = (uint8_t)(0x01 + i);
        eph_priv[i]  = (uint8_t)(0x80 + i);
    }
    for (i = 0; i < 12; i++) { nonce[i] = (uint8_t)(0x20 + i); }

    /* 接收端由私鑰衍生公鑰 */
    ecc_derive_public(recv_pub, recv_priv);

    /* 加密 */
    rc = ecc_encrypt((const uint8_t *)msg, strlen(msg),
                     recv_pub, eph_priv, nonce, packet_b64, sizeof(packet_b64));
    if (rc < 0) {
        printf("  [FAIL] ecc_encrypt (rc=%d)\n", rc); g_fail++;
        return;
    }

    /* 解密應還原相同明文 */
    rc = ecc_decrypt(packet_b64, recv_priv, dec, sizeof(dec), &dec_len);
    if (rc >= 0 && dec_len == strlen(msg) && memcmp(dec, msg, dec_len) == 0) {
        printf("  [PASS] ECC encrypt/decrypt round-trip\n"); g_pass++;
    } else {
        printf("  [FAIL] ECC round-trip (rc=%d dec_len=%lu)\n", rc, (unsigned long)dec_len);
        g_fail++;
    }

    /* 竄改封包末位元組（tag 區）應解密失敗 */
    {
        size_t n = strlen(packet_b64);
        char saved = packet_b64[n - 2];
        packet_b64[n - 2] = (saved == 'A') ? 'B' : 'A';
        rc = ecc_decrypt(packet_b64, recv_priv, dec, sizeof(dec), &dec_len);
        if (rc < 0) {
            printf("  [PASS] ECC rejects tampered packet\n"); g_pass++;
        } else {
            printf("  [FAIL] ECC accepted tampered packet\n"); g_fail++;
        }
        packet_b64[n - 2] = saved;
    }
}

/* 主程式：依序執行所有 KAT */
int main(void)
{
    printf("==== C1 基礎原語 RFC KAT ====\n\n");
    test_sha256();
    test_hmac();
    test_base64();
    test_chacha_poly();
    test_x25519();
    test_der();
    test_ecc();

    printf("\n==== 統計：PASS=%d  FAIL=%d ====\n", g_pass, g_fail);
    /* 有任何失敗即回傳非零，供 CI 判定 */
    return g_fail == 0 ? 0 : 1;
}
