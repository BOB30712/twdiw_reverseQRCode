/*
 * ecc_service.c — ECC 加密服務（F3/F4/F5）
 *
 * 以本專案 x25519、sha256、chacha20_poly1305、base64、der_x25519 原語
 * 組合出與 Java ECCService 一致的封包格式與加解密行為。
 */
#include "ecc_service.h"
#include "x25519.h"
#include "sha256.h"
#include "base64.h"
#include <string.h>   /* memcpy、memset */

/* 由私鑰衍生公鑰（F3 核心） */
void ecc_derive_public(uint8_t pub[DER_X25519_RAW_LEN],
                       const uint8_t priv[DER_X25519_RAW_LEN])
{
    /* X25519 基點乘法：pub = clamp(priv) * 9 */
    x25519_base(pub, priv);
}

/*
 * 將 4 位元組大端長度寫入緩衝區（對應 Java intToBytes）
 */
static void put_u32_be(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)((v >> 24) & 0xFF);  /* 最高位元組 */
    dst[1] = (uint8_t)((v >> 16) & 0xFF);
    dst[2] = (uint8_t)((v >> 8) & 0xFF);
    dst[3] = (uint8_t)(v & 0xFF);          /* 最低位元組 */
}

/*
 * 讀取 4 位元組大端長度（對應 Java bytesToInt）
 */
static uint32_t get_u32_be(const uint8_t *src)
{
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) |
           ((uint32_t)src[3]);
}

/* ECC 加密（F4） */
int ecc_encrypt(const uint8_t *plain, size_t plain_len,
                const uint8_t recipient_pub[DER_X25519_RAW_LEN],
                const uint8_t ephemeral_priv[DER_X25519_RAW_LEN],
                const uint8_t nonce[CHACHA20_NONCE_LEN],
                char *out_b64, size_t out_cap)
{
    uint8_t ephemeral_pub[DER_X25519_RAW_LEN];   /* 臨時公鑰（裸） */
    uint8_t ephemeral_der[DER_X25519_PUB_LEN];   /* 臨時公鑰（X.509 DER, 44） */
    uint8_t shared[X25519_KEY_LEN];              /* ECDH 共享密鑰 */
    uint8_t key[SHA256_DIGEST_LEN];              /* KDF 衍生對稱金鑰 */
    uint8_t packet[ECC_MAX_PACKET];              /* 組裝中的封包位元組 */
    uint8_t tag[POLY1305_TAG_LEN];               /* Poly1305 認證標籤 */
    size_t packet_len;                           /* 封包實際長度 */
    size_t offset;                               /* 組裝位移 */
    int rc;                                       /* 回傳值 */

    /* 邊界檢查：明文不得超過固定緩衝上限 */
    if (plain_len > ECC_MAX_PLAINTEXT) {
        return ECC_ERR_TOOLARGE;
    }

    /* 步驟一：由臨時私鑰衍生臨時公鑰，並轉成 X.509 DER（放入封包） */
    x25519_base(ephemeral_pub, ephemeral_priv);
    der_x25519_public_from_raw(ephemeral_pub, ephemeral_der);

    /* 步驟二：X25519 ECDH，得共享密鑰 */
    x25519_scalarmult(shared, ephemeral_priv, recipient_pub);

    /* 步驟三：KDF，key = SHA-256(sharedSecret) 全 32 位元組 */
    sha256(shared, X25519_KEY_LEN, key);

    /* 步驟四：組裝封包標頭 = 4 位元組長度 + 44 位元組 ephemeral 公鑰 + 12 位元組 nonce */
    offset = 0;
    put_u32_be(packet + offset, (uint32_t)DER_X25519_PUB_LEN);  /* 公鑰長度固定 44 */
    offset += 4;
    memcpy(packet + offset, ephemeral_der, DER_X25519_PUB_LEN);
    offset += DER_X25519_PUB_LEN;
    memcpy(packet + offset, nonce, CHACHA20_NONCE_LEN);
    offset += CHACHA20_NONCE_LEN;

    /* 步驟五：ChaCha20-Poly1305 加密，密文直接寫入封包，tag 另存後接於密文之後 */
    chacha20_poly1305_encrypt(key, nonce, NULL, 0,
                              plain, plain_len,
                              packet + offset, tag);
    offset += plain_len;
    memcpy(packet + offset, tag, POLY1305_TAG_LEN);   /* Java 的密文含附加的 tag */
    offset += POLY1305_TAG_LEN;
    packet_len = offset;

    /* 步驟六：整體 Base64 編碼輸出 */
    rc = base64_encode(packet, packet_len, out_b64, out_cap);

    /* 清零敏感中間值，避免記憶體殘留 */
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(packet, 0, sizeof(packet));
    memset(tag, 0, sizeof(tag));

    if (rc < 0) {
        return ECC_ERR_BUFFER;
    }
    return rc;   /* 寫入的 Base64 字元數 */
}

/* ECC 解密（F5） */
int ecc_decrypt(const char *in_b64,
                const uint8_t priv[DER_X25519_RAW_LEN],
                uint8_t *out, size_t out_cap,
                size_t *out_len_actual)
{
    uint8_t packet[ECC_MAX_PACKET];              /* 解碼後封包位元組 */
    uint8_t ephemeral_pub[DER_X25519_RAW_LEN];   /* 從封包取回的臨時公鑰（裸） */
    uint8_t shared[X25519_KEY_LEN];              /* ECDH 共享密鑰 */
    uint8_t key[SHA256_DIGEST_LEN];              /* KDF 衍生對稱金鑰 */
    size_t packet_len;                           /* 封包長度 */
    uint32_t pub_len;                            /* 封包宣告的公鑰長度 */
    size_t offset;                               /* 讀取位移 */
    size_t ct_len;                               /* 密文（不含 tag）長度 */
    const uint8_t *nonce;                        /* 指向封包中的 nonce */
    const uint8_t *ciphertext;                   /* 指向封包中的密文 */
    const uint8_t *tag;                          /* 指向封包中的 tag */
    int rc;                                       /* 回傳值 */

    /* 步驟一：Base64 解碼取得原始封包位元組 */
    rc = base64_decode(in_b64, packet, sizeof(packet), &packet_len);
    if (rc != 0) {
        return ECC_ERR_BASE64;
    }

    /* 步驟二：長度合理性檢查（至少須容納標頭與 16 位元組 tag） */
    if (packet_len < ECC_PACKET_HEADER_LEN + POLY1305_TAG_LEN) {
        return ECC_ERR_FORMAT;
    }

    /* 步驟三：讀取 4 位元組大端公鑰長度，本實作僅支援固定 44 位元組 X.509 DER */
    pub_len = get_u32_be(packet);
    if (pub_len != (uint32_t)DER_X25519_PUB_LEN) {
        return ECC_ERR_FORMAT;
    }

    /* 步驟四：從封包取出 ephemeral 公鑰（X.509 DER → 裸 32 位元組） */
    offset = 4;
    rc = der_x25519_public_to_raw(packet + offset, DER_X25519_PUB_LEN, ephemeral_pub);
    if (rc != DER_X25519_OK) {
        return ECC_ERR_FORMAT;
    }
    offset += DER_X25519_PUB_LEN;

    /* 步驟五：定位 nonce、密文、tag */
    nonce = packet + offset;
    offset += CHACHA20_NONCE_LEN;
    /* 密文（含 tag）長度 = 剩餘位元組；扣掉 16 位元組 tag 為純密文長度 */
    ct_len = packet_len - offset - POLY1305_TAG_LEN;
    ciphertext = packet + offset;
    tag = packet + offset + ct_len;

    /* 邊界檢查：明文緩衝與固定上限 */
    if (ct_len > out_cap || ct_len > ECC_MAX_PLAINTEXT) {
        return ECC_ERR_BUFFER;
    }

    /* 步驟六：X25519 ECDH，重建共享密鑰 */
    x25519_scalarmult(shared, priv, ephemeral_pub);

    /* 步驟七：KDF，key = SHA-256(sharedSecret) */
    sha256(shared, X25519_KEY_LEN, key);

    /* 步驟八：ChaCha20-Poly1305 解密並驗證標籤 */
    rc = chacha20_poly1305_decrypt(key, nonce, NULL, 0,
                                   ciphertext, ct_len, tag, out);

    /* 清零敏感中間值 */
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(packet, 0, sizeof(packet));

    if (rc != 0) {
        return ECC_ERR_AUTH;   /* 標籤驗證失敗 */
    }

    if (out_len_actual != NULL) {
        *out_len_actual = ct_len;
    }
    return (int)ct_len;   /* 明文位元組數 */
}

/* ECC 解密（裝置端符合性版：ECDH 改走平台函式指標） */
int ecc_decrypt_via_platform(const char *in_b64,
                             const twdiw_platform_t *plat,
                             uint8_t *out, size_t out_cap,
                             size_t *out_len_actual)
{
    uint8_t packet[ECC_MAX_PACKET];              /* 解碼後封包位元組 */
    uint8_t ephemeral_pub[DER_X25519_RAW_LEN];   /* 從封包取回的臨時公鑰（裸） */
    uint8_t shared[X25519_KEY_LEN];              /* ECDH 共享密鑰 */
    uint8_t key[SHA256_DIGEST_LEN];              /* KDF 衍生對稱金鑰 */
    size_t packet_len;                           /* 封包長度 */
    uint32_t pub_len;                            /* 封包宣告的公鑰長度 */
    size_t offset;                               /* 讀取位移 */
    size_t ct_len;                               /* 密文（不含 tag）長度 */
    const uint8_t *nonce;                        /* 指向封包中的 nonce */
    const uint8_t *ciphertext;                   /* 指向封包中的密文 */
    const uint8_t *tag;                          /* 指向封包中的 tag */
    int rc;                                       /* 回傳值 */

    /* 參數檢查：平台介面必填 */
    if (plat == NULL || plat->ecdh_x25519 == NULL) {
        return ECC_ERR_ECDH;
    }

    /* 步驟一：Base64 解碼取得原始封包位元組 */
    rc = base64_decode(in_b64, packet, sizeof(packet), &packet_len);
    if (rc != 0) {
        return ECC_ERR_BASE64;
    }

    /* 步驟二：長度合理性檢查（至少須容納標頭與 16 位元組 tag） */
    if (packet_len < ECC_PACKET_HEADER_LEN + POLY1305_TAG_LEN) {
        return ECC_ERR_FORMAT;
    }

    /* 步驟三：讀取 4 位元組大端公鑰長度，本實作僅支援固定 44 位元組 X.509 DER */
    pub_len = get_u32_be(packet);
    if (pub_len != (uint32_t)DER_X25519_PUB_LEN) {
        return ECC_ERR_FORMAT;
    }

    /* 步驟四：從封包取出 ephemeral 公鑰（X.509 DER → 裸 32 位元組） */
    offset = 4;
    rc = der_x25519_public_to_raw(packet + offset, DER_X25519_PUB_LEN, ephemeral_pub);
    if (rc != DER_X25519_OK) {
        return ECC_ERR_FORMAT;
    }
    offset += DER_X25519_PUB_LEN;

    /* 步驟五：定位 nonce、密文、tag */
    nonce = packet + offset;
    offset += CHACHA20_NONCE_LEN;
    ct_len = packet_len - offset - POLY1305_TAG_LEN;
    ciphertext = packet + offset;
    tag = packet + offset + ct_len;

    /* 邊界檢查：明文緩衝與固定上限 */
    if (ct_len > out_cap || ct_len > ECC_MAX_PLAINTEXT) {
        return ECC_ERR_BUFFER;
    }

    /*
     * 步驟六：重建共享密鑰 —— 關鍵差異：不吃裸私鑰,改呼叫平台 ECDH。
     * 裝置私鑰留在平台層 / Secure Element,核心不接觸金鑰。
     */
    rc = plat->ecdh_x25519(ephemeral_pub, shared);
    if (rc != TWDIW_OK) {
        memset(shared, 0, sizeof(shared));
        return ECC_ERR_ECDH;
    }

    /* 步驟七：KDF，key = SHA-256(sharedSecret) */
    sha256(shared, X25519_KEY_LEN, key);

    /* 步驟八：ChaCha20-Poly1305 解密並驗證標籤 */
    rc = chacha20_poly1305_decrypt(key, nonce, NULL, 0,
                                   ciphertext, ct_len, tag, out);

    /* 清零敏感中間值 */
    memset(shared, 0, sizeof(shared));
    memset(key, 0, sizeof(key));
    memset(packet, 0, sizeof(packet));

    if (rc != 0) {
        return ECC_ERR_AUTH;   /* 標籤驗證失敗 */
    }

    if (out_len_actual != NULL) {
        *out_len_actual = ct_len;
    }
    return (int)ct_len;   /* 明文位元組數 */
}
