/*
 * hmac_service.c — HMAC 服務（F1）
 *
 * 以本專案 hmac_sha256 與 base64 原語組合出與 Java HMACService 一致的行為。
 */
#include "hmac_service.h"
#include "hmac_sha256.h"
#include "base64.h"
#include <string.h>   /* strlen、memset */

/* 以位元組資料計算 Base64 格式的 HMAC-SHA256 */
int hmac_service_calculate(const uint8_t *data, size_t data_len,
                           const char *key_b64,
                           char *out_b64, size_t out_cap)
{
    uint8_t key_bytes[64];             /* 解碼後的金鑰緩衝區（HMAC 金鑰通常 32 位元組） */
    size_t key_len;                    /* 解碼後金鑰長度 */
    uint8_t mac[HMAC_SHA256_LEN];      /* HMAC 原始輸出 */
    int rc;                            /* 各步驟回傳值 */

    /* 步驟一：將 Base64 金鑰解碼為位元組 */
    rc = base64_decode(key_b64, key_bytes, sizeof(key_bytes), &key_len);
    if (rc != 0) {
        return HMAC_SERVICE_ERR_KEY;   /* 金鑰格式錯誤或過長 */
    }

    /* 步驟二：以金鑰對資料計算 HMAC-SHA256 */
    hmac_sha256(key_bytes, key_len, data, data_len, mac);

    /* 步驟三：把 HMAC 結果編為 Base64 字串 */
    rc = base64_encode(mac, HMAC_SHA256_LEN, out_b64, out_cap);
    if (rc < 0) {
        /* 清零敏感資料後回報緩衝區不足 */
        memset(key_bytes, 0, sizeof(key_bytes));
        memset(mac, 0, sizeof(mac));
        return HMAC_SERVICE_ERR_BUFFER;
    }

    /* 步驟四：清零金鑰與中間結果，避免記憶體殘留 */
    memset(key_bytes, 0, sizeof(key_bytes));
    memset(mac, 0, sizeof(mac));
    return HMAC_SERVICE_OK;
}

/* C 字串版本（設計書 F1 簽章） */
int hmac_sha256_base64(const char *data, const char *key_b64,
                       char *out, size_t out_len)
{
    /* 以 UTF-8 位元組長度呼叫核心版（C 原始碼字面值即 UTF-8） */
    return hmac_service_calculate((const uint8_t *)data, strlen(data),
                                  key_b64, out, out_len);
}
