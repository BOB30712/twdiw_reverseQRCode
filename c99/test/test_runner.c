/*
 * test_runner.c — 讀測試向量檔，逐筆比對加解密結果
 *
 * 作法：讀一個 JSON 向量檔，把裡面每一筆的輸入丟給對應的加解密功能，
 * 再拿算出來的結果去對「事先寫好的正確答案」，一筆一筆印 [PASS]/[FAIL]，
 * 最後印出總計。全部通過才回傳 0，只要有一筆錯就回傳 1。
 * 把這些功能移植到別的平台後，直接跑這支，就能確認搬過去的實作對不對。
 *
 * 每筆比對會在 [PASS]/[FAIL] 同一行後面，以「 → 」接一句「本筆在印證什麼」的說明。
 *
 * 這裡的「正確答案」不是這支自己算的，而是由上層 Java 正式驗證模組先產生、
 * 再匯出成這些 JSON 向量；所以逐筆對得上，等於證明 C99 與 Java 兩邊算出來一模一樣。
 *
 * 這些向量分成兩大類，對應兩個開發里程碑：
 *   M1（HMAC / TOTP）：對稱式——雙方共用同一把密鑰。HMAC 驗「資料有沒有被動過手腳」，
 *     TOTP 則是「隨時間變動的 6 位數動態密碼」；驗法都是拿同樣的輸入重算一次再比對答案。
 *   M2（DER / ECC）：非對稱式——公鑰、私鑰成對。DER 是金鑰的標準編碼格式（裸鑰與 DER 互轉），
 *     ECC 是「用公鑰加密、只有持私鑰的人解得開」。ECC 加密會注入固定的臨時私鑰與 nonce，
 *     讓每次結果一致才能逐位元對答案；解密則正向要解出正確明文、被竄改的封包要如期失敗。
 *
 * 向量檔是一個 JSON 陣列，裡面每個物件都不再往下巢狀——這樣純 C99 才好解析：
 *   HMAC：{ "id","algorithm":"hmac","type":"positive|negative",
 *           "key_b64","data_hex","expected_b64" }
 *   TOTP：{ "id","algorithm":"totp","type":"positive|negative",
 *           "key_b64","epoch_seconds","offset","expected" }
 *   TOTP 驗證：{ "id","algorithm":"totp_verify",
 *           "key_b64","epoch_seconds","code","expected_valid":true|false }
 *   DER：  { "id","algorithm":"der","type","key_type":"public|private",
 *           "raw_hex","der_hex" }
 *   ECC 加密：{ "id","algorithm":"ecc_encrypt","type","recipient_pub_hex",
 *           "ephemeral_priv_hex","nonce_hex","plaintext_hex","expected_b64" }
 *   ECC 解密：{ "id","algorithm":"ecc_decrypt","type":"positive|negative",
 *           "priv_hex","packet_b64","expected_hex" }
 *
 * 只用到 C 標準庫，而且不做動態記憶體配置——緩衝區全都是固定大小的靜態陣列。
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#include "../src/hmac_service.h"
#include "../src/totp.h"
#include "../src/der_x25519.h"
#include "../src/ecc_service.h"

/* 向量檔與物件的靜態緩衝區上限 */
#define FILE_BUF_MAX  (512 * 1024)   /* 單一向量檔最大 512 KiB */
#define OBJ_BUF_MAX   16384          /* 單一向量物件最大 16 KiB（ECC 封包較長） */
#define STR_MAX       1024           /* 一般字串欄位最大長度 */
#define ECC_STR_MAX   4096           /* ECC 向量的 Base64 / hex 欄位最大長度 */

/* 全域檔案內容緩衝區（避免動態配置） */
static char g_file_buf[FILE_BUF_MAX];
/* 全域單一物件緩衝區 */
static char g_obj_buf[OBJ_BUF_MAX];

/* 統計計數 */
static int g_pass = 0;
static int g_fail = 0;

/* ---------- 16 進位工具 ---------- */

/* 單一 16 進位字元轉數值 */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

/* 16 進位字串轉位元組，回傳位元組數，格式錯誤回傳 (size_t)-1 */
static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap)
{
    size_t n = 0;              /* 已輸出位元組數 */
    const char *p = hex;       /* 掃描指標 */

    while (p[0] != '\0' && p[1] != '\0') {
        int hi = hex_nibble(p[0]);
        int lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0) { return (size_t)-1; }
        if (n >= out_cap) { return (size_t)-1; }
        out[n++] = (uint8_t)((hi << 4) | lo);
        p += 2;
    }
    /* 落單的奇數字元視為格式錯誤 */
    if (p[0] != '\0') { return (size_t)-1; }
    return n;
}

/* ---------- 極簡 JSON 解析（僅支援扁平物件） ---------- */

/*
 * 從物件文字取出字串欄位值
 * @return 0 成功、-1 找不到或緩衝不足
 */
static int json_get_string(const char *obj, const char *key, char *out, size_t cap)
{
    char needle[64];           /* 形如 "key" 的搜尋樣式 */
    const char *p;             /* 掃描指標 */
    size_t o;                  /* 輸出索引 */

    /* 組出帶引號的鍵名 */
    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(obj, needle);
    if (p == NULL) { return -1; }

    /* 跳過鍵名 */
    p += strlen(needle);
    /* 找到冒號 */
    p = strchr(p, ':');
    if (p == NULL) { return -1; }
    p++;
    /* 跳過空白 */
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
    /* 必須是字串起始引號 */
    if (*p != '"') { return -1; }
    p++;

    /* 逐字元讀取直到未跳脫的引號 */
    o = 0;
    while (*p != '\0' && *p != '"') {
        char c = *p;
        if (c == '\\') {
            /* 處理常見跳脫序列 */
            p++;
            if (*p == '\0') { break; }
            switch (*p) {
                case 'n': c = '\n'; break;
                case 't': c = '\t'; break;
                case 'r': c = '\r'; break;
                case '"': c = '"'; break;
                case '\\': c = '\\'; break;
                case '/': c = '/'; break;
                default: c = *p; break;
            }
        }
        if (o + 1 >= cap) { return -1; }
        out[o++] = c;
        p++;
    }
    out[o] = '\0';
    return 0;
}

/*
 * 從物件文字取出整數欄位值（支援負號）
 * @return 0 成功、-1 找不到
 */
static int json_get_long(const char *obj, const char *key, long long *out)
{
    char needle[64];           /* 搜尋樣式 */
    const char *p;             /* 掃描指標 */

    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(obj, needle);
    if (p == NULL) { return -1; }
    p += strlen(needle);
    p = strchr(p, ':');
    if (p == NULL) { return -1; }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
    /* 以標準庫轉換數值 */
    *out = strtoll(p, NULL, 10);
    return 0;
}

/*
 * 從物件文字取出布林欄位值
 * @return 0 成功（*out 為 1 或 0）、-1 找不到
 */
static int json_get_bool(const char *obj, const char *key, int *out)
{
    char needle[64];           /* 搜尋樣式 */
    const char *p;             /* 掃描指標 */

    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(obj, needle);
    if (p == NULL) { return -1; }
    p += strlen(needle);
    p = strchr(p, ':');
    if (p == NULL) { return -1; }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
    /* 比對 true / false 字首 */
    if (strncmp(p, "true", 4) == 0) { *out = 1; return 0; }
    if (strncmp(p, "false", 5) == 0) { *out = 0; return 0; }
    return -1;
}

/* ---------- 各演算法向量處理 ---------- */

/* 處理單一 HMAC 向量 */
static void run_hmac_vector(const char *obj, const char *id, const char *type)
{
    char key_b64[STR_MAX];        /* 金鑰 */
    char data_hex[STR_MAX];       /* 資料（hex 編碼） */
    char expected[STR_MAX];       /* 期望 Base64 HMAC */
    uint8_t data[STR_MAX / 2];    /* 解碼後資料位元組 */
    char actual[128];             /* 實際計算的 Base64 HMAC */
    size_t data_len;              /* 資料長度 */
    int rc;                       /* 回傳值 */
    int match;                    /* 是否相符 */
    int expect_match;             /* 依 type 決定應相符或不相符 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = (strcmp(type, "negative") == 0)
        ? "確認被竄改資料算出的 HMAC 與答案不符（該擋的有擋住）"
        : "確認 C99 算出的 HMAC-SHA256 與 Java 答案逐位元相符";

    /* 取出必要欄位 */
    if (json_get_string(obj, "key_b64", key_b64, sizeof(key_b64)) != 0 ||
        json_get_string(obj, "data_hex", data_hex, sizeof(data_hex)) != 0 ||
        json_get_string(obj, "expected_b64", expected, sizeof(expected)) != 0) {
        printf("  [FAIL] %s (hmac 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    /* 資料以 hex 攜帶，先解碼為位元組 */
    data_len = hex_to_bytes(data_hex, data, sizeof(data));
    if (data_len == (size_t)-1) {
        printf("  [FAIL] %s (data_hex 格式錯誤) → %s\n", id, desc);
        g_fail++;
        return;
    }

    /* 計算 HMAC */
    rc = hmac_service_calculate(data, data_len, key_b64, actual, sizeof(actual));
    if (rc != HMAC_SERVICE_OK) {
        printf("  [FAIL] %s (hmac 計算錯誤 rc=%d) → %s\n", id, rc, desc);
        g_fail++;
        return;
    }

    /* positive 需相符；negative 需不相符 */
    match = (strcmp(actual, expected) == 0) ? 1 : 0;
    expect_match = (strcmp(type, "negative") == 0) ? 0 : 1;

    if (match == expect_match) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s → %s\n         actual=%s\n         expect=%s (type=%s)\n",
               id, desc, actual, expected, type);
        g_fail++;
    }
}

/* 處理單一 TOTP 產碼向量 */
static void run_totp_vector(const char *obj, const char *id, const char *type)
{
    char key_b64[STR_MAX];        /* 金鑰 */
    char expected[TOTP_CODE_BUFLEN]; /* 期望 6 位數 */
    char actual[TOTP_CODE_BUFLEN];   /* 實際產碼 */
    long long epoch;              /* 注入的 epoch 秒數 */
    long long offset;             /* 時間窗口偏移 */
    int rc;                       /* 回傳值 */
    int match;                    /* 是否相符 */
    int expect_match;             /* 依 type 決定 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = (strcmp(type, "negative") == 0)
        ? "確認錯誤條件下產出的動態密碼與答案不符（該擋的有擋住）"
        : "確認 C99 在指定時間產出的 TOTP 動態密碼與 Java 答案相符";

    if (json_get_string(obj, "key_b64", key_b64, sizeof(key_b64)) != 0 ||
        json_get_string(obj, "expected", expected, sizeof(expected)) != 0 ||
        json_get_long(obj, "epoch_seconds", &epoch) != 0 ||
        json_get_long(obj, "offset", &offset) != 0) {
        printf("  [FAIL] %s (totp 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    rc = totp_generate(key_b64, (uint64_t)epoch, (int)offset, actual);
    if (rc != TOTP_OK) {
        printf("  [FAIL] %s (totp 產碼錯誤 rc=%d) → %s\n", id, rc, desc);
        g_fail++;
        return;
    }

    match = (strcmp(actual, expected) == 0) ? 1 : 0;
    expect_match = (strcmp(type, "negative") == 0) ? 0 : 1;

    if (match == expect_match) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s → %s  actual=%s expect=%s (type=%s)\n",
               id, desc, actual, expected, type);
        g_fail++;
    }
}

/* 處理單一 TOTP 驗證向量 */
static void run_totp_verify_vector(const char *obj, const char *id)
{
    char key_b64[STR_MAX];        /* 金鑰 */
    char code[TOTP_CODE_BUFLEN];  /* 待驗證碼 */
    long long epoch;              /* 注入的 epoch 秒數 */
    int expected_valid;           /* 期望驗證結果 */
    int actual_valid;             /* 實際驗證結果 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = "確認 TOTP 碼在指定時間點的驗證結果（有效/無效）符合預期";

    if (json_get_string(obj, "key_b64", key_b64, sizeof(key_b64)) != 0 ||
        json_get_string(obj, "code", code, sizeof(code)) != 0 ||
        json_get_long(obj, "epoch_seconds", &epoch) != 0 ||
        json_get_bool(obj, "expected_valid", &expected_valid) != 0) {
        printf("  [FAIL] %s (totp_verify 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    actual_valid = totp_verify(key_b64, (uint64_t)epoch, code);
    if (actual_valid == expected_valid) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s → %s  actual_valid=%d expect=%d\n",
               id, desc, actual_valid, expected_valid);
        g_fail++;
    }
}

/* 處理單一 DER↔raw 轉換向量（F6） */
static void run_der_vector(const char *obj, const char *id, const char *type)
{
    char key_type[16];                 /* public / private */
    char raw_hex[ECC_STR_MAX];         /* 裸金鑰 hex */
    char der_hex[ECC_STR_MAX];         /* DER hex */
    uint8_t raw[DER_X25519_RAW_LEN];   /* 解碼後裸金鑰 */
    uint8_t der_exp[DER_X25519_PRIV_LEN]; /* 期望 DER（取較大者為上限） */
    uint8_t der_got[DER_X25519_PRIV_LEN]; /* 實際產生的 DER */
    uint8_t raw_back[DER_X25519_RAW_LEN]; /* 由 DER 反解回的裸金鑰 */
    size_t raw_len;                    /* 裸金鑰長度 */
    size_t der_len;                    /* DER 長度 */
    int is_private;                    /* 是否為私鑰 */
    int forward_ok;                    /* raw→DER 是否相符 */
    int backward_ok;                   /* DER→raw 是否相符 */
    int both_ok;                       /* 兩方向皆相符 */
    int expect_match;                  /* 依 type 決定 */
    int rc;                            /* 回傳值 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = (strcmp(type, "negative") == 0)
        ? "確認負向 DER 向量不會被誤判為可還原（該擋的有擋住）"
        : "確認裸鑰 raw→DER→raw 來回轉換能還原（與 Java 編碼一致）";

    /* 取出欄位 */
    if (json_get_string(obj, "key_type", key_type, sizeof(key_type)) != 0 ||
        json_get_string(obj, "raw_hex", raw_hex, sizeof(raw_hex)) != 0 ||
        json_get_string(obj, "der_hex", der_hex, sizeof(der_hex)) != 0) {
        printf("  [FAIL] %s (der 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    is_private = (strcmp(key_type, "private") == 0) ? 1 : 0;

    /* 解碼 raw 與期望 DER */
    raw_len = hex_to_bytes(raw_hex, raw, sizeof(raw));
    der_len = hex_to_bytes(der_hex, der_exp, sizeof(der_exp));
    if (raw_len != DER_X25519_RAW_LEN || der_len == (size_t)-1) {
        printf("  [FAIL] %s (der hex 格式錯誤) → %s\n", id, desc);
        g_fail++;
        return;
    }

    /* 正向：raw → DER */
    if (is_private) {
        der_x25519_private_from_raw(raw, der_got);
        forward_ok = (der_len == DER_X25519_PRIV_LEN &&
                      memcmp(der_got, der_exp, DER_X25519_PRIV_LEN) == 0) ? 1 : 0;
        rc = der_x25519_private_to_raw(der_exp, der_len, raw_back);
    } else {
        der_x25519_public_from_raw(raw, der_got);
        forward_ok = (der_len == DER_X25519_PUB_LEN &&
                      memcmp(der_got, der_exp, DER_X25519_PUB_LEN) == 0) ? 1 : 0;
        rc = der_x25519_public_to_raw(der_exp, der_len, raw_back);
    }

    /* 反向：DER → raw */
    backward_ok = (rc == DER_X25519_OK &&
                   memcmp(raw_back, raw, DER_X25519_RAW_LEN) == 0) ? 1 : 0;

    both_ok = (forward_ok && backward_ok) ? 1 : 0;
    expect_match = (strcmp(type, "negative") == 0) ? 0 : 1;

    if (both_ok == expect_match) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s → %s (forward=%d backward=%d type=%s)\n",
               id, desc, forward_ok, backward_ok, type);
        g_fail++;
    }
}

/* 處理單一 ECC 加密向量（F4，注入固定 ephemeral/nonce 做逐位元 KAT） */
static void run_ecc_encrypt_vector(const char *obj, const char *id, const char *type)
{
    char recipient_hex[ECC_STR_MAX];   /* 對方公鑰 hex */
    char ephemeral_hex[ECC_STR_MAX];   /* 臨時私鑰 hex */
    char nonce_hex[ECC_STR_MAX];       /* nonce hex */
    char plaintext_hex[ECC_STR_MAX];   /* 明文 hex */
    char expected[ECC_STR_MAX];        /* 期望 Base64 封包 */
    uint8_t recipient_pub[DER_X25519_RAW_LEN];   /* 對方公鑰 */
    uint8_t ephemeral_priv[DER_X25519_RAW_LEN];  /* 臨時私鑰 */
    uint8_t nonce[CHACHA20_NONCE_LEN];           /* nonce */
    uint8_t plain[ECC_MAX_PLAINTEXT];            /* 明文位元組 */
    char actual[ECC_STR_MAX];          /* 實際 Base64 封包 */
    size_t rp_len, ep_len, nc_len, pt_len;       /* 各欄位解碼長度 */
    int match;                         /* 是否相符 */
    int expect_match;                  /* 依 type 決定 */
    int rc;                            /* 回傳值 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = (strcmp(type, "negative") == 0)
        ? "確認負向 ECC 加密向量不會與答案相符（該擋的有擋住）"
        : "確認注入固定臨時私鑰與 nonce 後，加密封包與 Java 答案逐位元相符";

    if (json_get_string(obj, "recipient_pub_hex", recipient_hex, sizeof(recipient_hex)) != 0 ||
        json_get_string(obj, "ephemeral_priv_hex", ephemeral_hex, sizeof(ephemeral_hex)) != 0 ||
        json_get_string(obj, "nonce_hex", nonce_hex, sizeof(nonce_hex)) != 0 ||
        json_get_string(obj, "plaintext_hex", plaintext_hex, sizeof(plaintext_hex)) != 0 ||
        json_get_string(obj, "expected_b64", expected, sizeof(expected)) != 0) {
        printf("  [FAIL] %s (ecc_encrypt 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    /* 解碼各二進位欄位 */
    rp_len = hex_to_bytes(recipient_hex, recipient_pub, sizeof(recipient_pub));
    ep_len = hex_to_bytes(ephemeral_hex, ephemeral_priv, sizeof(ephemeral_priv));
    nc_len = hex_to_bytes(nonce_hex, nonce, sizeof(nonce));
    pt_len = hex_to_bytes(plaintext_hex, plain, sizeof(plain));
    if (rp_len != DER_X25519_RAW_LEN || ep_len != DER_X25519_RAW_LEN ||
        nc_len != CHACHA20_NONCE_LEN || pt_len == (size_t)-1) {
        printf("  [FAIL] %s (ecc_encrypt hex 格式錯誤) → %s\n", id, desc);
        g_fail++;
        return;
    }

    /* 以注入的固定亂數加密 */
    rc = ecc_encrypt(plain, pt_len, recipient_pub, ephemeral_priv, nonce,
                     actual, sizeof(actual));
    if (rc < 0) {
        printf("  [FAIL] %s (ecc_encrypt 錯誤 rc=%d) → %s\n", id, rc, desc);
        g_fail++;
        return;
    }

    match = (strcmp(actual, expected) == 0) ? 1 : 0;
    expect_match = (strcmp(type, "negative") == 0) ? 0 : 1;

    if (match == expect_match) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s → %s\n         actual=%s\n         expect=%s (type=%s)\n",
               id, desc, actual, expected, type);
        g_fail++;
    }
}

/* 處理單一 ECC 解密向量（F5，確定性 KAT） */
static void run_ecc_decrypt_vector(const char *obj, const char *id, const char *type)
{
    char priv_hex[ECC_STR_MAX];        /* 裸私鑰 hex */
    char packet_b64[ECC_STR_MAX];      /* Base64 封包 */
    char expected_hex[ECC_STR_MAX];    /* 期望明文 hex */
    uint8_t priv[DER_X25519_RAW_LEN];  /* 解碼後裸私鑰 */
    uint8_t expected[ECC_MAX_PLAINTEXT];         /* 期望明文位元組 */
    uint8_t plain[ECC_MAX_PLAINTEXT];            /* 實際解出的明文 */
    size_t priv_len, exp_len, plain_len;         /* 各長度 */
    int is_negative;                   /* 是否為負向（應解密失敗） */
    int rc;                            /* 解密回傳值 */
    /* 本筆在印證什麼（印在 [PASS]/[FAIL] 同一行後面） */
    const char *desc = (strcmp(type, "negative") == 0)
        ? "確認被竄改的封包會如期解密失敗（該擋的有擋住）"
        : "確認用私鑰解出的明文與 Java 答案相符";

    is_negative = (strcmp(type, "negative") == 0) ? 1 : 0;

    if (json_get_string(obj, "priv_hex", priv_hex, sizeof(priv_hex)) != 0 ||
        json_get_string(obj, "packet_b64", packet_b64, sizeof(packet_b64)) != 0) {
        printf("  [FAIL] %s (ecc_decrypt 欄位缺漏) → %s\n", id, desc);
        g_fail++;
        return;
    }

    priv_len = hex_to_bytes(priv_hex, priv, sizeof(priv));
    if (priv_len != DER_X25519_RAW_LEN) {
        printf("  [FAIL] %s (priv_hex 格式錯誤) → %s\n", id, desc);
        g_fail++;
        return;
    }

    rc = ecc_decrypt(packet_b64, priv, plain, sizeof(plain), &plain_len);

    if (is_negative) {
        /* 負向：期望解密失敗（標籤驗證失敗或格式錯誤） */
        if (rc < 0) {
            printf("  [PASS] %s → %s\n", id, desc);
            g_pass++;
        } else {
            printf("  [FAIL] %s (負向向量竟解密成功 rc=%d) → %s\n", id, rc, desc);
            g_fail++;
        }
        return;
    }

    /* 正向：解密須成功且明文與期望相符 */
    if (rc < 0) {
        printf("  [FAIL] %s (ecc_decrypt 失敗 rc=%d) → %s\n", id, rc, desc);
        g_fail++;
        return;
    }
    if (json_get_string(obj, "expected_hex", expected_hex, sizeof(expected_hex)) != 0) {
        printf("  [FAIL] %s (缺 expected_hex) → %s\n", id, desc);
        g_fail++;
        return;
    }
    exp_len = hex_to_bytes(expected_hex, expected, sizeof(expected));
    if (exp_len == (size_t)-1) {
        printf("  [FAIL] %s (expected_hex 格式錯誤) → %s\n", id, desc);
        g_fail++;
        return;
    }

    if (plain_len == exp_len && memcmp(plain, expected, exp_len) == 0) {
        printf("  [PASS] %s → %s\n", id, desc);
        g_pass++;
    } else {
        printf("  [FAIL] %s (明文不符，got_len=%lu exp_len=%lu) → %s\n",
               id, (unsigned long)plain_len, (unsigned long)exp_len, desc);
        g_fail++;
    }
}

/* 依 algorithm 分派單一向量物件 */
static void dispatch_vector(const char *obj)
{
    char algorithm[64];   /* 演算法名稱 */
    char id[128];         /* 向量識別 */
    char type[32];        /* positive / negative */

    /* id 與 type 缺省值 */
    if (json_get_string(obj, "id", id, sizeof(id)) != 0) {
        strcpy(id, "(no-id)");
    }
    if (json_get_string(obj, "type", type, sizeof(type)) != 0) {
        strcpy(type, "positive");
    }

    /* algorithm 為必要欄位 */
    if (json_get_string(obj, "algorithm", algorithm, sizeof(algorithm)) != 0) {
        printf("  [FAIL] %s (缺 algorithm 欄位)\n", id);
        g_fail++;
        return;
    }

    /* 分派 */
    if (strcmp(algorithm, "hmac") == 0) {
        run_hmac_vector(obj, id, type);
    } else if (strcmp(algorithm, "totp") == 0) {
        run_totp_vector(obj, id, type);
    } else if (strcmp(algorithm, "totp_verify") == 0) {
        run_totp_verify_vector(obj, id);
    } else if (strcmp(algorithm, "der") == 0) {
        run_der_vector(obj, id, type);
    } else if (strcmp(algorithm, "ecc_encrypt") == 0) {
        run_ecc_encrypt_vector(obj, id, type);
    } else if (strcmp(algorithm, "ecc_decrypt") == 0) {
        run_ecc_decrypt_vector(obj, id, type);
    } else {
        printf("  [SKIP] %s (未知 algorithm=%s)\n", id, algorithm);
    }
}

/*
 * 逐一掃描檔案內容中的頂層物件（以大括號配對），分派處理
 * 前提：向量物件無巢狀大括號（扁平結構）
 */
static void process_file_content(const char *content)
{
    const char *p = content;   /* 掃描指標 */
    int depth = 0;             /* 大括號深度 */
    const char *obj_start = NULL; /* 目前物件起點 */
    int in_string = 0;         /* 是否在字串內 */

    while (*p != '\0') {
        char c = *p;

        /* 字串內的大括號不計入深度；處理跳脫引號 */
        if (in_string) {
            if (c == '\\' && p[1] != '\0') {
                p += 2;
                continue;
            }
            if (c == '"') {
                in_string = 0;
            }
            p++;
            continue;
        }

        if (c == '"') {
            in_string = 1;
            p++;
            continue;
        }

        if (c == '{') {
            if (depth == 0) {
                obj_start = p;   /* 記錄物件起點 */
            }
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0 && obj_start != NULL) {
                /* 擷取 [obj_start, p] 到物件緩衝區並終止 */
                size_t len = (size_t)(p - obj_start) + 1;
                if (len < OBJ_BUF_MAX) {
                    memcpy(g_obj_buf, obj_start, len);
                    g_obj_buf[len] = '\0';
                    dispatch_vector(g_obj_buf);
                } else {
                    printf("  [FAIL] 物件過大，超過 OBJ_BUF_MAX\n");
                    g_fail++;
                }
                obj_start = NULL;
            }
        }
        p++;
    }
}

/* 讀入單一向量檔並執行 */
static int run_file(const char *path)
{
    FILE *fp;             /* 檔案指標 */
    size_t n;             /* 讀入位元組數 */

    fp = fopen(path, "rb");
    if (fp == NULL) {
        printf("[錯誤] 無法開啟向量檔：%s\n", path);
        return -1;
    }

    /* 一次讀入整個檔案（上限 FILE_BUF_MAX-1） */
    n = fread(g_file_buf, 1, FILE_BUF_MAX - 1, fp);
    g_file_buf[n] = '\0';
    fclose(fp);

    printf("向量檔：%s\n", path);
    process_file_content(g_file_buf);
    printf("\n");
    return 0;
}

/* 主程式：逐一處理命令列指定的向量檔 */
int main(int argc, char *argv[])
{
    int i;   /* 引數索引 */

    if (argc < 2) {
        printf("用法：%s <vector1.json> [vector2.json ...]\n", argv[0]);
        return 2;
    }

    printf("==== C99 測試向量執行器 ====\n\n");
    for (i = 1; i < argc; i++) {
        if (run_file(argv[i]) != 0) {
            g_fail++;   /* 檔案讀取失敗計為失敗 */
        }
    }

    printf("==== 總計：PASS=%d  FAIL=%d ====\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
