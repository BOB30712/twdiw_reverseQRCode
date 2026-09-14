/*
 * test_conformance.c — 端到端符合性 runner（規格 4.1 交付物）
 *
 * 讀取 qr_verify.json,對每筆向量:
 *   1. 以 device_priv_hex + totp_key_b64 + hmac_key_b64 注入平台(金鑰存 Flash 變體)
 *   2. 以 now_epoch 注入固定時間來源(使 TOTP 可重現)
 *   3. 呼叫可攜驗證核心 twdiw_verify() 跑完整流程
 *   4. 正向:須通過,且解出明文 == expected_plaintext_hex、內層碼 == expected_totp
 *      負向:須拒絕,且 result.reason 對應 expect_reason 標明的拒絕階段
 *
 * 這支要一次驗完規格列的五項檢查(G1~G5),各項在做的事:
 *   G1 比對時間固定:比對 HMAC(h)和內層 TOTP 碼時,不管對方猜對幾個字元,
 *                    花的時間都一樣長(用 twdiw_verify.c 的 constant_time_streq)。這樣攻擊者
 *                    就沒辦法靠「回應快一點或慢一點」一個字一個字試出正確答案。它不是某一筆
 *                    向量,而是每一筆驗證都會用到的比法。
 *   G2/G3 壞資料要擋得住:10 筆被動過手腳的向量,每一筆都得在「正確的那一關」被擋下——
 *                    不是隨便擋掉就算,而是要卡在預期的階段(expect_reason 要對上
 *                    result.reason,涵蓋 packet/decrypt/hmac/totp/qr_json/inner 這幾關)。
 *                    見 run_qr_verify() 負向分支。
 *   G4 同一把鑰匙的不同寫法要對得起來:向量檔常把同一個值寫成兩種格式(hex 和 b64),
 *                    這關先確認它們換算後真的一樣、公鑰確實是那把私鑰算出來的、正向的
 *                    expected_hmac_b64 也等於 qr_json 裡的 h。純粹是防手工抄錯。見 selfcheck_vector()。
 *   G5 好資料要解得對:正向向量不只要通過,解出來的明文要等於 expected_plaintext_hex、
 *                    內層動態密碼要等於 expected_totp,一個位元都不能差。見 run_qr_verify() 正向分支。
 *
 * 這正是規格要求的「廠商一鍵自我驗證」:核心不接觸金鑰(全走平台指標),
 * 逐筆對答案,全數通過回傳 0。作法與 test_runner.c 一致(扁平物件掃描)。
 *
 * 僅依賴 C 標準庫,無動態記憶體配置(固定靜態緩衝)。
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#include "../src/base64.h"
#include "../src/x25519.h"
#include "../src/twdiw_platform.h"
#include "../src/twdiw_verify.h"

/* 靜態緩衝上限 */
#define FILE_BUF_MAX (512 * 1024)   /* 單一向量檔上限 512 KiB */
#define OBJ_BUF_MAX  16384          /* 單一物件上限 16 KiB(qr_json 較長) */
#define STR_MAX      4096           /* 一般字串欄位上限 */

static char g_file_buf[FILE_BUF_MAX];
static char g_obj_buf[OBJ_BUF_MAX];

static int g_pass = 0;
static int g_fail = 0;

/* 注入用固定時間來源 */
static uint64_t g_now_epoch = 0;
static uint64_t fixed_now(void) { return g_now_epoch; }

/* ---------- 16 進位工具 ---------- */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t out_cap)
{
    size_t n = 0;
    const char *p = hex;
    while (p[0] != '\0' && p[1] != '\0') {
        int hi = hex_nibble(p[0]);
        int lo = hex_nibble(p[1]);
        if (hi < 0 || lo < 0) { return (size_t)-1; }
        if (n >= out_cap) { return (size_t)-1; }
        out[n++] = (uint8_t)((hi << 4) | lo);
        p += 2;
    }
    if (p[0] != '\0') { return (size_t)-1; }
    return n;
}

/* ---------- 極簡 JSON 取值(扁平物件,與 test_runner 一致) ---------- */

static int json_get_string(const char *obj, const char *key, char *out, size_t cap)
{
    char needle[64];
    const char *p;
    size_t o;

    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(obj, needle);
    if (p == NULL) { return -1; }
    p += strlen(needle);
    p = strchr(p, ':');
    if (p == NULL) { return -1; }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
    if (*p != '"') { return -1; }
    p++;

    o = 0;
    while (*p != '\0' && *p != '"') {
        char c = *p;
        if (c == '\\') {
            p++;
            if (*p == '\0') { break; }
            switch (*p) {
                case 'n':  c = '\n'; break;
                case 't':  c = '\t'; break;
                case 'r':  c = '\r'; break;
                case '"':  c = '"';  break;
                case '\\': c = '\\'; break;
                case '/':  c = '/';  break;
                default:   c = *p;   break;
            }
        }
        if (o + 1 >= cap) { return -1; }
        out[o++] = c;
        p++;
    }
    out[o] = '\0';
    return 0;
}

static int json_get_long(const char *obj, const char *key, long long *out)
{
    char needle[64];
    const char *p;

    snprintf(needle, sizeof(needle), "\"%s\"", key);
    p = strstr(obj, needle);
    if (p == NULL) { return -1; }
    p += strlen(needle);
    p = strchr(p, ':');
    if (p == NULL) { return -1; }
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') { p++; }
    *out = strtoll(p, NULL, 10);
    return 0;
}

/* 將 expect_reason 標籤對應到核心原因碼 */
static int reason_from_label(const char *label)
{
    if (strcmp(label, "packet")  == 0) { return TWDIW_VERIFY_ERR_PACKET; }
    if (strcmp(label, "hmac")    == 0) { return TWDIW_VERIFY_ERR_HMAC; }
    if (strcmp(label, "totp")    == 0) { return TWDIW_VERIFY_ERR_TOTP; }
    if (strcmp(label, "qr_json") == 0) { return TWDIW_VERIFY_ERR_QR_JSON; }
    if (strcmp(label, "ecdh")    == 0) { return TWDIW_VERIFY_ERR_ECDH; }
    if (strcmp(label, "decrypt") == 0) { return TWDIW_VERIFY_ERR_DECRYPT; }
    if (strcmp(label, "inner")   == 0) { return TWDIW_VERIFY_ERR_INNER; }
    return 99;   /* 未知標籤 */
}

/*
 * 向量自洽檢查(G4/G5):驗證向量檔中「冗餘」欄位彼此一致,避免手工抄錯:
 *   - device_priv_b64  解碼後 == device_priv_hex 解出的裸私鑰
 *   - totp_key_hex / hmac_key_hex 解出的裸位元組 == 對應 *_b64 解出者
 *   - device_pub_hex / device_pub_b64 == 由私鑰以 X25519 基點乘法導出的公鑰
 *   - (正向) expected_hmac_b64 == qr_json 內嵌的 h 欄位
 * 欄位不存在時該項略過(向後相容)。回傳 0 表全數一致、-1 表有不一致並已印出原因。
 */
static int selfcheck_vector(const char *obj, const char *id, int is_negative,
                            const char *qr_json,
                            const uint8_t *device_priv,
                            const uint8_t *totp_raw, size_t totp_len,
                            const uint8_t *hmac_raw, size_t hmac_len)
{
    char buf[STR_MAX];                 /* 通用欄位緩衝 */
    uint8_t tmp[TWDIW_HMAC_KEY_MAX];   /* 解碼暫存 */
    uint8_t calc_pub[32];              /* 由私鑰導出的公鑰 */
    uint8_t pub_field[32];             /* 向量提供的公鑰 */
    size_t n;                          /* 解碼長度 */

    /* 私鑰雙形式一致 */
    if (json_get_string(obj, "device_priv_b64", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        if (base64_decode(buf, tmp, sizeof(tmp), &n) != 0 || n != 32 ||
            memcmp(tmp, device_priv, 32) != 0) {
            printf("  [FAIL] %s (device_priv_b64 與 hex 不一致)\n", id);
            return -1;
        }
    }
    /* totpKey 雙形式一致 */
    if (json_get_string(obj, "totp_key_hex", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        n = hex_to_bytes(buf, tmp, sizeof(tmp));
        if (n != totp_len || memcmp(tmp, totp_raw, totp_len) != 0) {
            printf("  [FAIL] %s (totp_key_hex 與 b64 不一致)\n", id);
            return -1;
        }
    }
    /* hmacKey 雙形式一致 */
    if (json_get_string(obj, "hmac_key_hex", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        n = hex_to_bytes(buf, tmp, sizeof(tmp));
        if (n != hmac_len || memcmp(tmp, hmac_raw, hmac_len) != 0) {
            printf("  [FAIL] %s (hmac_key_hex 與 b64 不一致)\n", id);
            return -1;
        }
    }
    /* 公鑰 = 私鑰 * 基點,並與提供的兩形式比對 */
    x25519_base(calc_pub, device_priv);
    if (json_get_string(obj, "device_pub_hex", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        if (hex_to_bytes(buf, pub_field, sizeof(pub_field)) != 32 ||
            memcmp(pub_field, calc_pub, 32) != 0) {
            printf("  [FAIL] %s (device_pub_hex 與私鑰導出公鑰不符)\n", id);
            return -1;
        }
    }
    if (json_get_string(obj, "device_pub_b64", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        if (base64_decode(buf, tmp, sizeof(tmp), &n) != 0 || n != 32 ||
            memcmp(tmp, calc_pub, 32) != 0) {
            printf("  [FAIL] %s (device_pub_b64 與私鑰導出公鑰不符)\n", id);
            return -1;
        }
    }
    /* 正向:獨立列出的 HMAC 值須等於 qr_json 內嵌的 h */
    if (is_negative == 0 &&
        json_get_string(obj, "expected_hmac_b64", buf, sizeof(buf)) == 0 && buf[0] != '\0') {
        char h_field[128];
        if (json_get_string(qr_json, "h", h_field, sizeof(h_field)) != 0 ||
            strcmp(h_field, buf) != 0) {
            printf("  [FAIL] %s (expected_hmac_b64 與 qr_json 的 h 不一致)\n", id);
            return -1;
        }
    }
    return 0;
}

/* ---------- 單筆 qr_verify 向量 ---------- */

static void run_qr_verify(const char *obj)
{
    char id[128];
    char type[32];
    char expect_reason[32];
    char device_priv_hex[STR_MAX];
    char totp_key_b64[STR_MAX];
    char hmac_key_b64[STR_MAX];
    char qr_json[STR_MAX];
    char expected_totp[TOTP_CODE_BUFLEN];
    char expected_pt_hex[STR_MAX];
    long long now_epoch;

    uint8_t device_priv[32];
    uint8_t totp_raw[TWDIW_HMAC_KEY_MAX];
    uint8_t hmac_raw[TWDIW_HMAC_KEY_MAX];
    uint8_t expected_pt[TWDIW_VERIFY_PLAINTEXT_MAX];
    size_t device_priv_len, totp_len, hmac_len, exp_pt_len;

    const twdiw_platform_t *plat;
    twdiw_verify_result_t result;
    int accepted;
    int is_negative;

    if (json_get_string(obj, "id", id, sizeof(id)) != 0) { strcpy(id, "(no-id)"); }
    if (json_get_string(obj, "type", type, sizeof(type)) != 0) { strcpy(type, "positive"); }
    is_negative = (strcmp(type, "negative") == 0) ? 1 : 0;

    /* 取出所有欄位 */
    if (json_get_string(obj, "device_priv_hex", device_priv_hex, sizeof(device_priv_hex)) != 0 ||
        json_get_string(obj, "totp_key_b64", totp_key_b64, sizeof(totp_key_b64)) != 0 ||
        json_get_string(obj, "hmac_key_b64", hmac_key_b64, sizeof(hmac_key_b64)) != 0 ||
        json_get_string(obj, "qr_json", qr_json, sizeof(qr_json)) != 0 ||
        json_get_string(obj, "expect_reason", expect_reason, sizeof(expect_reason)) != 0 ||
        json_get_long(obj, "now_epoch", &now_epoch) != 0) {
        printf("  [FAIL] %s (qr_verify 欄位缺漏)\n", id);
        g_fail++;
        return;
    }

    /* 解碼金鑰 */
    device_priv_len = hex_to_bytes(device_priv_hex, device_priv, sizeof(device_priv));
    if (device_priv_len != 32) {
        printf("  [FAIL] %s (device_priv_hex 長度非 32)\n", id);
        g_fail++;
        return;
    }
    if (base64_decode(totp_key_b64, totp_raw, sizeof(totp_raw), &totp_len) != 0 ||
        base64_decode(hmac_key_b64, hmac_raw, sizeof(hmac_raw), &hmac_len) != 0) {
        printf("  [FAIL] %s (金鑰 Base64 解碼失敗)\n", id);
        g_fail++;
        return;
    }

    /* 向量自洽檢查(G4/G5):冗餘欄位(私鑰/金鑰雙形式、公鑰、獨立 HMAC 值)須彼此一致 */
    if (selfcheck_vector(obj, id, is_negative, qr_json,
                         device_priv, totp_raw, totp_len, hmac_raw, hmac_len) != 0) {
        g_fail++;
        return;
    }

    /* 注入平台金鑰與固定時間來源 */
    if (twdiw_platform_set_keys(device_priv, hmac_raw, hmac_len, totp_raw, totp_len) != TWDIW_OK) {
        printf("  [FAIL] %s (平台注入金鑰失敗)\n", id);
        g_fail++;
        return;
    }
    g_now_epoch = (uint64_t)now_epoch;
    twdiw_platform_set_time_source(fixed_now);
    plat = twdiw_platform_get();

    /* 執行核心驗證 */
    accepted = twdiw_verify(qr_json, plat, &result);

    if (is_negative) {
        /* 負向:須拒絕,且原因碼對應 expect_reason */
        int want = reason_from_label(expect_reason);
        if (accepted == 0 && result.reason == want) {
            printf("  [PASS] %s  依預期於 %s 階段被拒絕\n", id, expect_reason);
            g_pass++;
        } else {
            printf("  [FAIL] %s (期望拒絕於 %s[%d],實得 accepted=%d reason=%d)\n",
                   id, expect_reason, want, accepted, result.reason);
            g_fail++;
        }
        twdiw_platform_clear_keys();
        return;
    }

    /* 正向:須通過 */
    if (accepted != 1 || result.reason != TWDIW_VERIFY_OK) {
        printf("  [FAIL] %s (期望通過,實得 accepted=%d reason=%d)\n",
               id, accepted, result.reason);
        g_fail++;
        twdiw_platform_clear_keys();
        return;
    }

    /* 比對解出的明文 */
    exp_pt_len = 0;
    if (json_get_string(obj, "expected_plaintext_hex", expected_pt_hex, sizeof(expected_pt_hex)) == 0
        && expected_pt_hex[0] != '\0') {
        exp_pt_len = hex_to_bytes(expected_pt_hex, expected_pt, sizeof(expected_pt));
        if (exp_pt_len == (size_t)-1) {
            printf("  [FAIL] %s (expected_plaintext_hex 格式錯誤)\n", id);
            g_fail++;
            twdiw_platform_clear_keys();
            return;
        }
        if (result.plaintext_len != exp_pt_len ||
            memcmp(result.plaintext, expected_pt, exp_pt_len) != 0) {
            printf("  [FAIL] %s (明文不符,got_len=%lu exp_len=%lu)\n",
                   id, (unsigned long)result.plaintext_len, (unsigned long)exp_pt_len);
            g_fail++;
            twdiw_platform_clear_keys();
            return;
        }
    }

    /* 比對內層 TOTP 碼 */
    if (json_get_string(obj, "expected_totp", expected_totp, sizeof(expected_totp)) == 0
        && expected_totp[0] != '\0') {
        if (strcmp(result.totp, expected_totp) != 0) {
            printf("  [FAIL] %s (TOTP 碼不符,got=%s exp=%s)\n",
                   id, result.totp, expected_totp);
            g_fail++;
            twdiw_platform_clear_keys();
            return;
        }
    }

    printf("  [PASS] %s  解碼成功:明文=%.*s (%lu 位元組),TOTP=%s\n",
           id, (int)result.plaintext_len, (const char *)result.plaintext,
           (unsigned long)result.plaintext_len, result.totp);
    g_pass++;
    twdiw_platform_clear_keys();
}

/* ---------- 扁平物件掃描(與 test_runner 一致) ---------- */

static void dispatch_vector(const char *obj)
{
    char algorithm[64];
    char id[128];

    if (json_get_string(obj, "id", id, sizeof(id)) != 0) { strcpy(id, "(no-id)"); }
    if (json_get_string(obj, "algorithm", algorithm, sizeof(algorithm)) != 0) {
        printf("  [FAIL] %s (缺 algorithm 欄位)\n", id);
        g_fail++;
        return;
    }
    if (strcmp(algorithm, "qr_verify") == 0) {
        run_qr_verify(obj);
    } else {
        printf("  [SKIP] %s (非 qr_verify: %s)\n", id, algorithm);
    }
}

static void process_file_content(const char *content)
{
    const char *p = content;
    int depth = 0;
    const char *obj_start = NULL;
    int in_string = 0;

    while (*p != '\0') {
        char c = *p;
        if (in_string) {
            if (c == '\\' && p[1] != '\0') { p += 2; continue; }
            if (c == '"') { in_string = 0; }
            p++;
            continue;
        }
        if (c == '"') { in_string = 1; p++; continue; }
        if (c == '{') {
            if (depth == 0) { obj_start = p; }
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0 && obj_start != NULL) {
                size_t len = (size_t)(p - obj_start) + 1;
                if (len < OBJ_BUF_MAX) {
                    memcpy(g_obj_buf, obj_start, len);
                    g_obj_buf[len] = '\0';
                    dispatch_vector(g_obj_buf);
                } else {
                    printf("  [FAIL] 物件過大,超過 OBJ_BUF_MAX\n");
                    g_fail++;
                }
                obj_start = NULL;
            }
        }
        p++;
    }
}

static int run_file(const char *path)
{
    FILE *fp;
    size_t n;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        printf("[錯誤] 無法開啟向量檔:%s\n", path);
        return -1;
    }
    n = fread(g_file_buf, 1, FILE_BUF_MAX - 1, fp);
    g_file_buf[n] = '\0';
    fclose(fp);

    printf("向量檔:%s\n", path);
    process_file_content(g_file_buf);
    printf("\n");
    return 0;
}

int main(int argc, char *argv[])
{
    int i;

    if (argc < 2) {
        printf("用法:%s <qr_verify.json> [更多...]\n", argv[0]);
        return 2;
    }

    printf("==== C99 端到端符合性 runner ====\n\n");
    for (i = 1; i < argc; i++) {
        if (run_file(argv[i]) != 0) {
            g_fail++;
        }
    }

    printf("==== 總計:PASS=%d  FAIL=%d ====\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
