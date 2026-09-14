/*
 * verify_live.c — demo → C99 現場互通對接 harness
 *
 * 目的(獨立驗證):把 demo.wallet.gov.tw/reverseqrcode/(即本 repo 的 Java
 * 後端)「現場」產生的一組掃描資料 + 三把金鑰,餵給 C99 可攜驗證核心
 * twdiw_verify(),看 C99 能否解出與 demo 一致的內層明文。因為密文是由
 * 另一套實作(Java/JS)在另一個執行環境產生的,通過即代表 C99 與部署中的
 * 系統「跨語言互通」,而非與自家參考向量對答案。
 *
 * 輸入:一個「行導向」設定檔(避免 JSON-in-JSON 逃逸),範例見 test/vectors/live.txt.template:
 *   priv=<demo 管理面板的 privateKey,b64(PKCS#8 DER) 或裸私鑰 b64>
 *   totp=<demo 的 totpKey,b64>
 *   hmac=<demo 的 hmacKey,b64>
 *   now=<可選;產生掃描資料當下的 Unix 秒。留白 = 用本機系統時間>
 *   qr=<demo「生成掃描資料」得到的 {"t":...,"d":...,"h":...,"k":...} 原文,單行>
 *
 * 建置(於 c99 目錄下):
 *   gcc -std=c99 -O2 src/[all].c test/verify_live.c -o verify_live.exe
 *   (完整來源清單見檔尾註解)
 * 執行:
 *   ./verify_live.exe test/vectors/live.txt
 *
 * 僅依賴 C 標準庫,固定靜態緩衝,無動態配置。
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>

#include "../src/base64.h"
#include "../src/der_x25519.h"
#include "../src/twdiw_platform.h"
#include "../src/twdiw_verify.h"

#define FILE_BUF_MAX (64 * 1024)
#define FIELD_MAX     8192

static char g_file_buf[FILE_BUF_MAX];

/* 注入用固定時間來源(可被時間掃描覆寫) */
static uint64_t g_now_epoch = 0;
static uint64_t fixed_now(void) { return g_now_epoch; }

/* 原因碼 → 可讀名稱 */
static const char *reason_name(int r)
{
    switch (r) {
        case TWDIW_VERIFY_OK:        return "OK(通過)";
        case TWDIW_VERIFY_ERR_PARAM: return "PARAM(參數錯誤)";
        case TWDIW_VERIFY_ERR_QR_JSON: return "QR_JSON(頂層 JSON 缺 d/h 或解析失敗)";
        case TWDIW_VERIFY_ERR_PACKET: return "PACKET(d 封包 Base64/格式/邊界錯誤)";
        case TWDIW_VERIFY_ERR_ECDH:   return "ECDH(平台 ECDH 失敗)";
        case TWDIW_VERIFY_ERR_DECRYPT: return "DECRYPT(AEAD 標籤驗證失敗)";
        case TWDIW_VERIFY_ERR_INNER:  return "INNER(內層無 totp 欄位)";
        case TWDIW_VERIFY_ERR_TOTP:   return "TOTP(碼過期/不符)";
        case TWDIW_VERIFY_ERR_HMAC:   return "HMAC(h 驗證不符)";
        default: return "UNKNOWN";
    }
}

/* 去除字串尾端的 \r \n 與空白 */
static void rstrip(char *s)
{
    size_t n = strlen(s);
    while (n > 0) {
        char c = s[n - 1];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') { s[--n] = '\0'; }
        else { break; }
    }
}

/* 去除開頭空白(回傳新起點) */
static char *lstrip(char *s)
{
    while (*s == ' ' || *s == '\t') { s++; }
    return s;
}

int main(int argc, char *argv[])
{
    const char *path = (argc >= 2) ? argv[1] : "test/vectors/live.txt";
    FILE *fp;
    size_t nread;

    char priv_b64[FIELD_MAX] = {0};
    char totp_b64[FIELD_MAX] = {0};
    char hmac_b64[FIELD_MAX] = {0};
    char qr_json[FIELD_MAX]  = {0};
    char now_str[64]         = {0};

    uint8_t priv_decoded[64];   /* b64 解出:48(DER) 或 32(raw) */
    uint8_t priv_raw[32];       /* 最終裸私鑰 */
    uint8_t totp_raw[TWDIW_HMAC_KEY_MAX];
    uint8_t hmac_raw[TWDIW_HMAC_KEY_MAX];
    size_t priv_dlen, totp_len, hmac_len;

    const twdiw_platform_t *plat;
    twdiw_verify_result_t result;
    int accepted;

    /* ---------- 讀檔 ---------- */
    fp = fopen(path, "rb");
    if (fp == NULL) {
        printf("[錯誤] 無法開啟設定檔:%s\n", path);
        printf("       用法:%s <test/vectors/live.txt>\n", argv[0]);
        return 2;
    }
    nread = fread(g_file_buf, 1, FILE_BUF_MAX - 1, fp);
    g_file_buf[nread] = '\0';
    fclose(fp);

    /* ---------- 逐行解析(key=value;qr 取 '=' 之後全部) ---------- */
    {
        char *line = strtok(g_file_buf, "\n");
        while (line != NULL) {
            char *eq = strchr(line, '=');
            if (eq != NULL) {
                *eq = '\0';
                char *key = lstrip(line);
                rstrip(key);
                char *val = eq + 1;
                if      (strcmp(key, "priv") == 0) { rstrip(val); snprintf(priv_b64, sizeof(priv_b64), "%s", lstrip(val)); }
                else if (strcmp(key, "totp") == 0) { rstrip(val); snprintf(totp_b64, sizeof(totp_b64), "%s", lstrip(val)); }
                else if (strcmp(key, "hmac") == 0) { rstrip(val); snprintf(hmac_b64, sizeof(hmac_b64), "%s", lstrip(val)); }
                else if (strcmp(key, "now")  == 0) { rstrip(val); snprintf(now_str,  sizeof(now_str),  "%s", lstrip(val)); }
                else if (strcmp(key, "qr")   == 0) { rstrip(val); snprintf(qr_json,  sizeof(qr_json),  "%s", val); /* 保留內部空白 */ }
            }
            line = strtok(NULL, "\n");
        }
    }

    if (priv_b64[0] == '\0' || totp_b64[0] == '\0' || hmac_b64[0] == '\0' || qr_json[0] == '\0') {
        printf("[錯誤] 設定檔缺欄位。必填:priv / totp / hmac / qr(now 可選)\n");
        return 2;
    }

    /* ---------- 私鑰:b64 → (PKCS#8 DER 48 → raw32) 或 (raw32 直接用) ---------- */
    if (base64_decode(priv_b64, priv_decoded, sizeof(priv_decoded), &priv_dlen) != 0) {
        printf("[錯誤] priv Base64 解碼失敗\n");
        return 2;
    }
    if (priv_dlen == DER_X25519_PRIV_LEN) {          /* 48:PKCS#8 DER(demo 的原生格式) */
        if (der_x25519_private_to_raw(priv_decoded, priv_dlen, priv_raw) != DER_X25519_OK) {
            printf("[錯誤] priv PKCS#8 DER 前綴不符 / 無法轉裸私鑰\n");
            return 2;
        }
    } else if (priv_dlen == 32) {                     /* 32:已是裸私鑰 */
        memcpy(priv_raw, priv_decoded, 32);
    } else {
        printf("[錯誤] priv 解碼長度為 %lu,預期 48(DER)或 32(raw)\n", (unsigned long)priv_dlen);
        return 2;
    }

    /* ---------- totp / hmac 金鑰:b64 → raw ---------- */
    if (base64_decode(totp_b64, totp_raw, sizeof(totp_raw), &totp_len) != 0 ||
        base64_decode(hmac_b64, hmac_raw, sizeof(hmac_raw), &hmac_len) != 0) {
        printf("[錯誤] totp / hmac 金鑰 Base64 解碼失敗\n");
        return 2;
    }

    /* ---------- 注入平台金鑰與時間來源 ---------- */
    if (twdiw_platform_set_keys(priv_raw, hmac_raw, hmac_len, totp_raw, totp_len) != TWDIW_OK) {
        printf("[錯誤] 平台注入金鑰失敗\n");
        return 2;
    }
    if (now_str[0] != '\0') {
        g_now_epoch = (uint64_t)strtoll(now_str, NULL, 10);
    } else {
        g_now_epoch = (uint64_t)time(NULL);   /* 現場即時驗:用本機時間 */
    }
    twdiw_platform_set_time_source(fixed_now);
    plat = twdiw_platform_get();

    printf("==== demo → C99 現場互通驗證 ====\n");
    printf("設定檔      : %s\n", path);
    printf("私鑰        : %s(%lu → 裸 32 位元組)\n",
           (priv_dlen == 48) ? "b64(PKCS#8 DER)" : "b64(raw)", (unsigned long)priv_dlen);
    printf("totpKey     : %lu 位元組 / hmacKey : %lu 位元組\n",
           (unsigned long)totp_len, (unsigned long)hmac_len);
    printf("now_epoch   : %llu %s\n",
           (unsigned long long)g_now_epoch, (now_str[0] != '\0') ? "(指定)" : "(本機時間)");
    printf("QR          : %s\n\n", qr_json);

    /* ---------- 執行核心驗證 ---------- */
    accepted = twdiw_verify(qr_json, plat, &result);

    printf("結果        : %s\n", accepted ? "★ 通過(ACCEPTED)" : "✘ 拒絕(REJECTED)");
    printf("reason      : %d = %s\n", result.reason, reason_name(result.reason));

    if (accepted) {
        printf("t / k       : \"%s\" / \"%s\"\n", result.t, result.k);
        printf("內層 TOTP   : %s\n", result.totp);
        printf("明文長度    : %lu 位元組\n", (unsigned long)result.plaintext_len);
        printf("明文(文字) : %.*s\n", (int)result.plaintext_len, (const char *)result.plaintext);
        printf("明文(hex)  : ");
        {
            size_t i;
            for (i = 0; i < result.plaintext_len; i++) { printf("%02x", result.plaintext[i]); }
            printf("\n");
        }
        printf("\n[結論] C99 成功解出 demo 產生的密文,且內層碼/HMAC 皆通過 →"
               " 與部署中的系統跨語言互通。\n");
        twdiw_platform_clear_keys();
        return 0;
    }

    /* ---------- 若卡在 TOTP:做時間掃描診斷 ---------- */
    if (result.reason == TWDIW_VERIFY_ERR_TOTP) {
        static const int deltas[] = { -120,-90,-60,-30, 30,60,90,120 };
        uint64_t base = g_now_epoch;
        size_t i;
        int found = 0;
        printf("\n[診斷] 卡在 TOTP 時窗。掃描 now±120 秒,判斷是否僅時間差、而非密碼不符…\n");
        for (i = 0; i < sizeof(deltas) / sizeof(deltas[0]); i++) {
            g_now_epoch = (uint64_t)((long long)base + deltas[i]);
            if (twdiw_verify(qr_json, plat, &result) == 1) {
                printf("       ✔ 以 now=%llu(%+d 秒)即可通過。\n",
                       (unsigned long long)g_now_epoch, deltas[i]);
                printf("       → 密碼流程正確,只是本機時間與產生時刻有偏移。"
                       "請把該時刻的 Unix 秒填入 now= 後重跑。\n");
                found = 1;
                break;
            }
        }
        if (!found) {
            printf("       ✘ 鄰近時窗皆不通過 → 可能 totpKey 貼錯,或掃描資料已超過 ~2 分鐘失效。\n");
        }
    } else {
        printf("\n[說明] 於「%s」階段被擋下。若非預期,請確認對應欄位是否貼對"
               "(priv 對應該裝置公鑰、qr 未被截斷、金鑰為同一組)。\n", reason_name(result.reason));
    }

    twdiw_platform_clear_keys();
    return 1;
}

/*
 * 完整來源清單(若不用萬用字元;於 c99 目錄下):
 *   gcc -std=c99 -O2 \
 *     src/sha256.c src/hmac_sha256.c src/base64.c src/chacha20_poly1305.c src/x25519.c \
 *     src/hmac_service.c src/totp.c src/der_x25519.c src/ecc_service.c \
 *     src/twdiw_platform.c src/qr_parse.c src/twdiw_verify.c \
 *     test/verify_live.c -o verify_live.exe
 */
