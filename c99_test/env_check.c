/*
 * env_check.c — C99 移植環境自檢程式
 *
 * 目的:
 *   在正式移植三個加密核心(ECC / TOTP / HMAC-SHA256)之前,
 *   先確認目前開發環境是否具備「C99 移植需求分析與設計規劃書」所需的條件。
 *
 * 檢查項目(對應規劃書的技術限制):
 *   1. 編譯器實際採用的 C 標準版本(需為 C99 或以上)。
 *   2. <stdint.h> 固定寬度整數型別齊全(uint8_t / uint64_t 等,加密封包/TOTP 皆依賴)。
 *   3. 各型別的實際位元組大小。
 *   4. 執行平台的位元組序(ECC 4-byte BE 長度、TOTP 8-byte big-endian 都需正確處理)。
 *   5. 大端序轉換示範(以 TOTP 的 timeStep 打包方式驗證邏輯可行)。
 *
 * 使用嚴謹的 C99 寫法,可通過 -std=c99 -pedantic -Wall -Wextra 無警告。
 */

#include <stdio.h>   /* 標準輸入輸出 */
#include <stdint.h>  /* 固定寬度整數型別,C99 起納入標準 */
#include <string.h>  /* memcpy,用於位元組序示範 */

/* 將 64 位元整數以 big-endian(大端序)寫入 8 個位元組的緩衝區。
 * 這正是規劃書中 TOTP timeStep 打包的方式(8-byte big-endian)。 */
static void put_uint64_be(uint64_t value, uint8_t out[8])
{
    int i;                                   /* C99 允許在此宣告,但為相容更保守風格,仍置於區塊開頭 */
    for (i = 7; i >= 0; i--) {               /* 從最低位元組往回填,確保最高位在 out[0] */
        out[i] = (uint8_t)(value & 0xFFu);   /* 取最低 8 位元 */
        value >>= 8;                         /* 右移一個位元組 */
    }
}

/* 偵測執行平台的位元組序:回傳 1 表示 little-endian、0 表示 big-endian。 */
static int is_little_endian(void)
{
    uint32_t probe = 0x01020304u;            /* 測試值 */
    uint8_t first_byte;                      /* 記憶體中的第一個位元組 */
    memcpy(&first_byte, &probe, 1);          /* 讀出低位址的位元組 */
    return (first_byte == 0x04) ? 1 : 0;     /* 低位址若是 0x04 即為 little-endian */
}

int main(void)
{
    uint8_t packed[8];                       /* 大端序打包示範用緩衝區 */
    uint64_t sample = 0x1122334455667788ULL; /* 示範值 */
    int i;                                   /* 迴圈索引 */

    printf("========================================\n");
    printf(" C99 移植環境自檢 (env_check)\n");
    printf("========================================\n\n");

    /* --- 1. C 標準版本 --- */
    printf("[1] C 標準版本 (__STDC_VERSION__): ");
#ifdef __STDC_VERSION__
    printf("%ld", (long)__STDC_VERSION__);   /* 199901L 代表 C99、201112L 代表 C11、201710L 代表 C17 */
    if (__STDC_VERSION__ >= 199901L) {
        printf("  -> 符合 C99 或以上,OK\n");
    } else {
        printf("  -> 低於 C99,不符合需求\n");
    }
#else
    printf("未定義  -> 疑似 C89/C90 模式,不符合需求\n");
#endif

    /* --- 2. 固定寬度型別是否齊全 --- */
    printf("\n[2] <stdint.h> 固定寬度型別: 已成功引入 (uint8_t / uint32_t / uint64_t 可用)\n");

    /* --- 3. 型別大小 --- */
    printf("\n[3] 型別大小 (bytes):\n");
    printf("    uint8_t  = %u\n", (unsigned)sizeof(uint8_t));
    printf("    uint32_t = %u\n", (unsigned)sizeof(uint32_t));
    printf("    uint64_t = %u\n", (unsigned)sizeof(uint64_t));
    printf("    size_t   = %u\n", (unsigned)sizeof(size_t));

    /* --- 4. 位元組序 --- */
    printf("\n[4] 平台位元組序: %s\n",
           is_little_endian() ? "little-endian" : "big-endian");
    printf("    (加密封包需自行處理 big-endian,不依賴平台原生序,以下驗證轉換邏輯)\n");

    /* --- 5. big-endian 打包示範 --- */
    put_uint64_be(sample, packed);
    printf("\n[5] big-endian 打包示範 (0x1122334455667788):\n    ");
    for (i = 0; i < 8; i++) {
        printf("%02X ", packed[i]);           /* 預期輸出: 11 22 33 44 55 66 77 88 */
    }
    printf("\n    (預期: 11 22 33 44 55 66 77 88 -> 若一致代表打包邏輯正確)\n");

    printf("\n========================================\n");
    printf(" 自檢完成:若以上皆正常,環境即可進行 C99 移植\n");
    printf("========================================\n");

    return 0;                                /* 正常結束,回傳碼 0 */
}
