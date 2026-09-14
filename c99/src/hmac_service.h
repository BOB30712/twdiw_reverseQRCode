/*
 * hmac_service.h — HMAC 服務（F1）
 *
 * 對應 Java com.example.demo.service.HMACService.calculateHMAC 行為：
 *   keyBytes = Base64.decode(key_b64)
 *   mac      = HmacSHA256(keyBytes, UTF-8(data))
 *   return     Base64.encode(mac)
 *
 * 識別字採英文，所有註解採繁體中文。
 */
#ifndef C99_HMAC_SERVICE_H
#define C99_HMAC_SERVICE_H

#include <stddef.h>   /* size_t 型別 */
#include <stdint.h>   /* 固定寬度整數型別 */

/* HMAC 服務錯誤碼 */
#define HMAC_SERVICE_OK          0   /* 成功 */
#define HMAC_SERVICE_ERR_KEY    -1   /* 金鑰 Base64 解碼失敗 */
#define HMAC_SERVICE_ERR_BUFFER -2   /* 輸出緩衝區容量不足 */

/*
 * 以位元組資料計算 Base64 格式的 HMAC-SHA256（核心版）
 * @param data     原始資料位元組（可含任意位元組，不需以 '\0' 結尾）
 * @param data_len 資料長度
 * @param key_b64  Base64 格式金鑰字串（以 '\0' 結尾）
 * @param out_b64  輸出 Base64 字串緩衝區（會寫入結尾 '\0'）
 * @param out_cap  輸出緩衝區容量
 * @return HMAC_SERVICE_OK 或對應錯誤碼
 */
int hmac_service_calculate(const uint8_t *data, size_t data_len,
                           const char *key_b64,
                           char *out_b64, size_t out_cap);

/*
 * 以 C 字串資料計算 Base64 格式的 HMAC-SHA256（對應設計書 F1 簽章）
 * 內部以 strlen(data) 取得長度後呼叫核心版。
 * @param data    原始資料字串（以 '\0' 結尾，等同 UTF-8 位元組）
 * @param key_b64 Base64 格式金鑰
 * @param out     輸出 Base64 字串緩衝區
 * @param out_len 輸出緩衝區容量
 * @return HMAC_SERVICE_OK 或對應錯誤碼
 */
int hmac_sha256_base64(const char *data, const char *key_b64,
                       char *out, size_t out_len);

#endif /* C99_HMAC_SERVICE_H */
