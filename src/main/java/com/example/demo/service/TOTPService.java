package com.example.demo.service;

// 引入 Spring 框架相關類別
import org.springframework.stereotype.Service;

// 引入 Java 加密相關類別
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * TOTP（基於時間的一次性密碼）服務
 * 此服務類別提供 TOTP 的相關功能，包含：
 * 1. 產生 TOTP 金鑰
 * 2. 產生 TOTP 碼
 * 3. 驗證 TOTP 碼
 *
 * 本服務實作 RFC 6238 標準，使用 HMAC-SHA256 演算法，
 * 結合時間戳記和金鑰來產生一次性密碼。
 *
 * 主要特點：
 * - 使用 256 位元（32 位元組）的金鑰長度
 * - 提供 6 位數的 TOTP 碼
 * - 預設 60 秒的有效時間
 * - 允許前後 30 秒的時間偏移
 *
 * 註：實際的產碼 / 驗碼運算已抽至零框架相依的 {@link TotpCore}，本服務僅負責注入
 *     系統時間（Instant.now()）後委派核心，確保與參考向量產生器走同一段程式碼。
 */
@Service
public class TOTPService {

    /**
     * 產生 TOTP 金鑰
     *
     * @return 包含 TOTP 金鑰的 Map，金鑰以 Base64 格式儲存
     * @throws RuntimeException 當金鑰產生失敗時拋出
     */
    public Map<String, String> generateTOTPKey() {
        try {
            // 初始化 HMAC-SHA256 金鑰產生器
            KeyGenerator keyGenerator = KeyGenerator.getInstance("HmacSHA256");
            keyGenerator.init(256);

            // 產生金鑰
            SecretKey secretKey = keyGenerator.generateKey();

            // 將金鑰轉換為 Base64 字串格式
            String base64Key = Base64.getEncoder().encodeToString(secretKey.getEncoded());

            // 建立回傳結果
            Map<String, String> result = new HashMap<>();
            result.put("totpKey", base64Key);
            return result;
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("TOTP 金鑰產生失敗", e);
        }
    }

    /**
     * 驗證 TOTP 碼是否有效（掃描前後 ±1 時窗）
     *
     * @param totpCode 要驗證的 TOTP 碼
     * @param secretKey Base64 格式的 TOTP 金鑰
     * @return 如果 TOTP 碼有效則回傳 true，否則回傳 false
     */
    public boolean verifyTOTP(String totpCode, String secretKey) {
        try {
            // 以系統當前時間委派核心驗證
            return TotpCore.verify(totpCode, secretKey, Instant.now().getEpochSecond());
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 產生 TOTP 碼（支援時間偏移）
     *
     * @param secretKey Base64 格式的 TOTP 金鑰
     * @param timeOffset 時間偏移量（-1 為前一時間窗口，0 為當前時間窗口，+1 為後一時間窗口）
     * @return 6 位數的 TOTP 碼
     * @throws RuntimeException 當 TOTP 產生失敗時拋出
     */
    public String generateTOTP(String secretKey, int timeOffset) {
        try {
            // 以系統當前時間委派核心產碼
            return TotpCore.generate(secretKey, Instant.now().getEpochSecond(), timeOffset);
        } catch (Exception e) {
            throw new RuntimeException("TOTP 產生失敗", e);
        }
    }

    /**
     * 產生 TOTP 碼（當前時間窗口）
     *
     * @param secretKey Base64 格式的 TOTP 金鑰
     * @return 6 位數的 TOTP 碼
     * @throws RuntimeException 當 TOTP 產生失敗時拋出
     */
    public String generateTOTP(String secretKey) {
        return generateTOTP(secretKey, 0);
    }
}
