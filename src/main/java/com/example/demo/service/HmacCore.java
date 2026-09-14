package com.example.demo.service;

// 僅使用 JDK 標準庫,無任何 Spring / slf4j 相依
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * HMAC-SHA256 純運算核心（零框架相依）。
 *
 * 這是 HMACService 實際計算 HMAC 的那段程式碼,抽成獨立、無 Spring/slf4j 相依的
 * 靜態方法。正式服務 {@link HMACService} 與參考向量產生器 ReferenceVectorGenerator
 * 皆呼叫本核心,因此「線上系統」與「符合性測試向量」保證走同一段程式碼。
 *
 * 識別字採英文,所有註解採繁體中文。
 */
public final class HmacCore {

    private HmacCore() { /* 工具類別,不可實例化 */ }

    /**
     * 以 HMAC-SHA256 計算資料的驗證碼,回傳 Base64 字串。
     *
     * @param data   原始資料(以 UTF-8 取位元組)
     * @param keyB64 Base64 格式的 HMAC 金鑰
     * @return Base64 格式的 HMAC 值
     * @throws Exception 演算法或金鑰錯誤時拋出
     */
    public static String calculateB64(String data, String keyB64) throws Exception {
        // 將 Base64 金鑰解碼為位元組
        byte[] keyBytes = Base64.getDecoder().decode(keyB64);
        // 建立 HMAC-SHA256 金鑰規格
        SecretKeySpec secretKey = new SecretKeySpec(keyBytes, "HmacSHA256");
        // 初始化 MAC
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(secretKey);
        // 計算並轉 Base64
        byte[] hmacBytes = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hmacBytes);
    }
}
