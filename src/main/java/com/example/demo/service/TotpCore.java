package com.example.demo.service;

// 僅使用 JDK 標準庫,無任何 Spring / slf4j 相依
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.util.Base64;

/**
 * TOTP（HMAC-SHA256、週期 60 秒、位移 30 秒）純運算核心（零框架相依）。
 *
 * 這是 TOTPService 實際產碼 / 驗碼的那段程式碼,抽成獨立靜態方法,並將「當前時間」
 * 由參數注入（而非 Instant.now()），使結果可重現。正式服務 {@link TOTPService}
 * 於呼叫時注入系統時間;參考向量產生器則注入固定時戳,兩者共用同一段運算。
 *
 * 識別字採英文,所有註解採繁體中文。
 */
public final class TotpCore {

    /** TOTP 週期(秒),與 TOTPService 一致 */
    public static final int TOTP_PERIOD = 60;
    /** 時間位移量(秒),與 TOTPService 一致 */
    public static final int TIME_OFFSET = 30;

    private TotpCore() { /* 工具類別,不可實例化 */ }

    /**
     * 依注入的當前時間產生 TOTP 碼。
     *
     * @param keyB64           Base64 格式的 TOTP 金鑰
     * @param nowEpochSeconds  注入的當前 Unix 時間(秒)
     * @param timeOffset       時窗偏移(-1 前一窗 / 0 當前窗 / +1 後一窗)
     * @return 6 位數字碼(不足補 0)
     * @throws Exception 演算法或金鑰錯誤時拋出
     */
    public static String generate(String keyB64, long nowEpochSeconds, int timeOffset) throws Exception {
        // 計算時間區間,加入時間位移量（整數除法）
        long timeStep = (nowEpochSeconds + TIME_OFFSET) / TOTP_PERIOD + timeOffset;
        // 轉為 8 位元組大端序
        byte[] timeBytes = ByteBuffer.allocate(8).putLong(timeStep).array();
        // 解碼金鑰
        byte[] keyBytes = Base64.getDecoder().decode(keyB64);
        // 初始化 HMAC-SHA256
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
        // 計算雜湊
        byte[] hash = mac.doFinal(timeBytes);
        // 動態截斷
        int offset = hash[hash.length - 1] & 0xf;
        int binary = ((hash[offset] & 0x7f) << 24) |
                     ((hash[offset + 1] & 0xff) << 16) |
                     ((hash[offset + 2] & 0xff) << 8) |
                     (hash[offset + 3] & 0xff);
        int otp = binary % 1000000;
        return String.format("%06d", otp);
    }

    /**
     * 依注入的當前時間驗證 TOTP 碼（掃描前後 ±1 時窗容錯）。
     *
     * @param code            待驗證的 6 位數字碼
     * @param keyB64          Base64 格式的 TOTP 金鑰
     * @param nowEpochSeconds 注入的當前 Unix 時間(秒)
     * @return 任一窗（-1/0/+1）相符即回傳 true
     * @throws Exception 演算法或金鑰錯誤時拋出
     */
    public static boolean verify(String code, String keyB64, long nowEpochSeconds) throws Exception {
        for (int i = -1; i <= 1; i++) {
            if (code.equals(generate(keyB64, nowEpochSeconds, i))) {
                return true;
            }
        }
        return false;
    }
}
