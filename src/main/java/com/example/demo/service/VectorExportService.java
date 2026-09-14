package com.example.demo.service;

// 引入 Spring 框架相關類別
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

// 引入 JSON 處理相關類別
import com.fasterxml.jackson.databind.ObjectMapper;

// 引入日誌相關類別
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

// 引入 Java 標準庫相關類別
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 符合性測試向量匯出服務
 *
 * 本服務負責把「首頁當下表單那組金鑰與欄位」組裝成一筆符合 c99 測試 runner
 * qr_verify 規格的「正向（positive）」向量物件。與線上驗證流程走同一段程式碼
 * （TotpCore / HMACService / ECCService），因此產出向量具備最高 provenance：
 * 由正在運行的部署系統親手產生，而非另一份手工複刻。
 *
 * 與 {@code /api/pickup-person/generate} 的差異在於本服務額外補齊三樣離線重現
 * 所需資訊：釘死的 now_epoch、逐位元組明文（expected_plaintext_hex）、裝置裸鑰
 * （device_priv/pub 的 hex 與 Base64 雙形式）。
 *
 * 註：負向（刻意錯誤）向量仍由 ReferenceVectorGenerator 產生，本服務只產單筆正向向量。
 *
 * 識別字採英文，所有註解採繁體中文。
 */
@Service
public class VectorExportService {

    // 設定日誌記錄器
    private static final Logger logger = LoggerFactory.getLogger(VectorExportService.class);

    // X25519 裸金鑰長度（位元組）
    private static final int RAW_KEY_LEN = 32;
    // 動態欄位值長度上限（與 /generate 一致，防止過長）
    private static final int MAX_FIELD_VALUE_LEN = 500;

    // JSON 處理器（與 PickupPersonController 相同，確保明文位元組一致）
    private final ObjectMapper objectMapper = new ObjectMapper();

    // 加解密服務（共用，非跨頁面專用 Service）
    private final ECCService eccService;
    // HMAC 服務（共用，非跨頁面專用 Service）
    private final HMACService hmacService;

    /**
     * 建構子（採建構子注入，避免欄位注入）
     *
     * @param eccService 加解密服務
     * @param hmacService HMAC 服務
     */
    @Autowired
    public VectorExportService(ECCService eccService, HMACService hmacService) {
        // 保存加解密服務參考
        this.eccService = eccService;
        // 保存 HMAC 服務參考
        this.hmacService = hmacService;
    }

    /**
     * 由當下表單資料組出一筆 qr_verify 正向向量
     *
     * @param request 前端請求（含金鑰、動態欄位、資料類型、金鑰代碼與裝置私鑰）
     * @return 完整的 qr_verify 向量物件（欄位順序以 LinkedHashMap 保留）
     * @throws IllegalArgumentException 當輸入驗證失敗時拋出（由 Controller 轉 400）
     * @throws Exception 當加密 / HMAC / TOTP 等運算發生錯誤時拋出
     */
    public Map<String, Object> buildVector(Map<String, Object> request) throws Exception {
        // 解析並驗證輸入，取得正規化後的輸入物件
        VectorInput input = parseAndValidate(request);
        // 進行加密 / HMAC / TOTP 等運算，將所有中間結果收攏到 computed 物件
        VectorComputed computed = compute(input);
        // 依 input 與 computed 組裝並回傳完整向量
        return assembleVector(input, computed);
    }

    /**
     * 執行加密 / HMAC / TOTP 等運算，收攏所有中間結果
     *
     * @param input 正規化輸入
     * @return 收攏中間結果的 computed 物件
     * @throws Exception 當加密 / HMAC / TOTP 等運算發生錯誤時拋出
     */
    private VectorComputed compute(VectorInput input) throws Exception {
        // 捕捉一次當前時戳（秒），同時用於產碼與回吐，誠實反映「當時」
        long nowEpoch = System.currentTimeMillis() / 1000L;
        // 以釘死時戳於「當前窗（offset 0）」產生 TOTP 碼，使向量可離線重現
        String totp = TotpCore.generate(input.getTotpKey(), nowEpoch, 0);
        // 比照 /generate 組出明文 JSON（位元組需與加密 / HMAC 的輸入完全一致）
        String plainDataJson = buildPlainDataJson(input.getDynamicFields(), totp);
        // h = Base64(HMAC-SHA256(明文, hmacKey))
        String h = hmacService.calculateHMAC(plainDataJson, input.getHmacKey());
        // d = Base64(ECC 封包)，臨時金鑰與 nonce 由服務隨機產生（同線上流程）
        String d = eccService.encrypt(plainDataJson, input.getRsaPublicKey());
        // 組出外層 QR 內容字串 {t,d,h,k}
        String qrJson = buildQrJson(input.getDataType(), d, h, input.getKeyCode());
        // 由 DER 私鑰取出裸 32 位元組
        byte[] privRaw = rawFromDer(input.getRsaPrivateKey());
        // 由 DER 公鑰取出裸 32 位元組
        byte[] pubRaw = rawFromDer(input.getRsaPublicKey());
        // 收攏所有中間結果並回傳
        return new VectorComputed(nowEpoch, totp, plainDataJson, h, qrJson, privRaw, pubRaw);
    }

    /**
     * 解析並驗證前端請求（沿用 /generate 的欄位規則，另加裝置私鑰檢查）
     *
     * @param request 前端請求
     * @return 正規化後的輸入物件
     * @throws IllegalArgumentException 當任一必要參數缺漏或格式錯誤時拋出
     */
    @SuppressWarnings("unchecked")
    private VectorInput parseAndValidate(Map<String, Object> request) {
        // 取出金鑰與其他參數
        String totpKey = (String) request.get("totpKey");
        String hmacKey = (String) request.get("hmacKey");
        String rsaPublicKey = (String) request.get("rsaPublicKey");
        String rsaPrivateKey = (String) request.get("rsaPrivateKey");
        String keyCode = (String) request.get("keyCode");
        String dataType = (String) request.get("dataType");
        // 取出動態欄位資料
        Map<String, String> dynamicFields = (Map<String, String>) request.get("dynamicFields");

        // 驗證加密所需金鑰是否齊全
        if (totpKey == null || hmacKey == null || rsaPublicKey == null) {
            throw new IllegalArgumentException("缺少必要的金鑰參數");
        }
        // 驗證裝置私鑰是否提供（向量必含 device_priv，故此端點額外要求）
        if (rsaPrivateKey == null || rsaPrivateKey.trim().isEmpty()) {
            throw new IllegalArgumentException("缺少裝置私鑰參數（rsaPrivateKey）");
        }
        // 驗證動態欄位是否存在
        if (dynamicFields == null || dynamicFields.isEmpty()) {
            throw new IllegalArgumentException("請至少提供一個欄位");
        }
        // 正規化並驗證資料類型 t 值
        dataType = normalizeDataType(dataType);
        // 逐一驗證動態欄位的鍵與值
        validateDynamicFields(dynamicFields);
        // 若未提供金鑰代碼則使用預設值
        if (keyCode == null || keyCode.trim().isEmpty()) {
            keyCode = "default";
        }
        // 建立並回傳正規化輸入物件
        return new VectorInput(totpKey, hmacKey, rsaPublicKey, rsaPrivateKey, keyCode, dataType, dynamicFields);
    }

    /**
     * 正規化並驗證資料類型（t）值
     *
     * @param dataType 原始資料類型字串（可為 null）
     * @return 正規化後的資料類型（預設為 SS）
     * @throws IllegalArgumentException 當格式不符時拋出
     */
    private String normalizeDataType(String dataType) {
        // 未提供時使用預設值 SS
        if (dataType == null || dataType.trim().isEmpty()) {
            return "SS";
        }
        // 去除前後空白
        String trimmed = dataType.trim();
        // 檢查格式：英數字、底線、連字號，長度 1-32
        if (!trimmed.matches("^[A-Za-z0-9_-]{1,32}$")) {
            throw new IllegalArgumentException("資料類型 (t) 只允許英數字、底線、連字號，長度 1-32 字元");
        }
        // 回傳合法的資料類型
        return trimmed;
    }

    /**
     * 逐一驗證動態欄位的鍵格式與值長度（與 /generate 規則一致）
     *
     * @param dynamicFields 動態欄位
     * @throws IllegalArgumentException 當任一鍵值不合法時拋出
     */
    private void validateDynamicFields(Map<String, String> dynamicFields) {
        // 走訪每一個欄位鍵
        for (String key : dynamicFields.keySet()) {
            // 檢查鍵是否為空
            if (key == null || key.trim().isEmpty()) {
                throw new IllegalArgumentException("欄位名稱不可為空");
            }
            // 檢查鍵格式（只允許英文字母、數字和底線）
            if (!key.matches("^[a-zA-Z0-9_]+$")) {
                throw new IllegalArgumentException("欄位名稱「" + key + "」格式錯誤，只允許英文字母、數字和底線");
            }
            // 取出對應的值
            String value = dynamicFields.get(key);
            // 檢查值是否為空
            if (value == null || value.trim().isEmpty()) {
                throw new IllegalArgumentException("欄位「" + key + "」的值不可為空");
            }
            // 檢查值長度（防止過長）
            if (value.length() > MAX_FIELD_VALUE_LEN) {
                throw new IllegalArgumentException("欄位「" + key + "」的值過長（最多 " + MAX_FIELD_VALUE_LEN + " 字元）");
            }
        }
    }

    /**
     * 比照 /generate 組出明文 JSON 字串（HashMap + 補 totp + ObjectMapper）
     *
     * @param dynamicFields 動態欄位
     * @param totp 已產生的 TOTP 碼
     * @return 明文 JSON 字串（其 UTF-8 位元組即加密 / HMAC 的輸入）
     * @throws Exception 當 JSON 序列化失敗時拋出
     */
    private String buildPlainDataJson(Map<String, String> dynamicFields, String totp) throws Exception {
        // 複製動態欄位（與 PickupPersonController 相同，確保序列化位元組一致）
        Map<String, String> plainData = new HashMap<>(dynamicFields);
        // 補上 totp 欄位
        plainData.put("totp", totp);
        // 序列化為 JSON 字串並回傳
        return objectMapper.writeValueAsString(plainData);
    }

    /**
     * 組出外層 QR 內容字串 {t,d,h,k}（格式與 ReferenceVectorGenerator 一致）
     *
     * @param t 資料類型
     * @param d Base64 封包
     * @param h Base64 HMAC
     * @param k 金鑰代碼
     * @return QR 內容 JSON 字串
     */
    private String buildQrJson(String t, String d, String h, String k) {
        // 以固定格式拼出 QR 內容字串（值均為受控字串，無需額外跳脫）
        return "{\"t\": \"" + t + "\", \"d\": \"" + d + "\", \"h\": \"" + h + "\", \"k\": \"" + k + "\"}";
    }

    /**
     * 由 Base64 DER 金鑰取出裸 32 位元組（取末端 32 位元組，跳過固定前綴）
     *
     * @param derBase64 Base64 編碼的 DER 金鑰（X.509 公鑰或 PKCS#8 私鑰）
     * @return 裸 32 位元組金鑰
     * @throws IllegalArgumentException 當 DER 長度不足以取出裸鑰時拋出
     */
    private byte[] rawFromDer(String derBase64) {
        // 解碼 Base64 取得 DER 位元組
        byte[] der = Base64.getDecoder().decode(derBase64);
        // 長度不足以容納裸鑰時視為異常輸入
        if (der.length < RAW_KEY_LEN) {
            throw new IllegalArgumentException("金鑰 DER 長度異常，無法取出裸 32 位元組");
        }
        // 取末端 32 位元組（X25519 X.509 前綴 12、PKCS#8 前綴 16，末端皆為裸鑰）
        return Arrays.copyOfRange(der, der.length - RAW_KEY_LEN, der.length);
    }

    /**
     * 組裝完整向量物件（欄位順序比照 ReferenceVectorGenerator）
     *
     * @param input 正規化輸入
     * @param computed 收攏中間結果的 computed 物件
     * @return 完整向量物件
     */
    private Map<String, Object> assembleVector(VectorInput input, VectorComputed computed) {
        // 使用 LinkedHashMap 保留欄位插入順序
        Map<String, Object> vector = new LinkedHashMap<>();
        // 人閱讀用說明欄位（runner 會忽略）
        vector.put("_desc", buildDesc());
        // 向量識別碼，以時戳保證唯一
        vector.put("id", "qr-live-" + computed.getNowEpoch());
        // 演算法標記
        vector.put("algorithm", "qr_verify");
        // 向量類型（本服務只產正向）
        vector.put("type", "positive");
        // 預期通過原因
        vector.put("expect_reason", "ok");
        // 填入裝置金鑰與 totp/hmac 金鑰的雙形式欄位
        putKeys(vector, input, computed);
        // 釘死時戳（以數值形式輸出）
        vector.put("now_epoch", Long.valueOf(computed.getNowEpoch()));
        // 填入 QR 內容與各項預期值
        putPayload(vector, computed);
        // 回傳組裝結果
        return vector;
    }

    /**
     * 填入裝置金鑰與 totp/hmac 金鑰的 hex / Base64 雙形式欄位
     *
     * @param vector 向量累加容器
     * @param input 正規化輸入（提供 totp/hmac 金鑰）
     * @param computed 收攏中間結果（提供裝置裸鑰）
     */
    private void putKeys(Map<String, Object> vector, VectorInput input, VectorComputed computed) {
        // 裝置私鑰（hex / Base64）
        vector.put("device_priv_hex", toHex(computed.getPrivRaw()));
        vector.put("device_priv_b64", Base64.getEncoder().encodeToString(computed.getPrivRaw()));
        // TOTP 金鑰（Base64 / hex）
        vector.put("totp_key_b64", input.getTotpKey());
        vector.put("totp_key_hex", b64ToHex(input.getTotpKey()));
        // HMAC 金鑰（Base64 / hex）
        vector.put("hmac_key_b64", input.getHmacKey());
        vector.put("hmac_key_hex", b64ToHex(input.getHmacKey()));
        // 裝置公鑰（hex / Base64）
        vector.put("device_pub_hex", toHex(computed.getPubRaw()));
        vector.put("device_pub_b64", Base64.getEncoder().encodeToString(computed.getPubRaw()));
    }

    /**
     * 填入 QR 內容與各項預期值欄位
     *
     * @param vector 向量累加容器
     * @param computed 收攏中間結果（提供 QR 內容與各預期值）
     */
    private void putPayload(Map<String, Object> vector, VectorComputed computed) {
        // 外層 QR 內容字串
        vector.put("qr_json", computed.getQrJson());
        // 逐位元組明文（供 C 端解密後比對）
        vector.put("expected_plaintext_hex",
                toHex(computed.getPlainDataJson().getBytes(StandardCharsets.UTF_8)));
        // 預期 HMAC（等同 h）
        vector.put("expected_hmac_b64", computed.getH());
        // 預期內層 TOTP 碼
        vector.put("expected_totp", computed.getTotp());
    }

    /**
     * 產生人閱讀用的向量說明字串
     *
     * @return 說明字串
     */
    private String buildDesc() {
        // 說明本向量的來源與用途
        return "端到端符合性正向向量（由部署系統現場產生）:以裝置私鑰(hex/b64 雙形式)+ "
             + "totpKey/hmacKey(b64/hex 雙形式)在釘死時戳 now_epoch 下驗證 qr_json,須通過。"
             + "expected_plaintext_hex 為逐位元組明文(欄位順序依 HashMap 序列化,故與 "
             + "ReferenceVectorGenerator 的 totp-first 明文不同,兩者互不依賴),expected_hmac_b64 等同 h,"
             + "expected_totp 為預期內層碼。此為單筆 positive,負向向量仍由 ReferenceVectorGenerator 產生。";
    }

    /**
     * 將位元組陣列轉為小寫 16 進位字串
     *
     * @param data 位元組陣列
     * @return 小寫 16 進位字串
     */
    private String toHex(byte[] data) {
        // 逐位元組格式化為兩位 16 進位
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        // 回傳組合結果
        return sb.toString();
    }

    /**
     * 將 Base64 字串解碼後轉 16 進位（供輸出金鑰的 hex 形式）
     *
     * @param b64 Base64 字串
     * @return 對應的小寫 16 進位字串
     */
    private String b64ToHex(String b64) {
        // 先解碼 Base64 再轉 hex
        return toHex(Base64.getDecoder().decode(b64));
    }

    /**
     * 正規化後的向量輸入（不可變資料持有物件）
     *
     * 採手動建構子與 Getter（不使用 Lombok）。
     */
    private static final class VectorInput {
        // Base64 的 TOTP 金鑰
        private final String totpKey;
        // Base64 的 HMAC 金鑰
        private final String hmacKey;
        // Base64 DER 的裝置公鑰
        private final String rsaPublicKey;
        // Base64 DER 的裝置私鑰
        private final String rsaPrivateKey;
        // 金鑰代碼
        private final String keyCode;
        // 資料類型（t）
        private final String dataType;
        // 動態欄位
        private final Map<String, String> dynamicFields;

        /**
         * 建構子
         *
         * @param totpKey Base64 的 TOTP 金鑰
         * @param hmacKey Base64 的 HMAC 金鑰
         * @param rsaPublicKey Base64 DER 的裝置公鑰
         * @param rsaPrivateKey Base64 DER 的裝置私鑰
         * @param keyCode 金鑰代碼
         * @param dataType 資料類型
         * @param dynamicFields 動態欄位
         */
        VectorInput(String totpKey, String hmacKey, String rsaPublicKey, String rsaPrivateKey,
                    String keyCode, String dataType, Map<String, String> dynamicFields) {
            // 保存各輸入欄位
            this.totpKey = totpKey;
            this.hmacKey = hmacKey;
            this.rsaPublicKey = rsaPublicKey;
            this.rsaPrivateKey = rsaPrivateKey;
            this.keyCode = keyCode;
            this.dataType = dataType;
            this.dynamicFields = dynamicFields;
        }

        /** @return Base64 的 TOTP 金鑰 */
        String getTotpKey() {
            return totpKey;
        }

        /** @return Base64 的 HMAC 金鑰 */
        String getHmacKey() {
            return hmacKey;
        }

        /** @return Base64 DER 的裝置公鑰 */
        String getRsaPublicKey() {
            return rsaPublicKey;
        }

        /** @return Base64 DER 的裝置私鑰 */
        String getRsaPrivateKey() {
            return rsaPrivateKey;
        }

        /** @return 金鑰代碼 */
        String getKeyCode() {
            return keyCode;
        }

        /** @return 資料類型（t） */
        String getDataType() {
            return dataType;
        }

        /** @return 動態欄位 */
        Map<String, String> getDynamicFields() {
            return dynamicFields;
        }
    }

    /**
     * 收攏加密 / HMAC / TOTP 等運算中間結果（不可變資料持有物件）
     *
     * 採手動建構子與 Getter（不使用 Lombok）。
     */
    private static final class VectorComputed {
        // 釘死的時戳（秒）
        private final long nowEpoch;
        // 預期 TOTP 碼
        private final String totp;
        // 明文 JSON 字串
        private final String plainDataJson;
        // 預期 HMAC（Base64）
        private final String h;
        // QR 內容字串 {t,d,h,k}
        private final String qrJson;
        // 裝置裸私鑰
        private final byte[] privRaw;
        // 裝置裸公鑰
        private final byte[] pubRaw;

        /**
         * 建構子
         *
         * @param nowEpoch 釘死的時戳（秒）
         * @param totp 預期 TOTP 碼
         * @param plainDataJson 明文 JSON 字串
         * @param h 預期 HMAC（Base64）
         * @param qrJson QR 內容字串
         * @param privRaw 裝置裸私鑰
         * @param pubRaw 裝置裸公鑰
         */
        VectorComputed(long nowEpoch, String totp, String plainDataJson, String h,
                       String qrJson, byte[] privRaw, byte[] pubRaw) {
            // 保存各中間結果
            this.nowEpoch = nowEpoch;
            this.totp = totp;
            this.plainDataJson = plainDataJson;
            this.h = h;
            this.qrJson = qrJson;
            this.privRaw = privRaw;
            this.pubRaw = pubRaw;
        }

        /** @return 釘死的時戳（秒） */
        long getNowEpoch() {
            return nowEpoch;
        }

        /** @return 預期 TOTP 碼 */
        String getTotp() {
            return totp;
        }

        /** @return 明文 JSON 字串 */
        String getPlainDataJson() {
            return plainDataJson;
        }

        /** @return 預期 HMAC（Base64） */
        String getH() {
            return h;
        }

        /** @return QR 內容字串 */
        String getQrJson() {
            return qrJson;
        }

        /** @return 裝置裸私鑰 */
        byte[] getPrivRaw() {
            return privRaw;
        }

        /** @return 裝置裸公鑰 */
        byte[] getPubRaw() {
            return pubRaw;
        }
    }
}
