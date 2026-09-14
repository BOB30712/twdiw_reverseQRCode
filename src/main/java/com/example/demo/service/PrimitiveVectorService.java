/*
 * PrimitiveVectorService.java — 原語參考向量產生服務（M1: HMAC/TOTP、M2: DER/ECC）
 *
 * 目的：以 Web 端點觸發，產生 c99 測試 runner（test_runner）可讀的原語向量檔內容。
 *   M1：hmac.json / totp.json / totp_verify.json
 *   M2：der.json / ecc_encrypt.json / ecc_decrypt.json
 *
 * provenance：期望值一律委派正式模組零相依核心（HmacCore / TotpCore / EccCore），
 *   與線上系統及 ReferenceVectorGenerator 走同一段密碼運算，確保逐位元一致。
 *
 * 說明：本服務位於 main scope，無法依賴 test scope 的 ReferenceVectorGenerator，
 *   故自帶「向量物件組裝」邏輯；輸出 JSON 之 schema / 欄位順序與現有向量檔完全對齊。
 *
 * 識別字採英文，所有註解採繁體中文。
 */
package com.example.demo.service;

// 匯入 UTF-8 字元集常數
import java.nio.charset.StandardCharsets;
// 匯入 X25519 金鑰對與公鑰型別
import java.security.KeyPair;
import java.security.PublicKey;
// 匯入集合與 Base64 工具
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

// 標記為 Spring 服務元件
import org.springframework.stereotype.Service;

// 註冊為 Spring 服務，供 Controller 注入
@Service
public class PrimitiveVectorService {

    /* ECC 常數：nonce 長度（與 EccCore 一致） */
    private static final int NONCE_LENGTH = 12;
    /* X25519 DER 固定前綴長度：公鑰 X.509 前 12、私鑰 PKCS#8 前 16 */
    private static final int PUB_DER_PREFIX_LEN = 12;
    private static final int PRIV_DER_PREFIX_LEN = 16;

    /**
     * 產生 M1 向量檔（HMAC / TOTP / TOTP 驗證）。
     *
     * @return 以「檔名 → JSON 檔內容」對應的有序 Map（hmac.json / totp.json / totp_verify.json）
     * @throws Exception 密碼運算或編碼失敗時上拋，交由 Controller 統一轉換
     */
    public Map<String, String> buildM1Vectors() throws Exception {
        // 使用有序 Map 保留檔案順序
        Map<String, String> files = new LinkedHashMap<String, String>();

        // 準備兩把固定金鑰（32 位元組），以 Base64 表示（與 ReferenceVectorGenerator 相同）
        byte[] rawKey1 = new byte[32];
        byte[] rawKey2 = new byte[32];
        for (int i = 0; i < 32; i++) {
            rawKey1[i] = (byte) i;            // 0x00..0x1f
            rawKey2[i] = (byte) (0xA0 + i);   // 0xA0..0xBF
        }
        String key1 = Base64.getEncoder().encodeToString(rawKey1);
        String key2 = Base64.getEncoder().encodeToString(rawKey2);

        // ---------- HMAC 向量 ----------
        List<String> hmacObjs = new ArrayList<String>();
        // 測試資料集合（含空字串）
        String[] hmacData = {
            "Hello, World!",
            "",
            "The quick brown fox jumps over the lazy dog",
            "1234567890",
            "QR Code reverse validation payload"
        };
        // 各筆對應使用的金鑰
        String[] hmacKeys = { key1, key2, key1, key2, key1 };
        // 逐筆計算正向 HMAC
        for (int i = 0; i < hmacData.length; i++) {
            String data = hmacData[i];
            String keyB64 = hmacKeys[i];
            // 委派核心計算期望 HMAC（Base64）
            String expected = HmacCore.calculateB64(data, keyB64);
            String id = String.format("hmac-pos-%d", i + 1);
            hmacObjs.add(hmacObject(id, "positive", keyB64, utf8Hex(data), expected));
        }
        // 一筆負向：期望值刻意改壞，runner 應判定「不相符 → 通過」
        {
            String data = "negative sample";
            String expected = corrupt(HmacCore.calculateB64(data, key1));
            hmacObjs.add(hmacObject("hmac-neg-1", "negative", key1, utf8Hex(data), expected));
        }
        files.put("hmac.json", toJsonArray(hmacObjs));

        // ---------- TOTP 產碼向量 ----------
        List<String> totpObjs = new ArrayList<String>();
        // 多組固定時戳
        long[] epochs = { 0L, 1700000000L, 1234567890L, 1600000000L };
        int idx = 1;
        for (int e = 0; e < epochs.length; e++) {
            long epoch = epochs[e];
            // 掃描 -1 / 0 / +1 三個時窗
            for (int off = -1; off <= 1; off++) {
                // 委派核心產碼（時間以注入時戳傳入）
                String expected = TotpCore.generate(key1, epoch, off);
                String id = String.format("totp-pos-%d", idx++);
                totpObjs.add(totpObject(id, "positive", key1, epoch, off, expected));
            }
        }
        // 一筆負向：期望碼刻意改壞（翻轉第一位數字）
        {
            long epoch = 1700000000L;
            String wrong = TotpCore.generate(key1, epoch, 0);
            char[] arr = wrong.toCharArray();
            arr[0] = (arr[0] == '0') ? '1' : '0';
            totpObjs.add(totpObject("totp-neg-1", "negative", key1, epoch, 0, new String(arr)));
        }
        files.put("totp.json", toJsonArray(totpObjs));

        // ---------- TOTP 驗證向量 ----------
        List<String> verifyObjs = new ArrayList<String>();
        {
            long epoch = 1700000000L;
            // 當前窗口正確碼 → 有效
            String codeNow = TotpCore.generate(key1, epoch, 0);
            verifyObjs.add(totpVerifyObject("totpv-1", key1, epoch, codeNow, true));
            // 前一窗口的碼，於目前 epoch 因掃描 ±1 仍有效
            String codePrev = TotpCore.generate(key1, epoch, -1);
            verifyObjs.add(totpVerifyObject("totpv-2", key1, epoch, codePrev, true));
            // 後一窗口的碼 → 有效
            String codeNext = TotpCore.generate(key1, epoch, 1);
            verifyObjs.add(totpVerifyObject("totpv-3", key1, epoch, codeNext, true));
            // 明顯錯誤碼 "000000" → 通常無效（保險起見以實際窗口判斷）
            verifyObjs.add(totpVerifyObject("totpv-4", key1, epoch, "000000", isCode000000(key1, epoch)));
            // 兩窗口以外（offset +2）的碼 → 無效
            String codeFar = TotpCore.generate(key1, epoch, 2);
            verifyObjs.add(totpVerifyObject("totpv-5", key1, epoch, codeFar, false));
        }
        files.put("totp_verify.json", toJsonArray(verifyObjs));

        // 回傳三個檔案內容
        return files;
    }

    /**
     * 產生 M2 向量檔（DER / ECC 加密 / ECC 解密）。
     *
     * 金鑰對以 EccCore.generateKeyPair() 產生（每次隨機），但所有輸入值（裸鑰、ephemeral、nonce）
     * 皆嵌入向量內，故為自我一致且 C 端可逐位元重現比對。
     *
     * @return 以「檔名 → JSON 檔內容」對應的有序 Map（der.json / ecc_encrypt.json / ecc_decrypt.json）
     * @throws Exception 密碼運算或編碼失敗時上拋，交由 Controller 統一轉換
     */
    public Map<String, String> buildM2Vectors() throws Exception {
        // 使用有序 Map 保留檔案順序
        Map<String, String> files = new LinkedHashMap<String, String>();

        // 各類向量清單
        List<String> derObjs = new ArrayList<String>();
        List<String> encObjs = new ArrayList<String>();
        List<String> decObjs = new ArrayList<String>();

        // 測試明文集合（含空字串、含中文 UTF-8、較長字串）
        String[] messages = {
            "Hello ECC",
            "",
            "QR Code 反向驗證 payload 123",
            "The quick brown fox jumps over the lazy dog"
        };

        // 逐筆產生 ecc_encrypt（F4）與 ecc_decrypt（F5）正向向量
        for (int i = 0; i < messages.length; i++) {
            // 每組產生接收端與臨時金鑰對
            KeyPair recipient = EccCore.generateKeyPair();
            KeyPair ephemeral = EccCore.generateKeyPair();

            // 取出各金鑰的 DER 與裸位元組
            byte[] recipientPubDer = recipient.getPublic().getEncoded();
            byte[] recipientPrivDer = recipient.getPrivate().getEncoded();
            byte[] ephemeralPrivDer = ephemeral.getPrivate().getEncoded();
            byte[] recipientPubRaw = rawFromPubDer(recipientPubDer);
            byte[] recipientPrivRaw = rawFromPrivDer(recipientPrivDer);
            byte[] ephemeralPrivRaw = rawFromPrivDer(ephemeralPrivDer);

            // 固定 nonce（每組不同但確定），對應可注入亂數
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) {
                nonce[k] = (byte) (0x30 + i * NONCE_LENGTH + k);
            }

            // 明文 UTF-8 位元組
            byte[] plaintext = messages[i].getBytes(StandardCharsets.UTF_8);

            // 委派核心以注入亂數加密，得逐位元封包
            byte[] packet = EccCore.encryptPacket(plaintext, recipient.getPublic(), ephemeral, nonce);
            String packetB64 = Base64.getEncoder().encodeToString(packet);

            // ecc_encrypt 向量（輸入裸金鑰 / nonce / 明文 → 期望封包）
            encObjs.add(eccEncryptObject(
                String.format("ecc-enc-%d", i + 1), "positive",
                toHex(recipientPubRaw), toHex(ephemeralPrivRaw),
                toHex(nonce), toHex(plaintext), packetB64));

            // ecc_decrypt 向量（輸入接收端裸私鑰 + 封包 → 期望明文）
            decObjs.add(eccDecryptObject(
                String.format("ecc-dec-%d", i + 1), "positive",
                toHex(recipientPrivRaw), packetB64, toHex(plaintext)));
        }

        // ecc_decrypt 負向：竄改合法封包最後一位元組（tag 區）→ 應解密失敗
        {
            KeyPair recipient = EccCore.generateKeyPair();
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] recipientPrivRaw = rawFromPrivDer(recipient.getPrivate().getEncoded());
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0xF0 + k); }
            byte[] plaintext = "tamper target".getBytes(StandardCharsets.UTF_8);
            byte[] packet = EccCore.encryptPacket(plaintext, recipient.getPublic(), ephemeral, nonce);
            // 翻轉最後一位元組
            byte[] bad = packet.clone();
            bad[bad.length - 1] = (byte) (bad[bad.length - 1] ^ 0x01);
            decObjs.add(eccDecryptObject(
                "ecc-dec-neg-1", "negative",
                toHex(recipientPrivRaw), Base64.getEncoder().encodeToString(bad), ""));
        }

        // DER 向量：以一組金鑰對匯出公鑰 / 私鑰的 raw ↔ DER 正向樣本，再加一筆負向
        {
            KeyPair kp = EccCore.generateKeyPair();
            byte[] pubDer = kp.getPublic().getEncoded();
            byte[] privDer = kp.getPrivate().getEncoded();
            byte[] pubRaw = rawFromPubDer(pubDer);
            byte[] privRaw = rawFromPrivDer(privDer);
            derObjs.add(derObject("der-pub-1", "positive", "public", toHex(pubRaw), toHex(pubDer)));
            derObjs.add(derObject("der-priv-1", "positive", "private", toHex(privRaw), toHex(privDer)));

            // DER 負向：破壞公鑰 DER 前綴首位元組 → C 應判定不相符
            byte[] badPubDer = pubDer.clone();
            badPubDer[0] = (byte) (badPubDer[0] ^ 0x01);
            derObjs.add(derObject("der-neg-1", "negative", "public", toHex(pubRaw), toHex(badPubDer)));
        }

        // 依現有檔名順序放入
        files.put("der.json", toJsonArray(derObjs));
        files.put("ecc_encrypt.json", toJsonArray(encObjs));
        files.put("ecc_decrypt.json", toJsonArray(decObjs));

        // 回傳三個檔案內容
        return files;
    }

    /* ================= 以下為向量物件組裝與工具方法（schema 對齊現有向量檔） ================= */

    /* 將物件字串清單組為 JSON 陣列字串（格式與 ReferenceVectorGenerator.writeJsonArray 相同） */
    private String toJsonArray(List<String> objs) {
        StringBuilder sb = new StringBuilder();
        sb.append("[\n");
        for (int i = 0; i < objs.size(); i++) {
            sb.append(objs.get(i));
            if (i < objs.size() - 1) {
                sb.append(",");
            }
            sb.append("\n");
        }
        sb.append("]\n");
        return sb.toString();
    }

    /* 將位元組陣列轉為小寫 16 進位字串 */
    private String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        return sb.toString();
    }

    /* 將字串的 UTF-8 位元組轉 16 進位 */
    private String utf8Hex(String s) {
        return toHex(s.getBytes(StandardCharsets.UTF_8));
    }

    /* 把 expected 字串刻意改一個字元，用於製作 negative 向量 */
    private String corrupt(String s) {
        char[] arr = s.toCharArray();
        // 找第一個非填充字元翻轉為不同字元
        for (int i = 0; i < arr.length; i++) {
            char c = arr[i];
            if (c != '=') {
                arr[i] = (c == 'A') ? 'B' : 'A';
                break;
            }
        }
        return new String(arr);
    }

    /* 由 X.509 公鑰 DER 取出裸 32 位元組（跳過 12 位元組前綴） */
    private byte[] rawFromPubDer(byte[] der) {
        return Arrays.copyOfRange(der, PUB_DER_PREFIX_LEN, der.length);
    }

    /* 由 PKCS#8 私鑰 DER 取出裸 32 位元組（跳過 16 位元組前綴） */
    private byte[] rawFromPrivDer(byte[] der) {
        return Arrays.copyOfRange(der, PRIV_DER_PREFIX_LEN, der.length);
    }

    /* 判斷 "000000" 是否恰為某窗口的合法碼（極少數情況），避免向量假設錯誤 */
    private boolean isCode000000(String keyB64, long epoch) throws Exception {
        for (int off = -1; off <= 1; off++) {
            if (TotpCore.generate(keyB64, epoch, off).equals("000000")) {
                return true;
            }
        }
        return false;
    }

    /* 組出 HMAC 向量 JSON 物件字串 */
    private String hmacObject(String id, String type, String keyB64,
                              String dataHex, String expectedB64) {
        // 依正／負向給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc = type.equals("negative")
            ? "HMAC-SHA256 負向向量:expected_b64 為刻意錯誤值,計算結果須「不」相符才算通過"
            : "HMAC-SHA256 正向向量:算出的 MAC 須等於 expected_b64。欄位 key_b64=Base64 金鑰、data_hex=待簽資料(hex)、expected_b64=期望 Base64 HMAC";
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"hmac\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"key_b64\": \"").append(keyB64).append("\",\n");
        sb.append("    \"data_hex\": \"").append(dataHex).append("\",\n");
        sb.append("    \"expected_b64\": \"").append(expectedB64).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 組出 TOTP 向量 JSON 物件字串 */
    private String totpObject(String id, String type, String keyB64,
                              long epoch, int offset, String expected) {
        // 依正／負向給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc = type.equals("negative")
            ? "TOTP 產碼負向向量:expected 為刻意錯誤碼,產碼結果須「不」相符才算通過"
            : "TOTP 產碼正向向量:算出的碼須等於 expected。欄位 key_b64=Base64 金鑰、epoch_seconds=注入的當前時間(秒)、offset=時窗偏移(-1/0/+1)、expected=期望 6 位數字碼";
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"totp\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"key_b64\": \"").append(keyB64).append("\",\n");
        sb.append("    \"epoch_seconds\": ").append(epoch).append(",\n");
        sb.append("    \"offset\": ").append(offset).append(",\n");
        sb.append("    \"expected\": \"").append(expected).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 組出 TOTP 驗證向量 JSON 物件字串 */
    private String totpVerifyObject(String id, String keyB64, long epoch,
                                    String code, boolean expectedValid) {
        // 依期望結果給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc = expectedValid
            ? "TOTP 驗碼向量:驗證結果須等於 expected_valid。欄位 key_b64=Base64 金鑰、epoch_seconds=注入時間、code=待驗證 6 位數字碼、expected_valid=期望驗證結果(含±1 時窗容錯)"
            : "TOTP 驗碼向量:此為無效碼,expected_valid=false 表示驗證應失敗。欄位 code=待驗證 6 位數字碼、epoch_seconds=注入時間";
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"totp_verify\",\n");
        sb.append("    \"key_b64\": \"").append(keyB64).append("\",\n");
        sb.append("    \"epoch_seconds\": ").append(epoch).append(",\n");
        sb.append("    \"code\": \"").append(code).append("\",\n");
        sb.append("    \"expected_valid\": ").append(expectedValid).append("\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 組出 DER 向量 JSON 物件字串 */
    private String derObject(String id, String type, String keyType,
                             String rawHex, String derHex) {
        // 依正／負向與金鑰類型給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc;
        if (type.equals("negative")) {
            desc = "X25519 DER 轉換負向向量:der_hex 首位元組遭竄改,轉換結果須「不」一致才算通過";
        } else if (keyType.equals("private")) {
            desc = "X25519 DER 轉換正向向量(私鑰):raw↔DER 雙向轉換須一致。欄位 key_type=private、raw_hex=32 位元組裸金鑰、der_hex=PKCS#8 DER 編碼";
        } else {
            desc = "X25519 DER 轉換正向向量(公鑰):raw↔DER 雙向轉換須一致。欄位 key_type=public、raw_hex=32 位元組裸金鑰、der_hex=X.509 DER 編碼";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"der\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"key_type\": \"").append(keyType).append("\",\n");
        sb.append("    \"raw_hex\": \"").append(rawHex).append("\",\n");
        sb.append("    \"der_hex\": \"").append(derHex).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 組出 ECC 加密向量 JSON 物件字串 */
    private String eccEncryptObject(String id, String type,
                                    String recipientPubHex, String ephemeralPrivHex,
                                    String nonceHex, String plaintextHex,
                                    String expectedB64) {
        // 依正／負向給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc = type.equals("negative")
            ? "ECC 加密負向向量:expected_b64 為刻意錯誤值,產出封包須「不」相符才算通過"
            : "ECC 加密向量:以注入的固定亂數加密,產出封包須逐位元等於 expected_b64。欄位 recipient_pub_hex=收件者公鑰、ephemeral_priv_hex=注入臨時私鑰、nonce_hex=注入 nonce、plaintext_hex=明文、expected_b64=期望 Base64 封包";
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"ecc_encrypt\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"recipient_pub_hex\": \"").append(recipientPubHex).append("\",\n");
        sb.append("    \"ephemeral_priv_hex\": \"").append(ephemeralPrivHex).append("\",\n");
        sb.append("    \"nonce_hex\": \"").append(nonceHex).append("\",\n");
        sb.append("    \"plaintext_hex\": \"").append(plaintextHex).append("\",\n");
        sb.append("    \"expected_b64\": \"").append(expectedB64).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 組出 ECC 解密向量 JSON 物件字串 */
    private String eccDecryptObject(String id, String type, String privHex,
                                    String packetB64, String expectedHex) {
        // 依正／負向給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc = type.equals("negative")
            ? "ECC 解密負向向量:packet_b64 已遭竄改,解密須失敗(標籤驗證不過)才算通過"
            : "ECC 解密正向向量:解密須成功且明文等於 expected_hex。欄位 priv_hex=收件者裸私鑰、packet_b64=Base64 密文封包、expected_hex=期望解出的明文(hex)";
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"ecc_decrypt\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"priv_hex\": \"").append(privHex).append("\",\n");
        sb.append("    \"packet_b64\": \"").append(packetB64).append("\",\n");
        sb.append("    \"expected_hex\": \"").append(expectedHex).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }
}
