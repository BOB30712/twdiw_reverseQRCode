/*
 * ReferenceVectorGenerator.java — 參考測試向量產生器（HMAC / TOTP / ECC / DER）
 *
 * 以真實 JDK 加密實作（javax.crypto）產生與 Java 服務逐位元一致的期望值，
 * 匯出成 c99 測試 runner 可讀的 JSON 向量檔。
 *
 * 本檔案的計算流程「直接委派」正式模組抽出的零相依核心（不再手工複刻）：
 *   com.example.demo.service.HmacCore.calculateB64  ← 與 HMACService 共用
 *   com.example.demo.service.TotpCore.generate      ← 與 TOTPService 共用（時間以參數注入）
 *   com.example.demo.service.EccCore.encryptPacket  ← 與 ECCService 共用（臨時金鑰 / nonce 以參數注入）
 * 因此「線上系統（正式服務）」與「符合性測試向量」保證走同一段程式碼（provenance 保證）。
 *
 * ECC 部分（階段 C5）：
 *   - ECC 加密含隨機性（ephemeral 私鑰、nonce），故以「注入固定值」呼叫 EccCore.encryptPacket，
 *     輸出逐位元可比對的封包，同時支撐 F4（C 加密 == Java 封包）與 F5（C 解密 Java 封包）。
 *   - DER 向量以 JDK 實際輸出的 X.509 / PKCS#8 位元組為準，供 C 的固定前綴逐位元對答案。
 *
 * 位置：本產生器是「驗證端正式模組」的一部分,住在 Java 專案 src/test/java 內,
 *       直接委派 com.example.demo.service 的零相依核心,產出符合性測試向量 JSON。
 *
 * 用法（於 repo 根目錄）：
 *   mvn -q test-compile
 *   java -cp target/classes:target/test-classes com.example.demo.tools.ReferenceVectorGenerator [輸出目錄]
 *   （Windows 的 classpath 分隔符為 ; ）
 * 若未指定輸出目錄，預設為 "c99/test/vectors"。
 *
 * 識別字採英文，所有註解採繁體中文。
 */
package com.example.demo.tools;

import java.nio.charset.StandardCharsets;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

// 委派正式模組抽出的零相依核心（provenance：向量與線上系統走同一段程式碼）
import com.example.demo.service.EccCore;
import com.example.demo.service.TotpCore;
import com.example.demo.service.HmacCore;

public class ReferenceVectorGenerator {

    /* TOTP 常數，與 TOTPService 一致 */
    private static final int TOTP_PERIOD = 60;   // 週期 60 秒
    private static final int TIME_OFFSET = 30;   // 位移 30 秒

    /* ECC 常數，與 ECCService 一致 */
    private static final String KEY_AGREEMENT_ALGO = "X25519";
    private static final String SYMMETRIC_ALGO = "ChaCha20-Poly1305";
    private static final String KDF_ALGO = "SHA-256";
    private static final int SYMMETRIC_KEY_SIZE = 32;   // 256 bits
    private static final int NONCE_LENGTH = 12;

    /* X25519 DER 固定前綴長度：公鑰 X.509 前 12、私鑰 PKCS#8 前 16 */
    private static final int PUB_DER_PREFIX_LEN = 12;
    private static final int PRIV_DER_PREFIX_LEN = 16;

    /*
     * 計算 Base64 格式 HMAC-SHA256（複製自 HMACService.calculateHMAC）
     */
    private static String calculateHMAC(String data, String keyB64) throws Exception {
        // 委派正式模組核心（等同 HMACService.calculateHMAC）
        return HmacCore.calculateB64(data, keyB64);
    }

    /*
     * 產生 TOTP 碼（複製自 TOTPService.generateTOTP，時間改為注入）
     */
    private static String generateTOTP(String keyB64, long epochSeconds, int timeOffset) throws Exception {
        // 委派正式模組核心,時間以注入的固定時戳傳入（等同 TOTPService.generateTOTP）
        return TotpCore.generate(keyB64, epochSeconds, timeOffset);
    }

    /* 將位元組陣列轉為小寫 16 進位字串 */
    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            sb.append(String.format("%02x", data[i] & 0xff));
        }
        return sb.toString();
    }

    /* 將 Base64 字串解碼後轉 16 進位（供輸出金鑰的 hex 形式） */
    private static String b64ToHex(String b64) {
        return toHex(Base64.getDecoder().decode(b64));
    }

    /* 將字串的 UTF-8 位元組轉 16 進位 */
    private static String utf8Hex(String s) {
        return toHex(s.getBytes(StandardCharsets.UTF_8));
    }

    /* 把 expected 字串刻意改一個字元，用於製作 negative 向量 */
    private static String corrupt(String s) {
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

    public static void main(String[] args) throws Exception {
        // 輸出目錄
        String outDir = (args.length >= 1) ? args[0] : "c99/test/vectors";

        // 準備兩把固定金鑰（32 位元組），以 Base64 表示
        byte[] rawKey1 = new byte[32];
        byte[] rawKey2 = new byte[32];
        for (int i = 0; i < 32; i++) {
            rawKey1[i] = (byte) i;            // 0x00..0x1f
            rawKey2[i] = (byte) (0xA0 + i);   // 0xA0..0xBF
        }
        String key1 = Base64.getEncoder().encodeToString(rawKey1);
        String key2 = Base64.getEncoder().encodeToString(rawKey2);

        // ---------- 產生 HMAC 向量 ----------
        List<String> hmacObjs = new ArrayList<String>();
        String[] hmacData = {
            "Hello, World!",
            "",
            "The quick brown fox jumps over the lazy dog",
            "1234567890",
            "QR Code reverse validation payload"
        };
        String[] hmacKeys = { key1, key2, key1, key2, key1 };
        for (int i = 0; i < hmacData.length; i++) {
            String data = hmacData[i];
            String keyB64 = hmacKeys[i];
            String expected = calculateHMAC(data, keyB64);
            String id = String.format("hmac-pos-%d", i + 1);
            hmacObjs.add(hmacObject(id, "positive", keyB64, utf8Hex(data), expected));
        }
        // 一筆 negative：期望值刻意錯誤，runner 應判定「不相符 → 通過」
        {
            String data = "negative sample";
            String expected = corrupt(calculateHMAC(data, key1));
            hmacObjs.add(hmacObject("hmac-neg-1", "negative", key1, utf8Hex(data), expected));
        }
        writeJsonArray(outDir + "/hmac.json", hmacObjs);

        // ---------- 產生 TOTP 向量 ----------
        List<String> totpObjs = new ArrayList<String>();
        long[] epochs = { 0L, 1700000000L, 1234567890L, 1600000000L };
        int idx = 1;
        for (int e = 0; e < epochs.length; e++) {
            long epoch = epochs[e];
            for (int off = -1; off <= 1; off++) {
                String expected = generateTOTP(key1, epoch, off);
                String id = String.format("totp-pos-%d", idx++);
                totpObjs.add(totpObject(id, "positive", key1, epoch, off, expected));
            }
        }
        // 一筆 negative：期望值刻意錯誤
        {
            long epoch = 1700000000L;
            String wrong = generateTOTP(key1, epoch, 0);
            // 將第一位數字改成不同值
            char[] arr = wrong.toCharArray();
            arr[0] = (arr[0] == '0') ? '1' : '0';
            totpObjs.add(totpObject("totp-neg-1", "negative", key1, epoch, 0, new String(arr)));
        }
        writeJsonArray(outDir + "/totp.json", totpObjs);

        // ---------- 產生 TOTP 驗證向量 ----------
        List<String> verifyObjs = new ArrayList<String>();
        {
            long epoch = 1700000000L;
            // 當前窗口正確碼 → 有效
            String codeNow = generateTOTP(key1, epoch, 0);
            verifyObjs.add(totpVerifyObject("totpv-1", key1, epoch, codeNow, true));
            // 前一窗口的碼，在目前 epoch 驗證時因掃描 ±1 仍有效
            String codePrev = generateTOTP(key1, epoch, -1);
            verifyObjs.add(totpVerifyObject("totpv-2", key1, epoch, codePrev, true));
            // 後一窗口的碼 → 有效
            String codeNext = generateTOTP(key1, epoch, 1);
            verifyObjs.add(totpVerifyObject("totpv-3", key1, epoch, codeNext, true));
            // 明顯錯誤碼 → 無效
            verifyObjs.add(totpVerifyObject("totpv-4", key1, epoch, "000000", isCode000000(key1, epoch)));
            // 兩個窗口以外的碼（offset +2 的碼）→ 無效
            String codeFar = generateTOTP(key1, epoch, 2);
            verifyObjs.add(totpVerifyObject("totpv-5", key1, epoch, codeFar, false));
        }
        writeJsonArray(outDir + "/totp_verify.json", verifyObjs);

        // ---------- 產生 ECC 相關向量（DER / ecc_encrypt / ecc_decrypt） ----------
        generateEccVectors(outDir);

        // ---------- 產生端到端符合性向量（qr_verify，規格 4.1 交付物） ----------
        // hmacKey 用 key1、totpKey 用 key2；時戳固定使 TOTP 可重現。
        generateQrVerifyVectors(outDir, key1, key2);

        System.out.println("已輸出向量檔至：" + outDir);
        System.out.println("  hmac.json / totp.json / totp_verify.json");
        System.out.println("  der.json / ecc_encrypt.json / ecc_decrypt.json");
        System.out.println("  qr_verify.json（端到端符合性）");
    }

    /*
     * 產生端到端符合性向量（qr_verify）並寫檔。
     *
     * 每筆向量以「驗證端正式邏輯」實際產生一份完整 QR(t/d/h/k):
     *   1. 內層明文 JSON = {"totp":<碼>, 業務欄位...}，totp 以固定時戳產碼
     *   2. h = Base64(HMAC-SHA256(hmacKey, 明文 UTF-8 位元組))  ← 對「明文」而非密文
     *   3. d = Base64(ECC 封包)，以裝置公鑰 + 注入的臨時金鑰/nonce 加密該明文
     *   4. QR = {"t":"SS","d":d,"h":h,"k":"default"}
     * 並附上裝置裸私鑰、totpKey/hmacKey、固定時戳,供 C 端以平台實作重跑對答案。
     *
     * 負向向量涵蓋四個拒絕階段:封包格式、HMAC、TOTP 過期、QR 缺欄位。
     */
    private static void generateQrVerifyVectors(String outDir, String hmacKeyB64,
                                                String totpKeyB64) throws Exception {
        // 金鑰對改由正式模組核心 EccCore.generateKeyPair() 產生

        List<String> objs = new ArrayList<String>();

        // 固定時戳(使 TOTP 可重現)；業務欄位集合(含 UTF-8 中文,驗位元組處理)
        final long epoch = 1700000000L;
        String[][] bizFields = {
            { "phone", "0987654321", "name", "王小明" },
            { "orderId", "A1002", "gate", "3" }
        };

        int idx = 1;
        for (int i = 0; i < bizFields.length; i++) {
            // 裝置金鑰對(接收端)：私鑰 / 公鑰裸位元組供 C 端平台注入與自洽檢查
            KeyPair device = EccCore.generateKeyPair();
            byte[] devicePrivRaw = rawFromPrivDer(device.getPrivate().getEncoded());
            byte[] devicePubRaw = rawFromPubDer(device.getPublic().getEncoded());

            // 內層明文:totp 以固定時戳當前窗口產碼,再串上業務欄位
            String totpCode = generateTOTP(totpKeyB64, epoch, 0);
            String plaintext = buildInnerPlaintext(totpCode, bizFields[i]);
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);

            // h = Base64(HMAC(hmacKey, 明文))
            String h = calculateHMAC(plaintext, hmacKeyB64);

            // d = Base64(ECC 封包)，臨時金鑰隨機、nonce 注入固定值
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0x40 + i * NONCE_LENGTH + k); }
            byte[] packet = eccEncryptPacket(plainBytes, device.getPublic(), ephemeral, nonce);
            String d = Base64.getEncoder().encodeToString(packet);

            String qr = buildQrJson("SS", d, h, "default");

            // 正向:期望通過,附逐位元明文、預期 HMAC 與 TOTP 碼
            objs.add(qrVerifyObject(
                String.format("qr-pos-%d", idx++), "positive", "ok",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                qr, toHex(plainBytes), h, totpCode));

            // 負向 A:竄改 h → HMAC 驗證階段拒絕
            String badH = corrupt(h);
            objs.add(qrVerifyObject(
                String.format("qr-neg-hmac-%d", i + 1), "negative", "hmac",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                buildQrJson("SS", d, badH, "default"), "", "", ""));

            // 負向 B:竄改 d 的 4 位元組長度前綴 → 封包格式階段拒絕
            byte[] badLenPkt = packet.clone();
            badLenPkt[0] = (byte) (badLenPkt[0] ^ 0x7F);
            String badLenD = Base64.getEncoder().encodeToString(badLenPkt);
            objs.add(qrVerifyObject(
                String.format("qr-neg-packet-%d", i + 1), "negative", "packet",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                buildQrJson("SS", badLenD, h, "default"), "", "", ""));

            // 負向 C:TOTP 過期 → 同一份合法 QR,但注入遠離產碼時戳的時間 → TOTP 階段拒絕
            objs.add(qrVerifyObject(
                String.format("qr-neg-totp-%d", i + 1), "negative", "totp",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch + 100000L,
                qr, "", "", ""));
        }

        // 負向 D:QR 缺 h 欄位 → 頂層 JSON 解析階段拒絕(以第一組業務欄位為基底)
        {
            KeyPair device = EccCore.generateKeyPair();
            byte[] devicePrivRaw = rawFromPrivDer(device.getPrivate().getEncoded());
            byte[] devicePubRaw = rawFromPubDer(device.getPublic().getEncoded());
            String totpCode = generateTOTP(totpKeyB64, epoch, 0);
            String plaintext = buildInnerPlaintext(totpCode, bizFields[0]);
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0x90 + k); }
            byte[] packet = eccEncryptPacket(plainBytes, device.getPublic(), ephemeral, nonce);
            String d = Base64.getEncoder().encodeToString(packet);
            // 刻意省略 h 欄位
            String qrNoH = "{\"t\": \"SS\", \"d\": \"" + d + "\", \"k\": \"default\"}";
            objs.add(qrVerifyObject(
                "qr-neg-missing-h", "negative", "qr_json",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                qrNoH, "", "", ""));
        }

        // 負向 E:封包長度不足(d 僅解出數位元組,遠小於封包標頭)→ 封包階段拒絕
        {
            KeyPair device = EccCore.generateKeyPair();
            byte[] devicePrivRaw = rawFromPrivDer(device.getPrivate().getEncoded());
            byte[] devicePubRaw = rawFromPubDer(device.getPublic().getEncoded());
            String totpCode = generateTOTP(totpKeyB64, epoch, 0);
            String plaintext = buildInnerPlaintext(totpCode, bizFields[0]);
            String h = calculateHMAC(plaintext, hmacKeyB64);
            // d = "AAAA"(Base64 解出 3 位元組,遠小於封包標頭)
            String shortQr = buildQrJson("SS", "AAAA", h, "default");
            objs.add(qrVerifyObject(
                "qr-neg-packet-short", "negative", "packet",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                shortQr, "", "", ""));
        }

        // 負向 F:AEAD 標籤竄改(封包格式正確、ECDH 成功,但翻轉密文/tag 一位元)→ 解密階段拒絕
        {
            KeyPair device = EccCore.generateKeyPair();
            byte[] devicePrivRaw = rawFromPrivDer(device.getPrivate().getEncoded());
            byte[] devicePubRaw = rawFromPubDer(device.getPublic().getEncoded());
            String totpCode = generateTOTP(totpKeyB64, epoch, 0);
            String plaintext = buildInnerPlaintext(totpCode, bizFields[0]);
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            String h = calculateHMAC(plaintext, hmacKeyB64);
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0xC0 + k); }
            byte[] packet = eccEncryptPacket(plainBytes, device.getPublic(), ephemeral, nonce);
            // 翻轉最後一位元組(tag 區)→ 封包格式仍正確,但標籤驗證失敗
            byte[] badTag = packet.clone();
            badTag[badTag.length - 1] = (byte) (badTag[badTag.length - 1] ^ 0x01);
            String badTagD = Base64.getEncoder().encodeToString(badTag);
            objs.add(qrVerifyObject(
                "qr-neg-decrypt-1", "negative", "decrypt",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                buildQrJson("SS", badTagD, h, "default"), "", "", ""));
        }

        // 負向 G:內層明文缺 totp 欄位(解密與 AEAD 皆成功,但內層取不到 totp)→ 內層階段拒絕
        {
            KeyPair device = EccCore.generateKeyPair();
            byte[] devicePrivRaw = rawFromPrivDer(device.getPrivate().getEncoded());
            byte[] devicePubRaw = rawFromPubDer(device.getPublic().getEncoded());
            // 內層明文刻意不含 totp 欄位
            String plaintext = "{\"phone\":\"0912345678\",\"name\":\"無碼\"}";
            byte[] plainBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            String h = calculateHMAC(plaintext, hmacKeyB64);
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0xE0 + k); }
            byte[] packet = eccEncryptPacket(plainBytes, device.getPublic(), ephemeral, nonce);
            String d = Base64.getEncoder().encodeToString(packet);
            objs.add(qrVerifyObject(
                "qr-neg-inner-1", "negative", "inner",
                devicePrivRaw, devicePubRaw, totpKeyB64, hmacKeyB64, epoch,
                buildQrJson("SS", d, h, "default"), "", "", ""));
        }

        writeJsonArray(outDir + "/qr_verify.json", objs);
    }

    /* 組出內層明文 JSON:固定 totp 欄位在前,後接業務鍵值對(kv 交錯陣列) */
    private static String buildInnerPlaintext(String totpCode, String[] kv) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"totp\":\"").append(totpCode).append("\"");
        for (int i = 0; i + 1 < kv.length; i += 2) {
            sb.append(",\"").append(kv[i]).append("\":\"").append(kv[i + 1]).append("\"");
        }
        sb.append("}");
        return sb.toString();
    }

    /* 組出 QR 頂層 JSON 字串(t/d/h/k) */
    private static String buildQrJson(String t, String d, String h, String k) {
        return "{\"t\": \"" + t + "\", \"d\": \"" + d + "\", \"h\": \"" + h + "\", \"k\": \"" + k + "\"}";
    }

    /* JSON 字串值跳脫:反斜線與雙引號前置反斜線(qr_json 需嵌入外層向量檔) */
    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\');
            }
            sb.append(c);
        }
        return sb.toString();
    }

    /*
     * 產生 ECC 與 DER 向量並寫檔。
     * 以固定亂數（注入的 ephemeral 私鑰與 nonce）複刻 ECCService.encrypt，
     * 使 C 端可逐位元對答案。金鑰對本身由 JDK KeyPairGenerator 產生（真實格式），
     * 但每組的私鑰/公鑰皆以裸位元組匯出，C 端據以重建，故驗證為自我一致且可重現比對。
     */
    private static void generateEccVectors(String outDir) throws Exception {
        // 建立 X25519 金鑰產生器
        // 金鑰對改由正式模組核心 EccCore.generateKeyPair() 產生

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

            byte[] plaintext = messages[i].getBytes(StandardCharsets.UTF_8);

            // 以注入亂數複刻 ECCService.encrypt，得逐位元封包
            byte[] packet = eccEncryptPacket(plaintext, recipient.getPublic(), ephemeral, nonce);
            String packetB64 = Base64.getEncoder().encodeToString(packet);

            // F4：ecc_encrypt 向量（輸入裸金鑰/nonce/明文 → 期望封包）
            encObjs.add(eccEncryptObject(
                String.format("ecc-enc-%d", i + 1), "positive",
                toHex(recipientPubRaw), toHex(ephemeralPrivRaw),
                toHex(nonce), toHex(plaintext), packetB64));

            // F5：ecc_decrypt 向量（輸入接收端裸私鑰 + 封包 → 期望明文）
            decObjs.add(eccDecryptObject(
                String.format("ecc-dec-%d", i + 1), "positive",
                toHex(recipientPrivRaw), packetB64, toHex(plaintext)));
        }

        // ecc_decrypt 負向：竄改一組合法封包的最後一位元組（tag 區）→ 應解密失敗
        {
            KeyPair recipient = EccCore.generateKeyPair();
            KeyPair ephemeral = EccCore.generateKeyPair();
            byte[] recipientPrivRaw = rawFromPrivDer(recipient.getPrivate().getEncoded());
            byte[] nonce = new byte[NONCE_LENGTH];
            for (int k = 0; k < NONCE_LENGTH; k++) { nonce[k] = (byte) (0xF0 + k); }
            byte[] plaintext = "tamper target".getBytes(StandardCharsets.UTF_8);
            byte[] packet = eccEncryptPacket(plaintext, recipient.getPublic(), ephemeral, nonce);
            // 竄改最後一位元組
            byte[] bad = packet.clone();
            bad[bad.length - 1] = (byte) (bad[bad.length - 1] ^ 0x01);
            decObjs.add(eccDecryptObject(
                "ecc-dec-neg-1", "negative",
                toHex(recipientPrivRaw), Base64.getEncoder().encodeToString(bad), ""));
        }

        // DER 向量：以一組金鑰對匯出公鑰/私鑰的 raw ↔ DER 正向樣本
        {
            KeyPair kp = EccCore.generateKeyPair();
            byte[] pubDer = kp.getPublic().getEncoded();
            byte[] privDer = kp.getPrivate().getEncoded();
            byte[] pubRaw = rawFromPubDer(pubDer);
            byte[] privRaw = rawFromPrivDer(privDer);
            derObjs.add(derObject("der-pub-1", "positive", "public", toHex(pubRaw), toHex(pubDer)));
            derObjs.add(derObject("der-priv-1", "positive", "private", toHex(privRaw), toHex(privDer)));

            // DER 負向：破壞公鑰 DER 的前綴第一位元組 → C 應判定不相符
            byte[] badPubDer = pubDer.clone();
            badPubDer[0] = (byte) (badPubDer[0] ^ 0x01);
            derObjs.add(derObject("der-neg-1", "negative", "public", toHex(pubRaw), toHex(badPubDer)));
        }

        writeJsonArray(outDir + "/der.json", derObjs);
        writeJsonArray(outDir + "/ecc_encrypt.json", encObjs);
        writeJsonArray(outDir + "/ecc_decrypt.json", decObjs);
    }

    /*
     * 回傳封包原始位元組：4 位元組大端長度 + ephemeral 公鑰(X.509 DER) + nonce + (密文 || tag)。
     * 委派正式模組核心 EccCore.encryptPacket,臨時金鑰對與 nonce 以外部注入方式傳入,
     * 因此與 ECCService.encrypt 走同一段封包組拆程式碼,僅隨機來源改為固定值以可重現。
     */
    private static byte[] eccEncryptPacket(byte[] plaintext, PublicKey recipientPub,
                                           KeyPair ephemeral, byte[] nonce) throws Exception {
        return EccCore.encryptPacket(plaintext, recipientPub, ephemeral, nonce);
    }

    /* 由 X.509 公鑰 DER 取出裸 32 位元組（跳過 12 位元組前綴） */
    private static byte[] rawFromPubDer(byte[] der) {
        return Arrays.copyOfRange(der, PUB_DER_PREFIX_LEN, der.length);
    }

    /* 由 PKCS#8 私鑰 DER 取出裸 32 位元組（跳過 16 位元組前綴） */
    private static byte[] rawFromPrivDer(byte[] der) {
        return Arrays.copyOfRange(der, PRIV_DER_PREFIX_LEN, der.length);
    }

    /* 判斷 "000000" 是否恰為某窗口的合法碼（極少數情況），避免向量假設錯誤 */
    private static boolean isCode000000(String keyB64, long epoch) throws Exception {
        for (int off = -1; off <= 1; off++) {
            if (generateTOTP(keyB64, epoch, off).equals("000000")) {
                return true;
            }
        }
        return false;
    }

    /* 組出 HMAC 向量 JSON 物件字串 */
    private static String hmacObject(String id, String type, String keyB64,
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
    private static String totpObject(String id, String type, String keyB64,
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
    private static String totpVerifyObject(String id, String keyB64, long epoch,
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
    private static String derObject(String id, String type, String keyType,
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
    private static String eccEncryptObject(String id, String type,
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
    private static String eccDecryptObject(String id, String type, String privHex,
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

    /* 組出端到端符合性向量 JSON 物件字串 */
    private static String qrVerifyObject(String id, String type, String expectReason,
                                         byte[] devicePrivRaw, byte[] devicePubRaw,
                                         String totpKeyB64, String hmacKeyB64, long nowEpoch,
                                         String qrJson, String expectedPlaintextHex,
                                         String expectedHmacB64, String expectedTotp) {
        // 由裸位元組導出雙形式(hex / Base64),供 runner 自洽檢查(G4/G5)
        String devicePrivHex = toHex(devicePrivRaw);
        String devicePrivB64 = Base64.getEncoder().encodeToString(devicePrivRaw);
        String devicePubHex = toHex(devicePubRaw);
        String devicePubB64 = Base64.getEncoder().encodeToString(devicePubRaw);
        String totpKeyHex = b64ToHex(totpKeyB64);
        String hmacKeyHex = b64ToHex(hmacKeyB64);

        // 依正／負向給出對應的中文欄位說明（供人閱讀，runner 會忽略此欄位）
        String desc;
        if (type.equals("negative")) {
            desc = "端到端符合性負向向量:此 QR 應被核心拒絕,expect_reason=" + expectReason
                 + " 標明預期拒絕階段(qr_json=缺欄位 / packet=封包格式 / decrypt=AEAD 標籤 / "
                 + "inner=內層缺 totp / hmac=HMAC 不符 / totp=TOTP 過期)";
        } else {
            desc = "端到端符合性正向向量:以裝置私鑰(hex/b64 雙形式)+ totpKey/hmacKey(b64/hex 雙形式)"
                 + "在固定時戳 now_epoch 下驗證 qr_json,須通過。device_pub_* 為私鑰導出的公鑰,"
                 + "expected_hmac_b64 為預期 HMAC(等同 h),expected_plaintext_hex 為逐位元組明文,"
                 + "expected_totp 為預期內層碼";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("  {\n");
        sb.append("    \"_desc\": \"").append(desc).append("\",\n");
        sb.append("    \"id\": \"").append(id).append("\",\n");
        sb.append("    \"algorithm\": \"qr_verify\",\n");
        sb.append("    \"type\": \"").append(type).append("\",\n");
        sb.append("    \"expect_reason\": \"").append(expectReason).append("\",\n");
        sb.append("    \"device_priv_hex\": \"").append(devicePrivHex).append("\",\n");
        sb.append("    \"device_priv_b64\": \"").append(devicePrivB64).append("\",\n");
        sb.append("    \"totp_key_b64\": \"").append(totpKeyB64).append("\",\n");
        sb.append("    \"totp_key_hex\": \"").append(totpKeyHex).append("\",\n");
        sb.append("    \"hmac_key_b64\": \"").append(hmacKeyB64).append("\",\n");
        sb.append("    \"hmac_key_hex\": \"").append(hmacKeyHex).append("\",\n");
        sb.append("    \"device_pub_hex\": \"").append(devicePubHex).append("\",\n");
        sb.append("    \"device_pub_b64\": \"").append(devicePubB64).append("\",\n");
        sb.append("    \"now_epoch\": ").append(nowEpoch).append(",\n");
        sb.append("    \"qr_json\": \"").append(jsonEscape(qrJson)).append("\",\n");
        sb.append("    \"expected_plaintext_hex\": \"").append(expectedPlaintextHex).append("\",\n");
        sb.append("    \"expected_hmac_b64\": \"").append(expectedHmacB64).append("\",\n");
        sb.append("    \"expected_totp\": \"").append(expectedTotp).append("\"\n");
        sb.append("  }");
        return sb.toString();
    }

    /* 將物件清單包成 JSON 陣列寫入檔案 */
    private static void writeJsonArray(String path, List<String> objs) throws IOException {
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
        // 以 UTF-8 寫出，確保中文 _desc 欄位不會因平台預設編碼而變亂碼
        OutputStreamWriter fw = new OutputStreamWriter(
                new FileOutputStream(path), StandardCharsets.UTF_8);
        try {
            fw.write(sb.toString());
        } finally {
            fw.close();
        }
    }
}
