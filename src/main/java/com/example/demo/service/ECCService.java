package com.example.demo.service;

import org.springframework.stereotype.Service;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * ECC 加密服務
 * 使用 Curve25519 演算法進行非對稱加密，結合 ECDH 金鑰交換和 ChaCha20-Poly1305 對稱加密
 *
 * 主要功能：
 * 1. 產生 ECC 金鑰對
 * 2. 使用公鑰加密資料
 * 3. 使用私鑰解密資料
 *
 * 加密流程：產生臨時金鑰對 → ECDH 共享金鑰 → SHA-256 KDF → ChaCha20-Poly1305 加密 →
 *          組合臨時公鑰、Nonce 和加密資料
 * 解密流程：分離臨時公鑰、Nonce 和加密資料 → ECDH 重建共享金鑰 → SHA-256 KDF →
 *          ChaCha20-Poly1305 解密
 *
 * 註：實際的封包組拆與加解密運算已抽至零框架相依的 {@link EccCore}，本服務僅負責
 *     「產生隨機臨時金鑰 / nonce」後委派核心，確保與參考向量產生器走同一段程式碼。
 */
@Service
public class ECCService {

    /**
     * 產生 ECC 金鑰對
     *
     * @return 包含 Base64 編碼的公鑰和私鑰的字串陣列，索引 0 為公鑰，索引 1 為私鑰
     * @throws NoSuchAlgorithmException 當指定的演算法不存在時拋出
     * @throws NoSuchProviderException 當指定的加密提供者不存在時拋出
     * @throws InvalidAlgorithmParameterException 當指定的演算法參數不合法時拋出
     */
    public String[] generateKeyPair() throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
        // 委派核心產生 X25519 金鑰對
        KeyPair kp = EccCore.generateKeyPair();

        // 將公鑰與私鑰進行 Base64 編碼
        String publicKeyBase64 = Base64.getEncoder().encodeToString(kp.getPublic().getEncoded());
        String privateKeyBase64 = Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded());

        // 回傳 [公鑰, 私鑰]
        return new String[]{publicKeyBase64, privateKeyBase64};
    }

    /**
     * 使用對方公鑰加密明文
     *
     * @param plaintext 要加密的文字
     * @param receiverPublicKeyBase64 Base64 編碼的對方公鑰
     * @return Base64 編碼的加密結果，格式為：[ephemeral 公鑰長度(4 bytes) + ephemeral 公鑰 + nonce + 加密資料]
     * @throws Exception 當加密過程發生錯誤時拋出
     */
    public String encrypt(String plaintext, String receiverPublicKeyBase64) throws Exception {
        // 產生臨時發送端金鑰對（每次加密都不同，確保前向安全性）
        KeyPair ephemeral = EccCore.generateKeyPair();

        // 產生 12 bytes 隨機 nonce
        byte[] nonce = new byte[EccCore.NONCE_LENGTH];
        new SecureRandom().nextBytes(nonce);

        // 委派核心以「注入的臨時金鑰 + nonce」組出封包並回傳 Base64
        return EccCore.encryptToB64(plaintext, receiverPublicKeyBase64, ephemeral, nonce);
    }

    /**
     * 使用私鑰解密密文
     *
     * @param encryptedBase64 Base64 編碼的加密資料
     * @param privateKeyBase64 Base64 編碼的私鑰
     * @return 解密後的明文
     * @throws Exception 當解密過程發生錯誤時拋出
     */
    public String decrypt(String encryptedBase64, String privateKeyBase64) throws Exception {
        try {
            // 委派核心解密（含標籤驗證）
            return EccCore.decrypt(encryptedBase64, privateKeyBase64);
        } catch (javax.crypto.AEADBadTagException e) {
            throw new SecurityException("MAC 驗證失敗：資料可能被竄改", e);
        }
    }

    /**
     * 產生 ECC 金鑰對並以 Map 格式回傳
     *
     * @return 包含 Base64 編碼的公鑰和私鑰的 Map
     * @throws NoSuchAlgorithmException 當指定的演算法不存在時拋出
     * @throws NoSuchProviderException 當指定的加密提供者不存在時拋出
     * @throws InvalidAlgorithmParameterException 當指定的演算法參數不合法時拋出
     */
    public Map<String, String> generateKeyPairMap() throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
        // 取得金鑰對 [公鑰, 私鑰]
        String[] keyPair = this.generateKeyPair();

        // 將金鑰對放入 Map
        Map<String, String> result = new HashMap<>();
        result.put("privateKey", keyPair[1]);
        result.put("publicKey", keyPair[0]);

        // 回傳 Map
        return result;
    }
}
