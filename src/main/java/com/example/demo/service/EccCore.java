package com.example.demo.service;

// 僅使用 JDK 標準庫,無任何 Spring / slf4j 相依
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * X25519 + ChaCha20-Poly1305 封包加解密純運算核心（零框架相依）。
 *
 * 這是 ECCService 實際組拆封包的那段程式碼,抽成獨立靜態方法,並把「臨時金鑰對」與
 * 「nonce」由參數注入（而非 SecureRandom），使封包可逐位元重現。正式服務
 * {@link ECCService} 於呼叫時注入隨機臨時金鑰與 nonce;參考向量產生器則注入固定值,
 * 兩者共用同一段封包組拆與加解密運算。
 *
 * 封包格式:4 位元組大端長度 + ephemeral 公鑰(X.509 DER) + nonce + (密文 || 16 位元組 tag)。
 *
 * 識別字採英文,所有註解採繁體中文。
 */
public final class EccCore {

    /** 金鑰交換演算法 */
    public static final String KEY_AGREEMENT_ALGO = "X25519";
    /** 對稱加密演算法(AEAD) */
    public static final String SYMMETRIC_ALGO = "ChaCha20-Poly1305";
    /** KDF 雜湊演算法 */
    public static final String KDF_ALGO = "SHA-256";
    /** 對稱金鑰長度(位元組) */
    public static final int SYMMETRIC_KEY_SIZE = 32;
    /** nonce 長度(位元組) */
    public static final int NONCE_LENGTH = 12;

    private EccCore() { /* 工具類別,不可實例化 */ }

    /**
     * 產生一組 X25519 金鑰對（與 ECCService 使用同一 JDK 產生器）。
     */
    public static KeyPair generateKeyPair()
            throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KEY_AGREEMENT_ALGO);
        kpg.initialize(new NamedParameterSpec("X25519"), new SecureRandom());
        return kpg.generateKeyPair();
    }

    /**
     * 以注入的臨時金鑰對與 nonce 組出封包位元組（可重現）。
     *
     * @param plaintext         明文位元組
     * @param receiverPublicKey 收件者 X25519 公鑰
     * @param ephemeral         注入的臨時金鑰對
     * @param nonce             注入的 12 位元組 nonce
     * @return 封包原始位元組
     */
    public static byte[] encryptPacket(byte[] plaintext, PublicKey receiverPublicKey,
                                       KeyPair ephemeral, byte[] nonce)
            throws GeneralSecurityException {
        // ECDH：以臨時私鑰與對方公鑰產生共享密鑰
        KeyAgreement ka = KeyAgreement.getInstance(KEY_AGREEMENT_ALGO);
        ka.init(ephemeral.getPrivate());
        ka.doPhase(receiverPublicKey, true);
        byte[] sharedSecret = ka.generateSecret();

        // KDF：key = SHA-256(sharedSecret) 全 32 位元組
        MessageDigest digest = MessageDigest.getInstance(KDF_ALGO);
        byte[] derivedKey = digest.digest(sharedSecret);
        SecretKey sharedKey = new SecretKeySpec(derivedKey, 0, SYMMETRIC_KEY_SIZE, "ChaCha20");

        // ChaCha20-Poly1305 加密（密文含附加的 16 位元組 tag）
        Cipher cipher = Cipher.getInstance(SYMMETRIC_ALGO);
        cipher.init(Cipher.ENCRYPT_MODE, sharedKey, new IvParameterSpec(nonce));
        byte[] ciphertext = cipher.doFinal(plaintext);

        // 組合封包：長度(4) + ephemeral 公鑰(DER) + nonce + 密文
        byte[] ephemeralPubDer = ephemeral.getPublic().getEncoded();
        byte[] keyLength = intToBytes(ephemeralPubDer.length);
        byte[] output = new byte[keyLength.length + ephemeralPubDer.length + nonce.length + ciphertext.length];
        int offset = 0;
        System.arraycopy(keyLength, 0, output, offset, keyLength.length);
        offset += keyLength.length;
        System.arraycopy(ephemeralPubDer, 0, output, offset, ephemeralPubDer.length);
        offset += ephemeralPubDer.length;
        System.arraycopy(nonce, 0, output, offset, nonce.length);
        offset += nonce.length;
        System.arraycopy(ciphertext, 0, output, offset, ciphertext.length);
        return output;
    }

    /**
     * 服務用便利方法:載入 Base64 公鑰後以注入亂數加密,回傳 Base64 封包。
     */
    public static String encryptToB64(String plaintext, String receiverPublicKeyBase64,
                                      KeyPair ephemeral, byte[] nonce)
            throws GeneralSecurityException {
        PublicKey receiverPublicKey = loadPublicKey(receiverPublicKeyBase64);
        byte[] packet = encryptPacket(plaintext.getBytes(StandardCharsets.UTF_8),
                                      receiverPublicKey, ephemeral, nonce);
        return Base64.getEncoder().encodeToString(packet);
    }

    /**
     * 以 Base64 私鑰解密 Base64 封包,回傳 UTF-8 明文。
     * 標籤驗證失敗時,底層會拋出 AEADBadTagException（GeneralSecurityException 之子類）。
     */
    public static String decrypt(String encryptedBase64, String privateKeyBase64)
            throws GeneralSecurityException {
        byte[] input = Base64.getDecoder().decode(encryptedBase64);

        // 載入私鑰（PKCS#8 DER）
        KeyFactory kf = KeyFactory.getInstance(KEY_AGREEMENT_ALGO);
        PrivateKey privateKey = kf.generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(privateKeyBase64)));

        // 分離 ephemeral 公鑰長度、公鑰、nonce、密文
        byte[] keyLengthBytes = new byte[4];
        System.arraycopy(input, 0, keyLengthBytes, 0, 4);
        int ephemeralPubKeyLength = bytesToInt(keyLengthBytes);

        byte[] ephemeralPubKeyBytes = new byte[ephemeralPubKeyLength];
        byte[] nonce = new byte[NONCE_LENGTH];
        byte[] ciphertext = new byte[input.length - 4 - ephemeralPubKeyLength - NONCE_LENGTH];

        int offset = 4;
        System.arraycopy(input, offset, ephemeralPubKeyBytes, 0, ephemeralPubKeyLength);
        offset += ephemeralPubKeyLength;
        System.arraycopy(input, offset, nonce, 0, NONCE_LENGTH);
        offset += NONCE_LENGTH;
        System.arraycopy(input, offset, ciphertext, 0, ciphertext.length);

        // 還原臨時公鑰
        PublicKey ephemeralPublicKey = kf.generatePublic(new X509EncodedKeySpec(ephemeralPubKeyBytes));

        // ECDH 重建共享密鑰
        KeyAgreement ka = KeyAgreement.getInstance(KEY_AGREEMENT_ALGO);
        ka.init(privateKey);
        ka.doPhase(ephemeralPublicKey, true);
        byte[] sharedSecret = ka.generateSecret();

        // KDF
        MessageDigest digest = MessageDigest.getInstance(KDF_ALGO);
        byte[] derivedKey = digest.digest(sharedSecret);
        SecretKey sharedKey = new SecretKeySpec(derivedKey, 0, SYMMETRIC_KEY_SIZE, "ChaCha20");

        // ChaCha20-Poly1305 解密（含標籤驗證）
        Cipher cipher = Cipher.getInstance(SYMMETRIC_ALGO);
        cipher.init(Cipher.DECRYPT_MODE, sharedKey, new IvParameterSpec(nonce));
        byte[] decrypted = cipher.doFinal(ciphertext);
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    /** 載入 Base64 X.509 公鑰為 PublicKey */
    public static PublicKey loadPublicKey(String publicKeyBase64) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance(KEY_AGREEMENT_ALGO);
        return kf.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)));
    }

    /** 將整數轉為 4 位元組大端 */
    public static byte[] intToBytes(int value) {
        return new byte[] {
            (byte) (value >> 24),
            (byte) (value >> 16),
            (byte) (value >> 8),
            (byte) value
        };
    }

    /** 將 4 位元組大端轉為整數 */
    public static int bytesToInt(byte[] bytes) {
        return ((bytes[0] & 0xFF) << 24) |
               ((bytes[1] & 0xFF) << 16) |
               ((bytes[2] & 0xFF) << 8) |
               (bytes[3] & 0xFF);
    }
}
