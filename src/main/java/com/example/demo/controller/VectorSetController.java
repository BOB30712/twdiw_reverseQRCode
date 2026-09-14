/*
 * VectorSetController.java — 原語參考向量下載端點（M1 / M2）
 *
 * 提供兩支 GET 端點，將 PrimitiveVectorService 產生的向量檔打包成 zip 回傳，
 * 供使用者下載後放入 c99/test/vectors，餵給 test_runner（M1 / M2）逐位元對答案。
 *   GET /api/vector/m1 → m1-vectors.zip（hmac.json / totp.json / totp_verify.json）
 *   GET /api/vector/m2 → m2-vectors.zip（der.json / ecc_encrypt.json / ecc_decrypt.json）
 *
 * 本 Controller 僅負責委派服務與組裝 HTTP 回應（含錯誤轉換），不含業務運算。
 *
 * 識別字採英文，所有註解採繁體中文。
 */
package com.example.demo.controller;

// 匯入位元組輸出串流與 zip 相關類別
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

// 匯入日誌工具
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
// 匯入 Spring Web 與 HTTP 類別
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

// 匯入向量產生服務
import com.example.demo.service.PrimitiveVectorService;

// 註冊為 REST 控制器，統一路徑前綴 /api/vector
@RestController
@RequestMapping("/api/vector")
public class VectorSetController {

    // 記錄器
    private static final Logger logger = LoggerFactory.getLogger(VectorSetController.class);

    // 注入原語向量產生服務
    @Autowired
    private PrimitiveVectorService primitiveVectorService;

    /**
     * 產生並下載 M1 向量集（HMAC / TOTP / TOTP 驗證）zip。
     *
     * @return 200 附 m1-vectors.zip 位元組；失敗時 400
     */
    @GetMapping("/m1")
    public ResponseEntity<byte[]> downloadM1() {
        try {
            // 委派服務產生三個檔案內容
            Map<String, String> files = primitiveVectorService.buildM1Vectors();
            // 打包成 zip 位元組
            byte[] zip = zipFiles(files);
            // 回傳附下載標頭的 zip
            return buildZipResponse("m1-vectors.zip", zip);
        } catch (Exception e) {
            // 記錄完整堆疊，回應僅給概述（不含 Stack Trace）
            logger.error("產生 M1 向量失敗", e);
            return ResponseEntity.badRequest().body("產生 M1 向量失敗".getBytes(StandardCharsets.UTF_8));
        }
    }

    /**
     * 產生並下載 M2 向量集（DER / ECC 加密 / ECC 解密）zip。
     *
     * @return 200 附 m2-vectors.zip 位元組；失敗時 400
     */
    @GetMapping("/m2")
    public ResponseEntity<byte[]> downloadM2() {
        try {
            // 委派服務產生三個檔案內容
            Map<String, String> files = primitiveVectorService.buildM2Vectors();
            // 打包成 zip 位元組
            byte[] zip = zipFiles(files);
            // 回傳附下載標頭的 zip
            return buildZipResponse("m2-vectors.zip", zip);
        } catch (Exception e) {
            // 記錄完整堆疊，回應僅給概述（不含 Stack Trace）
            logger.error("產生 M2 向量失敗", e);
            return ResponseEntity.badRequest().body("產生 M2 向量失敗".getBytes(StandardCharsets.UTF_8));
        }
    }

    /**
     * 將「檔名 → 內容」對應打包為 zip 位元組。
     *
     * @param files 檔名對內容
     * @return zip 位元組陣列
     * @throws IOException 打包失敗時上拋
     */
    private byte[] zipFiles(Map<String, String> files) throws IOException {
        // 以記憶體位元組串流承接 zip 輸出
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        // 建立 zip 輸出串流
        ZipOutputStream zos = new ZipOutputStream(baos);
        try {
            // 逐一寫入每個檔案項目
            for (Map.Entry<String, String> entry : files.entrySet()) {
                // 建立 zip 項目（檔名）
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                // 以 UTF-8 寫入內容，確保中文 _desc 不亂碼
                byte[] data = entry.getValue().getBytes(StandardCharsets.UTF_8);
                zos.write(data, 0, data.length);
                // 關閉當前項目
                zos.closeEntry();
            }
        } finally {
            // 關閉 zip 串流（會補寫中央目錄）
            zos.close();
        }
        // 回傳完整 zip 位元組
        return baos.toByteArray();
    }

    /**
     * 組出附下載標頭的 zip HTTP 回應。
     *
     * @param fileName 下載檔名
     * @param zip      zip 位元組
     * @return ResponseEntity
     */
    private ResponseEntity<byte[]> buildZipResponse(String fileName, byte[] zip) {
        // 準備回應標頭
        HttpHeaders headers = new HttpHeaders();
        // 設定為 zip 內容型別
        headers.setContentType(MediaType.parseMediaType("application/zip"));
        // 設定為附件下載並指定檔名
        headers.set(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"");
        // 設定內容長度
        headers.setContentLength(zip.length);
        // 回傳 200 與 zip 位元組
        return ResponseEntity.ok().headers(headers).body(zip);
    }
}
