// 下載原語參考向量集：呼叫後端 /api/vector/m1、/api/vector/m2 取得 zip 並觸發瀏覽器下載
// 本檔於 home.js 之後載入，故可重用其全域函式 showNotification()（若不存在則以 alert 退回）

// 文件載入完成後初始化
document.addEventListener('DOMContentLoaded', function() {
    initVectorSet();
});

// 初始化函式：綁定兩顆下載按鈕事件
function initVectorSet() {
    // 取得 M1 下載按鈕
    var m1Button = document.getElementById('download-m1-vectors-btn');
    // 取得 M2 下載按鈕
    var m2Button = document.getElementById('download-m2-vectors-btn');

    // M1 按鈕存在才綁定（點擊時下載 M1 zip）
    if (m1Button) {
        m1Button.addEventListener('click', function() {
            handleDownloadVectorSet('m1', './api/vector/m1', 'm1-vectors.zip', m1Button,
                '下載 M1 向量 (HMAC/TOTP, zip)');
        });
    }

    // M2 按鈕存在才綁定（點擊時下載 M2 zip）
    if (m2Button) {
        m2Button.addEventListener('click', function() {
            handleDownloadVectorSet('m2', './api/vector/m2', 'm2-vectors.zip', m2Button,
                '下載 M2 向量 (DER/ECC, zip)');
        });
    }
}

// 統一的下載處理：向後端請求 zip、成功則觸發下載、失敗則提示
async function handleDownloadVectorSet(setName, url, fileName, button, originalText) {
    try {
        // 顯示載入狀態並停用按鈕，避免重複點擊
        button.disabled = true;
        button.innerHTML = '<i class="fas fa-spinner fa-spin"></i> 產生中...';

        // 向後端請求向量 zip
        var response = await fetch(url, { method: 'GET' });

        // 非 2xx 視為失敗，嘗試取出錯誤文字
        if (!response.ok) {
            var errText = await response.text();
            throw new Error(errText || ('產生 ' + setName.toUpperCase() + ' 向量失敗'));
        }

        // 取得 zip 位元流
        var blob = await response.blob();
        // 觸發瀏覽器下載
        downloadBlob(blob, fileName);

        // 顯示成功通知
        notify('下載成功', '已下載 ' + fileName + '，請解壓縮後放入 c99/test/vectors', false);
    } catch (error) {
        // 記錄並提示錯誤
        console.error('Error:', error);
        notify('下載失敗', error.message || '向量產生失敗', true);
    } finally {
        // 恢復按鈕文字與可用狀態
        button.innerHTML = '<span class="btn-icon">⬇️</span><span class="btn-text">' + originalText + '</span>';
        button.disabled = false;
    }
}

// 以 Blob 觸發瀏覽器下載
function downloadBlob(blob, fileName) {
    // 建立暫時性下載連結
    var downloadUrl = URL.createObjectURL(blob);
    var anchor = document.createElement('a');
    anchor.href = downloadUrl;
    anchor.download = fileName;

    // 加入 DOM、觸發點擊、再移除
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);

    // 釋放暫時性 URL 資源
    URL.revokeObjectURL(downloadUrl);
}

// 統一通知：優先使用全域 showNotification()，不存在時以 alert 退回
function notify(title, message, isError) {
    // 若 home.js 提供了 showNotification 則沿用
    if (typeof showNotification === 'function') {
        showNotification(title, message, isError);
        return;
    }
    // 否則以原生 alert 退回
    alert(title + '：' + message);
}
