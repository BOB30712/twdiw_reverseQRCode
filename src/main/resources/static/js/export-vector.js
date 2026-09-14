// 匯出符合性測試向量：將當下表單資料送後端組成 qr_verify 正向向量並下載存檔
// 本檔於 home.js / pickup-person.js 之後載入，故可重用其全域函式：
//   showNotification()（home.js）、collectDynamicFieldsData() / validateDynamicFields()（pickup-person.js）

// 文件載入完成後初始化
document.addEventListener('DOMContentLoaded', function() {
    initExportVector();
});

// 初始化函式：綁定事件並設定按鈕初始狀態
function initExportVector() {
    // 取得下載按鈕
    const exportButton = document.getElementById('export-vector-btn');
    // 找不到按鈕時直接結束（防禦性）
    if (!exportButton) {
        return;
    }

    // 綁定下載按鈕點擊事件
    exportButton.addEventListener('click', handleExportVector);

    // 需監看的四個金鑰欄位 id（齊全時才可匯出）
    const keyFieldIds = ['totp-key', 'hmac-key', 'rsa-public-key', 'rsa-private-key'];
    // 逐一為金鑰欄位綁定輸入事件，使手動輸入 / 貼上時即時更新按鈕狀態
    for (let i = 0; i < keyFieldIds.length; i++) {
        const field = document.getElementById(keyFieldIds[i]);
        // 欄位存在才綁定
        if (field) {
            field.addEventListener('input', updateExportButtonState);
        }
    }

    // 先評估一次初始狀態
    updateExportButtonState();
    // 金鑰多由「產生金鑰」按鈕以程式填入（不會觸發 input 事件），故以定時檢查保持同步
    setInterval(updateExportButtonState, 1000);
}

// 依四個金鑰欄位是否齊全，切換下載按鈕的啟用狀態
function updateExportButtonState() {
    // 取得下載按鈕
    const exportButton = document.getElementById('export-vector-btn');
    // 按鈕不存在時結束
    if (!exportButton) {
        return;
    }
    // 判斷四個金鑰是否皆已填值
    const ready = areKeysReady();
    // 齊全則啟用、未齊則停用
    exportButton.disabled = !ready;
}

// 判斷四個金鑰欄位是否皆已填值
function areKeysReady() {
    // 取得四個金鑰欄位
    const totpKey = document.getElementById('totp-key');
    const hmacKey = document.getElementById('hmac-key');
    const publicKey = document.getElementById('rsa-public-key');
    const privateKey = document.getElementById('rsa-private-key');
    // 任一欄位缺失視為未就緒
    if (!totpKey || !hmacKey || !publicKey || !privateKey) {
        return false;
    }
    // 四個值皆去除空白後非空才算就緒
    return totpKey.value.trim() !== '' &&
           hmacKey.value.trim() !== '' &&
           publicKey.value.trim() !== '' &&
           privateKey.value.trim() !== '';
}

// 處理下載測試向量請求
async function handleExportVector() {
    // 取得下載按鈕
    const button = document.getElementById('export-vector-btn');
    // 取得各金鑰與參數欄位
    const totpKeyInput = document.getElementById('totp-key');
    const hmacKeyInput = document.getElementById('hmac-key');
    const publicKeyInput = document.getElementById('rsa-public-key');
    const privateKeyInput = document.getElementById('rsa-private-key');
    const keyCodeInput = document.getElementById('key-code');
    const dataTypeInput = document.getElementById('data-type');

    // 金鑰未齊時提示並中止
    if (!areKeysReady()) {
        showNotification('金鑰尚未齊全', '請先產生公鑰、私鑰、TOTP 與 HMAC 金鑰', true);
        return;
    }

    try {
        // 顯示載入狀態
        button.disabled = true;
        button.innerHTML = '<i class="fas fa-spinner fa-spin"></i> 匯出中...';

        // 若可用則沿用 pickup-person.js 的動態欄位驗證
        if (typeof validateDynamicFields === 'function') {
            const validation = validateDynamicFields();
            // 驗證未通過時提示並中止
            if (!validation.isValid) {
                showNotification('欄位驗證失敗', validation.message, true);
                return;
            }
        }

        // 收集動態欄位資料（沿用 pickup-person.js 的全域函式）
        const dynamicData = (typeof collectDynamicFieldsData === 'function')
            ? collectDynamicFieldsData()
            : {};

        // 取得資料類型（t），預設為 SS
        const dataType = dataTypeInput ? dataTypeInput.value.trim() : 'SS';

        // 準備請求資料（較 /generate 多帶 rsaPrivateKey，供組出 device_priv）
        const requestData = {
            dynamicFields: dynamicData,
            totpKey: totpKeyInput.value,
            hmacKey: hmacKeyInput.value,
            rsaPublicKey: publicKeyInput.value,
            rsaPrivateKey: privateKeyInput.value,
            keyCode: keyCodeInput ? keyCodeInput.value : 'default',
            dataType: dataType
        };

        // 發送請求到後端匯出端點
        const response = await fetch('./api/pickup-person/export-vector', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(requestData)
        });

        // 解析回應 JSON（成功為向量物件，失敗為含 error 欄位的物件）
        const data = await response.json();

        // 非 2xx 時取出後端錯誤訊息並拋出
        if (!response.ok) {
            throw new Error(data && data.error ? data.error : '向量匯出失敗');
        }

        // 觸發瀏覽器下載
        downloadVectorJson(data);

        // 顯示成功通知
        showNotification('匯出成功', '已下載測試向量 JSON', false);

    } catch (error) {
        // 記錄並提示錯誤
        console.error('Error:', error);
        showNotification('匯出失敗', error.message || '向量匯出失敗', true);
    } finally {
        // 恢復按鈕文字
        button.innerHTML = '<span class="btn-icon">⬇️</span><span class="btn-text">下載測試向量 (JSON)</span>';
        // 依當前金鑰狀態決定是否重新啟用
        updateExportButtonState();
    }
}

// 將向量物件序列化並以 Blob 觸發瀏覽器下載
function downloadVectorJson(vector) {
    // 將向量物件格式化為易讀 JSON 字串
    const jsonText = JSON.stringify(vector, null, 2);
    // 以向量 id 作為檔名（缺 id 時退回 live）
    const vectorId = (vector && vector.id) ? vector.id : 'live';
    const fileName = 'qr-vector-' + vectorId + '.json';

    // 建立 Blob 與暫時性下載連結
    const blob = new Blob([jsonText], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;

    // 加入 DOM、觸發點擊、再移除
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);

    // 釋放暫時性 URL 資源
    URL.revokeObjectURL(url);
}
