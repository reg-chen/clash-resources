# Toolkit 設定與來源可攜性

首次啟動初始化完整 MRS 來源清單；既有名稱清單會遷移並保留原勾選狀態。之後以本機 JSON 為唯一來源，更新 EXE 不會補回已刪除的來源。可新增、編輯、停用、移除、恢復預設、匯入／匯出。HTTPS URL；名稱以 security / privacy / ads 為前綴，IPv4 歸 security。支援 Domain Text/YAML/MRS、IPv4 Text/YAML/MRS、Spamhaus JSONL 與 MetaMask JSON。二進位 MRS 使用既有 converter 反轉為 text 再合併。必要四組輸出仍須完整，否則不覆寫現有 MRS。

設定備份以 schema_version 1 的 JSON 為交換格式，整合既有 settings.json 與 local-mrs.json；不包含憑證私鑰、MRS 產物、排程 EXE 或管理員授權。預設不含 PIA／Surfshark 帳密及 Controller Secret，可分別勾選；本機帳密使用 Windows CurrentUser DPAPI。備份可明文或以 600,000 次 PBKDF2-HMAC-SHA256、隨機 salt、AES-256-GCM 與隨機 nonce 加密。匯入後敏感欄位重新以本機 DPAPI 保護，未包含者保留本機設定。匯入不會安裝／重新註冊排程，既有 MRS 排程下次執行讀取新來源與設定；變更時間或 WARP 排程路徑需重新安裝。只匯入可信任的設定（URL、輸出目錄及備援執行檔均可能影響未來排程）。

公開 Action 仍使用固定 repo catalog，不讀取本機 JSON。

UWP Loopback 以既有可攜式 Schema 2 JSON 暫存於 settings.json 的 `uwp_backup` 欄位，不儲存來源 SID。重新整理成功才替換快取；單獨匯出使用同一份快取，首次沒有暫存才擷取目前豁免。整份設定備份自動納入暫存，若使用加密匯出則一併加密。匯入含 UWP 備份的整份設定後，可選擇「僅暫存」（預設，關閉對話框亦同）、「比對」（只讀預覽）或「比對後匯入」（使用既有可攜身分比對、勾選、確認及 UAC 流程新增豁免）。比對或還原失敗不影響已匯入的設定與暫存，也不移除本機既有豁免。防火牆頁提供獨立的「重新整理」、「比對」、「比對後匯入」按鈕；後兩者共用上述流程，僅讀取暫存，不會覆蓋暫存，尚無暫存時停用。舊版設定備份沒有 UWP 欄位時保留本機暫存。此功能不是完整 Windows 防火牆規則備份。
