# Toolkit 設定與來源可攜性

首次啟動初始化完整 MRS 來源清單；既有名稱清單會遷移並保留原勾選狀態。之後以本機 JSON 為唯一來源，更新 EXE 不會補回已刪除的來源。可新增、編輯、停用、移除、恢復預設、匯入／匯出。HTTPS URL；名稱以 security / privacy / ads 為前綴，IP（IPv4／IPv6）歸 security。支援 Domain Text/YAML/MRS、IP Text/YAML/MRS、Spamhaus JSONL 與 MetaMask JSON。二進位 MRS 使用既有 converter 反轉為 text 再合併。IPv4 與 IPv6 共同輸出至 combined-ip.mrs；Spamhaus DROPv4/v6 均為本機來源，個別啟用及快取。必要四組輸出仍須完整，否則不覆寫現有 MRS。

設定備份以 schema_version 1 的 JSON 為交換格式，整合既有 settings.json 與 local-mrs.json；不包含憑證私鑰、MRS 產物、排程 EXE 或管理員授權。預設不含 PIA／Surfshark 帳密及 Controller Secret，可分別勾選；本機帳密使用 Windows CurrentUser DPAPI。備份可明文或以 600,000 次 PBKDF2-HMAC-SHA256、隨機 salt、AES-256-GCM 與隨機 nonce 加密。匯入後敏感欄位重新以本機 DPAPI 保護，未包含者保留本機設定。匯入不會安裝／重新註冊排程，既有 MRS 排程下次執行讀取新來源與設定；變更時間或 WARP 排程路徑需重新安裝。只匯入可信任的設定（URL、輸出目錄及備援執行檔均可能影響未來排程）。

公開 Action 仍使用固定 repo catalog，不讀取本機 JSON。

外觀主題使用 `settings.json` 的 `theme` 欄位（`system`、`light`、`dark`），預設跟隨 Windows，隨設定備份匯出；舊備份未提供時保留本機偏好。Log 面板開關屬當次執行狀態，不寫入備份。

UWP Loopback 以完整 Schema 3 JSON 暫存於 settings.json 的 `uwp_backup` 欄位，每筆保留擷取時的 SID（ObservedSID）供比對；無法驗證可攜身分者標記 ObservationOnly，仍可完整匯出、匯入、比對與移除暫存，但不可僅憑來源 SID 新增實際豁免。可攜身分還原仍重新解析目前登入帳號的已安裝 AppContainer SID。舊 Schema 2 可讀取，未記錄的 SID 無法從舊檔重建，需在來源電腦重新整理再匯出。重新整理成功才替換快取；單獨匯出使用同一份快取，首次沒有暫存才擷取目前豁免。整份設定備份自動納入暫存，若使用加密匯出則一併加密。匯入含 UWP 備份的整份設定後，可選擇「僅暫存」（預設，關閉對話框亦同）、「比對」（只讀預覽）或「比對後匯入」（使用既有可攜身分比對、勾選、確認及 UAC 流程新增豁免）。比對或還原失敗不影響已匯入的設定與暫存，也不移除本機既有豁免。防火牆頁提供獨立的「重新整理」、「比對」、「比對後匯入」按鈕；比對列出目前與暫存的聯集，即使沒有暫存仍可讀取；比對後匯入使用暫存，不會覆蓋暫存，尚無暫存時停用。舊版設定備份沒有 UWP 欄位時保留本機暫存。此功能不是完整 Windows 防火牆規則備份。

本機 MRS 手動與 CLI／排程建置共用最近 200 次 Summary（上限 2 MiB），儲存於 LocalAppData 的 Toolkit logs 下；右側 Log 面板可切換 Summary，包含成功／失敗、實際發布的 combined MRS 規則增減及 Controller 待重試狀態。歷史不隨設定備份匯出，清除即時 Log 不影響歷史。
