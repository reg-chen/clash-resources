# Toolkit 設定與來源可攜性

首次啟動初始化完整 MRS 來源清單；既有名稱清單會遷移並保留原勾選狀態。之後以本機 JSON 為唯一來源，更新 EXE 不會補回已刪除的來源。可新增、編輯、停用、移除、恢復預設、匯入／匯出。HTTPS URL；名稱以 security / privacy / ads 為前綴，IP（IPv4／IPv6）歸 security。支援 Domain Text/YAML/MRS、IP Text/YAML/MRS、Spamhaus JSONL 與 MetaMask JSON。二進位 MRS 使用既有 converter 反轉為 text 再合併。IPv4 與 IPv6 共同輸出至 combined-ip.mrs；Frogeye First-party Trackers、Spamhaus DROPv4/v6 均為僅推薦之外部本機來源，首次初始化及恢復預設時皆不勾選；使用者可自行個別啟用，由裝置直接向上游下載及本機合併，本專案不鏡像或散布原始資料及含該來源的衍生產物。Spamhaus 快取限制預設 24 小時，可自行修改（含 0）；使用者須遵守上游授權及使用條款。既有明確選擇的勾選狀態不因 EXE 更新而重設。必要四組輸出仍須完整，否則不覆寫現有 MRS。

設定備份以 schema_version 1 的 JSON 為交換格式，整合既有 settings.json 與 local-mrs.json；不包含憑證私鑰、MRS 產物、排程 EXE 或管理員授權。預設不含 PIA／Surfshark 帳密及 Controller Secret，可分別勾選；本機帳密使用 Windows CurrentUser DPAPI。備份可明文或以 600,000 次 PBKDF2-HMAC-SHA256、隨機 salt、AES-256-GCM 與隨機 nonce 加密。匯入後敏感欄位重新以本機 DPAPI 保護，未包含者保留本機設定。匯入不會安裝／重新註冊排程，既有 MRS 排程下次執行讀取新來源與設定；變更時間或 WARP 排程路徑需重新安裝。只匯入可信任的設定（URL、輸出目錄及備援執行檔均可能影響未來排程）。

公開 Action 仍使用固定 repo catalog，不讀取本機 JSON。

WARP 設定可選 Cloudflare 官方 WireGuard UDP 2408（預設）、500、1701、4500，儲存於 providers.warp.warp_port 並隨設定備份匯出；手動產生、CLI、固定與網路變更排程使用儲存值。CLI 可用 `--set-warp-port 4500` 永久儲存，不註冊或產生金鑰；手動 CLI 可加 `--warp --warp-port 4500` 僅覆寫當次執行，不改設定。每次只輸出單一 warp-01 節點，不啟用多條隧道；儲存設定不會立即重生金鑰，執行仍沿用既有註冊流程。

Controller URL 同時決定 MRS／WARP 通知及本機 DoH 的 HTTPS 埠；DoH 頁面產生的 Mihomo YAML 與 URL 使用相同埠號。新設定預設為 `https://127.0.0.1:19443`，既有自訂 URL 不會被覆蓋。變更埠後須同步 Mihomo 設定並重啟核心；憑證無須因埠號變更而重建。

啟動時若 PIA、Surfshark、WARP、MRS 或 DNS / TLS 任一目錄尚未設定，會顯示初次設定。統一設定或個別設定皆可，未設定欄位預填 `P:\Clash`；已有設定則保留原值。關閉（含 Esc）與儲存皆須通過所有路徑驗證才寫入設定；磁碟不存在、路徑無效或寫入失敗時保留設定視窗，不建立輸出檔案。下次啟動只依據實際路徑是否已設定判斷是否詢問。CLI 未提供 `--out-dir` 則讀取該功能已儲存路徑，只有該功能未設定時才失敗，不開啟 GUI。

CLI 可使用 `--set-dir "P:\Clash"` 永久設定全部五個目錄，或使用 `--set-pia-dir`、`--set-surfshark-dir`、`--set-warp-dir`、`--set-mrs-dir`、`--set-doh-dir` 個別設定（可一次指定多項）。僅驗證並寫入明確指定的欄位；全部指定欄位皆有效才寫入，不影響其他目錄及既有排程，不觸發輸出建置。`--out-dir` 仍只覆寫當次執行，並可在未儲存該功能目錄時使用。CLI 設定結果記錄至 Toolkit logs 的 `settings.log`。

外觀主題使用 `settings.json` 的 `theme` 欄位（`system`、`light`、`dark`），預設跟隨 Windows，隨設定備份匯出；舊備份未提供時保留本機偏好。Log 面板開關屬當次執行狀態，不寫入備份。

UWP Loopback 以完整 Schema 3 JSON 暫存於 settings.json 的 `uwp_backup` 欄位，每筆保留擷取時的 SID（ObservedSID）供比對；無法驗證可攜身分者標記 ObservationOnly，仍可完整匯出、匯入、比對與移除暫存，但不可僅憑來源 SID 新增實際豁免。可攜身分還原仍重新解析目前登入帳號的已安裝 AppContainer SID。舊 Schema 2 可讀取，未記錄的 SID 無法從舊檔重建，需在來源電腦重新整理再匯出。重新整理成功才替換快取；單獨匯出使用同一份快取，首次沒有暫存才擷取目前豁免。整份設定備份自動納入暫存，若使用加密匯出則一併加密。匯入含 UWP 備份的整份設定後，可選擇「僅暫存」（預設，關閉對話框亦同）、「比對」（只讀預覽）或「比對後匯入」（使用既有可攜身分比對、勾選、確認及 UAC 流程新增豁免）。比對或還原失敗不影響已匯入的設定與暫存，也不移除本機既有豁免。防火牆頁提供獨立的「重新整理」、「比對」、「比對後匯入」按鈕；比對列出目前與暫存的聯集，即使沒有暫存仍可讀取；比對後匯入使用暫存，不會覆蓋暫存，尚無暫存時停用。舊版設定備份沒有 UWP 欄位時保留本機暫存。此功能不是完整 Windows 防火牆規則備份。

本機 MRS 手動與 CLI／排程建置共用最近 200 次 Summary（上限 2 MiB），儲存於 LocalAppData 的 Toolkit logs 下；右側 Log 面板可切換 Summary，包含成功／失敗、實際發布的 combined MRS 規則增減及 Controller 待重試狀態。歷史不隨設定備份匯出，清除即時 Log 不影響歷史。

### 情報來源認證與快取

每個來源可獨立設定 0–8760 整數小時；0 不限制下載間隔，其他來源預設 0，Spamhaus DROPv4/v6 預設 24（非強制下限）。限制涵蓋失敗的下載嘗試；有效快取直接重用，過期且下載失敗時若有相同來源身分的已驗證快取則記錄警告並使用舊資料，否則保留上次輸出並回報失敗。一般來源只有通過合併／編譯驗證後才更新快取，快取位於 LocalAppData，每個來源名稱一個槽位，URL／資料格式／認證變更會使快取失效；已移除或關閉快取的來源會在下次建置時清理其一般快取。使用者自行遵守來源的下載配額、授權與使用條款；可設定 0，但不代表供應商允許無限請求。

自訂來源支援 HTTP Basic、Bearer、單一自訂 Header、Query Token 與完整私有 HTTPS URL（適用帶 token 的路徑／簽名 URL）；現有自訂 query URL 自動遷移至 DPAPI。認證憑證綁定來源名稱、URL、認證方式，僅在本機使用，不跟隨任何 HTTP Redirect，不納入普通來源匯出或 provenance；完整設定備份須勾選並加密才能攜帶來源憑證。未攜帶憑證時僅保留相同來源身分的本機憑證，其他需認證來源停用，待重新輸入。私有下載 URL 的主要 URL 欄位填寫供應商 HTTPS origin，完整含 token 的 URL 填入憑證欄位。請勿將路徑型 Token 貼入普通 URL 欄。Public CI 不讀取本機設定或認證資料；私有來源及衍生 MRS 不應再發布。

### GUI 邊界

`src/presentation` 是 Rust 共用層，不依賴 Tauri、DOM 或視窗控制代碼。
`workflows` 負責初始狀態、MRS 操作與排程流程；GUI 與 CLI 的目錄設定共同使用 `settings::output`，而非透過呈現層儲存；`uwp` 把原生比對結果轉成呈現模型；
`log_layout` 只算抽屜幾何，不操作視窗。新 GUI 可以直接呼叫這些介面，
但須在自己的背景執行層保留操作序列化，並由 UI 提供確認對話框。

`src/gui` 仍處理 Tauri IPC、執行鎖、事件與實際視窗操作；
`ui/` 仍處理 DOM、使用者互動和視窗繪製時序。CLI、備份格式與提權流程不經過這一層。

### 獨立一次性憑證 WebView

VPN 帳密、Controller Secret、來源憑證及備份密碼只在獨立 WebView2 視窗輸入，使用主視窗的共用 CSS 與有效主題，不載入主介面。每次使用新的 LocalAppData 暫存 User Data Folder、InPrivate 模式，顯示前驗證實際 User Data Folder、InPrivate 與原生 Autofill／密碼儲存停用狀態；關閉／確定／取消時銷毀視窗，等待 BrowserProcessExited 才清理目錄。逾時或崩潰後未確認資源釋放的目錄不強制刪除，於已收到退出事件或重新開機後再清理。憑證視窗 IPC 僅允許 ready、submit、cancel，禁止外部頁面與新視窗，無憑證讀回。主畫面只收到操作結果與是否已設定的狀態。

Rust 儲存與使用流程不變：已記憶的憑證依原格式使用 DPAPI，未記憶的 VPN 帳密留在本次 Rust 程序，清除、匯入設定或退出時移除。來源憑證在確認來源清單前保留於 Rust 草稿，主 WebView 不持有 DPAPI 欄位，來源必須符合原本名稱、URL 及認證方式。Controller URL 變更時須替換或清除 Secret；從不含 Secret 的備份匯入不同 URL 時，不沿用舊 Secret。使用已設定 VPN 帳密產出可能含機密的設定檔，以及匯出含憑證的明文備份，皆須獨立確認。

這不影響 CLI／排程或 WARP／DoH 的本機檔案輸出。輸入期間 WebView2 與 IPC 有暫時明文，不能保證 JavaScript／瀏覽器的記憶體擦除，也不是同 Windows 帳號程式之間的隔離。

設定備份的暫時 JSON 值在 Rust 使用結束或失敗時清除字串；序列化／解密緩衝區仍使用 Zeroizing。這是應用程式可控的最佳努力擦除，不保證解析器、配置器或其他記憶體副本皆可覆寫。


### 程式自我更新

- 右上角「檢查更新」使用官方 `reg-chen/clash-resources` 的固定 `latest` Release，直接比較目前 EXE 與發行檔的 SHA-256；不依賴版號。
- 啟動時自動檢查預設關閉，僅在勾選後聯絡 GitHub；不會自動安裝。此偏好隨設定匯入／匯出。
- 手動「更新並重新啟動」會重新確認選定的 Release，驗證 API digest、SHA256SUMS、檔案大小與 Windows x64 PE，透過原生 Rust helper 等待主程式退出後替換；失敗保留或回滾原檔。更新程序不提權（請以一般使用者權限執行 Toolkit）、不呼叫 PowerShell、不改動設定與排程。
- CLI：`--check-update` 僅檢查；`--update` 驗證後於 CLI 結束時更新，不自動開啟 GUI。更新結果位於 Toolkit 本機資料目錄的 `self-update-result.json`，操作紀錄位於 `logs/self-update.log`。
