# NetRamp 網路匝道

針對低上傳頻寬（預設 `16 Mbps` 下載 / `3 Mbps` 上傳）打造的 Windows 本機共享上傳匝道與即時監控工具。使用零外部依賴的純 Rust 與原生 Win32 GDI，將 `AGY`、`Claude`、`Codex` 等 AI 子行程的上傳流量平滑限制在安全上限內，下載維持全速，避免數據機緩衝塞滿造成全機阻塞或斷線。

## 功能特色

- 零外部套件：純 Rust `std` 與 Windows 系統 API，執行檔約 550 KB，無核心驅動，無 TLS 中間人憑證。
- AI 分道公平排隊：以 `GetExtendedTcpTable` 與行程樹回溯（最長 8 層）自動歸類 `AGY`、`Claude`、`Codex`、`其他`，依虛擬時間公平分配共享上限，單一 AI 活動時可用滿上限。
- 互動快車道與高頻防阻塞：每條連線前 `16 KiB`（閒置 `200 ms` 自動補充）優先送出；啟用 `TCP_NODELAY` 與 `SO_KEEPALIVE`；新連線採平滑入場閘門（預設 `10 /s`、burst `16`、連線上限 `512`、單主機 `128`、等待 `30s`）。
- 16/3 Mbps 預設調校：共享上傳上限預設 `1800 kbps`（60%），保留 `1.20 Mbps` 給 16 Mbps 下載 TCP ACK、DNS 與一般瀏覽；自動 `burst_bytes = 9000`、`slice_bytes = 1575`。
- 原生深色監控視窗與系統匣常駐：支援 150% DPI，關閉視窗（`X`）即縮至右下角常駐；右鍵圖示可調速、暫停/恢復、掛載/解除代理與安全結束。
- 圖表即時互動：60 秒上傳速率折線圖（含上限虛線）與 30 秒連線頻率堆疊長條圖皆支援滑鼠 Hover 十字準線、高亮與浮動細項數值卡。
- 幾乎 0 磁碟寫入：監控、圖表與明細全在記憶體固定上限結構中運算，無 log 檔或資料庫；僅在掛載代理時寫入一次 `proxy_backup.tsv`（54 bytes）供退出還原，並於結束時刪除。

## 目錄結構

```text
NetRamp/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── .gitignore
├── 啟動網路匝道.bat
├── 恢復直連.bat
├── scripts/
│   ├── 啟動-AGY.bat
│   ├── 啟動-Antigravity.bat
│   ├── 啟動-Claude.bat
│   ├── 啟動-Codex.bat
│   └── 套用QoS保底.ps1
└── src/
    ├── main.rs
    ├── config.rs
    ├── net_util.rs
    ├── proc_lookup.rs
    ├── env_proxy.rs
    ├── stats.rs
    ├── limiter.rs
    ├── gate.rs
    ├── proxy.rs
    ├── control.rs
    ├── tray.rs
    ├── gui.rs
    └── tests.rs
```

## 快速開始

### 1. 編譯

需求：Windows 10/11、Rust `x86_64-pc-windows-msvc` 與 Visual Studio Build Tools。

```powershell
cargo test
cargo build --release
```

### 2. 啟動

雙擊 `啟動網路匝道.bat`（或桌面捷徑），程式會在 `127.0.0.1:18888` 啟動代理、開啟監控視窗，並自動掛載使用者環境變數 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY`。

不需要系統管理員權限。

### 3. 讓 AI 程式走進匝道

Windows 環境變數僅對之後新開啟的行程生效。第一次啟用 `NetRamp` 後，請先完全關閉（含右下角圖示）再重開 `Claude`、`Antigravity`、`Codex` 與終端機；或使用 `scripts/` 內的啟動檔：

- `scripts/啟動-AGY.bat`
- `scripts/啟動-Antigravity.bat`（附加 `--proxy-server`）
- `scripts/啟動-Claude.bat`
- `scripts/啟動-Codex.bat`

### 4. 常駐與結束

- 點視窗右上角 `X` 或 `縮至系統匣`：隱藏視窗並持續背景控速。
- 對右下角圖示點右鍵選 `結束並恢復直連`：還原原本的使用者代理環境變數並退出。
- 異常關閉後可雙擊 `恢復直連.bat` 手動清除代理設定。

## CLI 指令

```powershell
netramp.exe run --upload-kbps 1800
netramp.exe status
netramp.exe rate 2200
netramp.exe pause
netramp.exe resume
netramp.exe stop
netramp.exe clear-proxy
```

常用啟動旗標：`--listen`、`--upload-kbps`、`--burst-bytes`、`--slice-bytes`、`--fast-track-kb`、`--connect-per-sec`、`--connect-burst`、`--max-conns`、`--max-conns-per-host`、`--bypass`、`--no-mount-env`、`--headless`、`--hidden`。

## 本機控制介面

代理監聽埠同時提供僅限 loopback 的控制端點（寫入端點強制要求標頭 `X-NetRamp: 1` 防護 CSRF）：

- `GET /__ramp/status`
- `POST /__ramp/set?upload_kbps=1800`
- `POST /__ramp/pause`
- `POST /__ramp/resume`
- `POST /__ramp/shutdown`

## 已知限制

- 晚開無法納管既有行程：若 `NetRamp` 比 AI 程式晚啟動，必須重開該 AI 程式才會讀取代理環境變數。
- 部分桌面版 Electron/Chromium 外殼可能忽略 `HTTPS_PROXY` 而產生少數直連 `:443` 連線（如 `Antigravity.exe` 需搭配 `--proxy-server`）。若需要不重開行程且連非 proxy 或 UDP 流量一併納管，需改採 `WinDivert` 核心驅動模式與管理員權限。
- 不做 TLS 解密：HTTPS 請求僅顯示歸屬 AI、子行程名稱、目標網域與埠、次數、頻率、位元組與速率，不會讀取或解密加密內文。
- `scripts/套用QoS保底.ps1` 需以管理員權限執行，僅作為選用的 OS 層保底上限（寫入 `ActiveStore`，重開機不保留）。

## 授權與安全提醒

本倉庫含個人本機啟動腳本路徑，建議維持私有（Private）倉庫。
