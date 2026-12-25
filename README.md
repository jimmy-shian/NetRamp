# NetRamp 網路匝道

針對低上傳頻寬（預設 `16 Mbps` 下載 / `3 Mbps` 上傳）打造的 Windows 本機共享上傳匝道與即時監控工具。支援兩種模式：

- **封包層模式（`--mode windivert`，預設）**：透過 `WinDivert 2.2.2` 動態 WFP 驅動攔截外送封包，雙擊 `啟動網路匝道.bat`（會跳 UAC）。不修改 `HKCU\Environment`，不需要重啟電腦。
- **代理層模式（`--mode proxy`，CLI 選用）**：透過 `127.0.0.1:18888` 本機 HTTP/CONNECT 代理限速，零驅動、免 UAC。

## 功能特色

- 零外部 Rust 套件：純 Rust `std` 與 Windows 系統 API，執行檔約 570 KB。
- AI 分道公平排隊：透過 `GetExtendedTcpTable`、`GetExtendedUdpTable` 與行程樹回溯（最長 8 層）自動歸類 `AGY`、`Claude`、`Codex`，依虛擬時間公平共享上限。
- 僅限 AI 上行、保護下載與內網：`WinDivert` 核心過濾器只攔截外送 TCP payload 與非 DNS/NTP 的 UDP 封包；純 TCP ACK、SYN/FIN/RST、loopback、私有內網與下載封包皆不阻擋。下載數據採被動 `WINDIVERT_FLAG_SNIFF` 旁路統計。
- 免解密網域辨識：封包層模式直接讀取 TLS ClientHello SNI 明文主機名（無 MITM、無憑證）。
- 互動快車道與高頻防阻塞：小封包與每條連線前 `16 KiB` 優先送出；佇列超過 `256 KiB` 或逾 `350 ms` 的超額 bulk TCP 封包採 AQM 丟包觸發擁塞回退；暫停限速與退出時自動 fail-open 放行所有佇列封包。
- 原生深色監控視窗與系統匣常駐：支援 150% DPI、關閉視窗常駐右下角，60 秒速率折線圖與 30 秒頻率長條圖支援滑鼠 Hover 十字準線與浮動細項數值。
- 幾乎 0 磁碟寫入：監控與圖表全在記憶體固定上限結構中運算，無 log 檔或資料庫。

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
    ├── packet.rs
    ├── proc_lookup.rs
    ├── env_proxy.rs
    ├── stats.rs
    ├── limiter.rs
    ├── gate.rs
    ├── proxy.rs
    ├── windivert.rs
    ├── control.rs
    ├── tray.rs
    ├── gui.rs
    └── tests.rs
```

## 快速開始

### 1. 準備 WinDivert 驅動（封包層模式）

從官方 `basil00/WinDivert` `v2.2.2` 下載 `WinDivert-2.2.2-A.zip`，將 `x64/WinDivert.dll` 與 `x64/WinDivert64.sys` 放至 `target/release/`（本專案 `.gitignore` 已排除二進位檔與 `vendor/`）。

### 2. 編譯與測試

```powershell
cargo test
cargo build --release
```

### 3. 啟動

- 雙擊 `啟動網路匝道.bat`（自動請求管理員權限並以封包層模式啟動）。

### 4. 常駐與結束

- 點視窗右上角 `X` 或 `縮至系統匣`：隱藏視窗並持續背景控速。
- 右鍵右下角圖示選 `結束`（或代理層 `結束並恢復直連`）：封包層立即放行剩餘封包並卸載驅動；代理層還原原本的使用者代理環境變數。
- 若先前使用代理層異常關閉，雙擊 `恢復直連.bat` 手動清除環境變數。

## CLI 指令

```powershell
netramp.exe run --mode windivert --upload-kbps 1800
netramp.exe run --mode proxy --upload-kbps 1800
netramp.exe status
netramp.exe rate 2200
netramp.exe pause
netramp.exe resume
netramp.exe stop
netramp.exe clear-proxy
```

## 已知限制與提醒

- 不需要重啟電腦：`WinDivert64.sys` 在程式啟動時動態載入、結束時動態卸載，不更動開機設定。
- 反作弊相容性：若電腦同時執行 Riot Vanguard（`vgk`）等核心層反作弊服務，可能與 `WinDivert64.sys` 發生警告或衝突；遇到時可改以 CLI 啟動 `--mode proxy`。
- 不做 TLS 解密：HTTPS 僅顯示歸屬 AI、子行程、目標網域/IP 與埠、次數、頻率與速率。
- 本倉庫含個人本機啟動腳本路徑，建議維持私有（Private）倉庫。
