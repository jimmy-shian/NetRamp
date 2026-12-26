# NetRamp 網路匝道

針對低上傳頻寬（預設 `16 Mbps` 下載 / `3 Mbps` 上傳）打造的 Windows 本機共享上傳匝道與即時監控工具。

- **單一可攜應用版（`網路匝道.exe`）**：內嵌 `WinDivert 2.2.2` 驅動、應用程式圖示與 `requireAdministrator` UAC 清單，免安裝，雙擊即自動提權並以封包層模式啟動。
- **一鍵打包與啟動腳本**：雙擊 `建置單一執行檔.bat` 自動測試、編譯並輸出到 `dist\網路匝道.exe` 與桌面；雙擊 `啟動網路匝道.bat` 直接啟動。

## 功能特色

- 零外部 Rust 套件：純 Rust `std` 與 Windows 系統 API，單一可攜執行檔約 800 KB。
- 免安裝單檔：`WinDivert.dll` 與 `WinDivert64.sys` 內嵌於執行檔內，首次啟動釋放一次至 `%ProgramFiles%\NetRamp\driver\2.2.2\`，後續完整位元組相符不重複寫入。
- AI 分道公平排隊：透過 `GetExtendedTcpTable`、`GetExtendedUdpTable` 與行程樹回溯（最長 8 層）自動歸類 `AGY`、`Claude`、`Codex`，依虛擬時間公平共享上限。
- 僅限 AI 上行、保護下載與內網：`WinDivert` 核心過濾器只攔截外送 TCP payload 與非 DNS/NTP 的 UDP 封包；純 TCP ACK、SYN/FIN/RST、loopback、私有內網與下載封包皆不阻擋。下載數據採被動 `WINDIVERT_FLAG_SNIFF` 旁路統計。
- 免解密網域辨識：封包層模式直接讀取 TLS ClientHello SNI 明文主機名（無 MITM、無憑證）。
- 互動快車道與高頻防阻塞：小封包與每條連線前 `16 KiB` 優先送出；佇列超過 `256 KiB` 或逾 `350 ms` 的超額 bulk TCP 封包採 AQM 丟包觸發擁塞回退；暫停限速與退出時自動 fail-open 放行所有佇列封包。
- 原生深色監控視窗與系統匣常駐：支援 150% DPI、關閉視窗常駐右下角，60 秒速率折線圖與 30 秒頻率長條圖支援滑鼠 Hover 十字準線與浮動細項數值。
- 幾乎 0 磁碟寫入：監控與圖表全在記憶體固定上限結構中運算，無 log 檔或資料庫。

## 目錄結構

```text
NetRamp/
├── build.rs
├── Cargo.toml
├── Cargo.lock
├── README.md
├── .gitignore
├── 啟動網路匝道.bat
├── 建置單一執行檔.bat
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

### 1. 一鍵建置單一可攜執行檔

需求：Windows 10/11、Rust `x86_64-pc-windows-msvc` 與 Visual Studio Build Tools（含 Windows SDK `rc.exe`）。

直接雙擊 `建置單一執行檔.bat`，會自動完成：
1. 若缺少驅動則下載官方 `WinDivert 2.2.2` 至 `vendor\windivert\x64\`。
2. 執行 `cargo test`。
3. 編譯單檔應用版 `NetRampApp.exe`（啟用 `portable` feature）。
4. 輸出至 `dist\網路匝道.exe` 並同步複製到桌面 `網路匝道.exe`。

### 2. 啟動

- 應用版：直接雙擊桌面 `網路匝道.exe`（自帶盾牌圖示與 UAC 提權）。
- 批次檔：雙擊專案目錄內 `啟動網路匝道.bat`。

### 3. 常駐與結束

- 點視窗右上角 `X` 或 `縮至系統匣`：隱藏視窗並持續背景控速。
- 右鍵右下角圖示選 `結束`：立即放行剩餘封包並關閉驅動控制柄。
- 若曾使用代理模式異常退出，可雙擊 `恢復直連.bat` 清除環境變數。

## CLI 指令

```powershell
cargo test
cargo build --release --bin NetRampApp --features portable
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
