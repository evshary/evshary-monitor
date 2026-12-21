# evshary-monitor

Ubuntu 主機與 Docker 服務監控。收集日誌、系統資源、安全事件及 RAPL 能源資料，
每天產生報告，並透過 Telegram 發送異常通知。

## 元件

| 元件 | 功能 |
| --- | --- |
| Vector | 收集 journald、Docker 和 auditd 日誌 |
| Loki | 日誌查詢與 30 天保留 |
| Prometheus | 主機與容器數值監控，保留 30 天或 5 GB |
| Node Exporter | CPU、記憶體、溫度及 RAPL；只掛載必要的 proc/sys 資料 |
| Docker Reader | 主機端受限 Unix Socket，提供日誌及過濾後的容器 metadata |
| Docker Stats | 透過主機端每分鐘採集容器 CPU、RAM |
| CrowdSec | SSH、Linux 及 Caddy/Nginx 攻擊模式告警 |
| Grafana | localhost 與選用的 Tailscale IP 限制入口 |
| Reporter | 每日報告、異常通知與 Telegram 傳送 |

## 啟動

需要 Docker Compose、Python 3、systemd 及可讀取 Docker 的使用者帳號。

1. 複製 `.env.example` 為 `.env`，設定 Grafana 密碼及 Telegram 參數。
2. 建立本機報告及資料目錄。
3. 啟動主機端採集與 Docker Reader，再啟動 Compose。

```sh
mkdir -p runtime/inventory runtime/reports
chmod 700 runtime runtime/reports
chmod 600 .env
./scripts/install-host.sh
docker compose up -d
```

本機 Grafana：<http://127.0.0.1:3010/d/evshary-server>。
初次啟動的使用者名稱為 `admin`，初始密碼由本機 `.env` 設定；
之後若在 Grafana 修改密碼，請使用更新後的密碼。

若需透過 Tailscale 存取，設定 `COMPOSE_PROFILES=tailscale`、
`GRAFANA_TAILSCALE_BIND`（主機 Tailscale IP 與 port）及
`GRAFANA_TAILSCALE_ALLOWED_IP`（指定用戶端 IP）。`GRAFANA_PORT` 應維持在
`127.0.0.1` 的本機入口。反向代理使用主機網路，直接綁定指定的 Tailscale IP 與
port，依實際連線來源限制存取，再轉送至本機 Grafana。Loki 與 Prometheus
維持在隔離的資料網路。

## Telegram

向 Telegram @BotFather 建立 bot 後，先向 bot 發送訊息。
取得 chat ID，填寫 `.env` 中的 `TELEGRAM_BOT_TOKEN` 和
`TELEGRAM_CHAT_ID`，再重新建立 reporter。

```sh
docker compose up -d --force-recreate reporter
docker compose exec reporter python reporter.py --test-notification
```

每天台灣時間 09:00 開始產生報告，可用 `REPORT_HOUR` 調整。
報告最上方為 AI 摘要，接著依安全、服務、錯誤及資源分區顯示；
錯誤詳情呈現已遮蔽常見敏感資訊的日誌範例。
AI 摘要透過主機已登入的 Codex CLI 執行，由獨立的使用者 systemd path unit 觸發。
AI 僅接收結構化統計與錯誤分類，實際日誌範例保留於報告。
請求和結果目錄分離，Reporter 對結果目錄僅有讀取權限。
若 AI 未在期限內回覆，會使用規則摘要。可設定 `AI_SUMMARY_ENABLED=false` 停用 AI。
可設定 `TRUSTED_SSH_IPS` 與 `TRUSTED_SSH_USERS`，
將指定來源及帳號的 public key 登入彙整至每日報告，
其他成功登入保留即時告警。
另可設定 `POWER_ALERT_WATTS` 在 RAPL 平台功率持續超標時通知。
事件每分鐘檢查一次。報告和警告會存於 `runtime/reports/`。
未設定 Telegram 時仍會產生本機報告。
設定 `TELEGRAM_ALERTS_ENABLED=false` 時，Telegram 僅傳送每日報告，
異常事件保留本機紀錄並彙整至每日報告。
獨立 Watchdog 每分鐘確認 Reporter 及主機採集心跳；可設定
`MONITOR_HEARTBEAT_URL` 連至異地 dead-man's-switch 服務，
以偵測整台主機關機或失聯。

定期 systemd 服務的正常啟停會彙整至每日報告，可透過
`ROUTINE_SYSTEMD_SERVICES` 設定完整 unit 名稱（使用者服務加上 `user:`），
預設包含 PackageKit。新聞下載的一次性 `news-fetch` 容器之正常建立與移除
亦列入每日報告，非零退出、OOM、重啟及異常狀態維持即時告警。

## auditd

主機稽核需要管理員權限，安裝後 Vector 會收集
`/var/log/audit/audit.log`。

```sh
./scripts/install-auditd.sh
```

## 日常運作

```sh
docker compose ps
docker compose logs --tail 50 reporter
systemctl --user status evshary-monitor-host.timer
ls -lt runtime/reports/
```

可先生成本機預覽（不發送通知）：

```sh
docker compose exec -T reporter python reporter.py --preview
```

預覽位於 `runtime/reports/preview-daily.txt`。
手動重新產生報告時，暫停常駐 reporter 避免同時更新告警狀態。

```sh
docker compose stop reporter
docker compose run --rm --no-deps reporter python reporter.py --report-now
docker compose start reporter
```

## 資料與限制

- 首次啟動後逐步累積資料，24 小時後才能提供完整每日統計。
- 主機採集比對 TCP 監聽、主機與使用者 systemd 服務、
  容器重新啟動與健康狀態，以及重要檔案雜湊。
- CrowdSec 目前以告警模式運行。Web 偵測需要服務輸出 Access Log。
  課輔正式版及 dev 的 Nginx 隱私日誌由自訂解析器處理。
- 每日報告分別彙整課輔正式版、dev、evshary-services、E2E 與其他服務。
- RAPL package 及 psys 的計量範圍可能重疊，分別顯示。
  整機實際電費需搭配具功率計量功能的智慧插座。
- Docker 日誌初始採集自啟動時開始；Docker Reader 持久化個別容器的日誌位置，
  重新接續時會透過 Vector 的檔案來源補收 Docker 保留的日誌，最多回溯 24 小時。
  已移除且無剩餘日誌的容器無法回補；未使用 stdout/stderr 的服務需另設來源。
- Grafana 本機入口綁定 localhost；選用的 Tailscale 反向代理限制指定來源。
  Loki、Prometheus 和採集端使用隔離的監控資料網路。
- 報告及監控資料儲存在本機，需要異地備份才能抵禦主機被入侵後的資料刪除。
