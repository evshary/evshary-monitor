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
Telegram 日報先列待確認事項，再顯示入口、備份、資源及 AI 用量。
完整報告保存在 `runtime/reports/daily-*.txt`，包含安全、服務、錯誤、資源及已遮蔽的日誌範例。
一般測試容器活動彙整於日報，完整事件保存在 `activity-*.txt`。新增監聽、記憶體不足及安全事件仍會即時通知。
單則通知失敗時會獨立重試，從上次確認送達的分段接續。Telegram 限流時會依指定等待時間暫停發送。
AI 摘要透過主機已登入的 Codex CLI 執行，由獨立的使用者 systemd path unit 觸發。
AI 僅接收結構化統計與錯誤分類，實際日誌範例保留於報告。
請求和結果目錄分離，Reporter 對結果目錄僅有讀取權限。
一般日報使用規則摘要。遇到持續異常、備份失敗、安全告警或非測試 HTTP 5xx 達五筆時，
才會要求 AI 補充重點。若 AI 未在期限內回覆，會使用規則摘要。可設定 `AI_SUMMARY_ENABLED=false` 停用 AI。

大量錯誤、服務失敗、異常重啟、OOM、溫度及資源告警會先立即通知，再在背景
採集事件前後的分類日誌、受影響容器狀態及資源指標，由 AI 發送可能原因、影響、
恢復狀態、證據、信心及後續檢查。AI 只取得結構化資料與固定錯誤分類，分析結果
保留於 `runtime/reports/analysis-*.txt`，並依即時告警設定傳送 Telegram。
容器退出、健康檢查或探測失敗後，會先複查狀態。若服務已恢復且缺乏相關故障證據，
保留原始通知並釋出 AI 分析名額。相同事件預設冷卻 30 分鐘，每 24 小時最多安排 6 次分析；可透過
`AI_INCIDENT_COOLDOWN_MINUTES`、`AI_INCIDENT_MAX_PER_DAY` 設定，
或設定 `AI_INCIDENT_ENABLED=false` 停用新分析。分析超時會回報無法完成。
每次分析的實際 Token 顯示於通知中，並以 `incident-analysis` 功能計入 AI 用量
Dashboard 與每日報告；每日摘要以 `daily-summary` 記錄。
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
預設包含 PackageKit 與 NetworkManager dispatcher。Wi-Fi 斷線後會等待重連，
超過兩分鐘仍未恢復時先通知一次。重連後合併這段期間的 Tunnel 錯誤，
列出中斷時間及最新探測結果。重播的舊斷線事件會依最後重連時間略過，
漏收重連事件時用 NetworkManager 的最新狀態校正。
新聞下載的一次性 `news-fetch` 容器之正常建立與移除
亦列入每日報告，非零退出、OOM、重啟及異常狀態維持即時告警。
課輔網站備份以 `tutoring_website/.runtime/backup-monitor.json` 的實際維護時窗及
容器 ID 辨識正常停啟，列入每日報告。正常停機時 Docker 可能保留不健康狀態，
監控會在備份完成後的下一次採集複查。若容器仍停止或仍不健康，會發出告警。
備份失敗、超過 15 分鐘未完成、非零退出、OOM 及其他健康檢查失敗仍即時告警。
課輔以快照完成時間判斷備份是否逾期，另行檢查服務恢復結果。services 以
`evshary-services-backup.service` 的成功完成紀錄為準。兩者超過 26 小時未確認
成功備份會通知一次，下一次成功後重新計時。

學習字典的背景服務失敗會通知，連續失敗會合併。主機只讀取工作數量，排隊超過
15 分鐘、執行超過 6 分鐘或 15 分鐘內至少兩筆工作失敗時發出告警。

主機每分鐘檢查課輔正式版的就緒端點、開發版的通行碼轉址、services 的 Google
登入轉址，以及兩條 Cloudflare Tunnel 的 `/ready`。同一項連續三次失敗才通知。
這些檢查經由主機本機網路完成，涵蓋代理和 Tunnel 連線狀態。公開網址的 Cloudflare
存取規則與外部使用者的實際連線仍須另行確認。

知識工作室另查 `/knowledge` 是否正確轉到 Google 登入。容器的 `/health` 檢查擁有者設定
和可寫目錄。主機透過 MEGA Desktop 的本機介面查詢 MyWiki 和六個子目錄的同步狀態，
只保存目錄狀態。同步暫停、錯誤、目錄缺失或無法查詢連續三次會通知。等待或同步中
持續 15 分鐘會提醒一次。這些狀態來自本機 MEGA 客戶端。

即時日誌告警按容器分開計算。五分鐘內出現 20 筆錯誤關鍵字或 5 筆 HTTP 5xx
會觸發通知。測試容器不列入門檻，課輔備份時窗內的代理 503 只列入日報。
SSH、稽核、排程及各類錯誤統計各自保存進度，單項查詢失敗時其他檢查仍會執行。
Prometheus 指標也逐項檢查。單項查詢失敗時，通知會標明指標並保留該項上次的告警狀態。
其他指標照常判斷，失敗項目在下次查詢成功時更新狀態。

## 主機重新開機

Reporter 持久保存 Linux Boot ID，並以開機 uptime 辨識前五分鐘的初始化期。
原本已運行的容器之例行啟停、暫時採集失敗及正常 systemd 啟停在開機健康報告中彙整。
未知新增監聽、SSH、安全設定寫入、OOM 等即時告警仍保留，AI 分析等待開機健康檢查完成。
寬限期結束後檢查開機前預期自動啟動的容器、監控元件及持續異常，發送一份開機健康報告；
測試與一次性容器不要求自動啟動。仍存在的故障才進入 AI 分析。
開機前兩分鐘由未登入系統程序成功載入的 auditd 規則列為例行活動。

獨立 Watchdog 也使用同一個五分鐘寬限期。若 Baserow 於開機時因
`100.101.102.2:8090` 尚未可用而啟動失敗，Watchdog 在 Tailscale IP 就緒後
使用 `../evshary-video/catalog/compose.yml` 與既有資料卷重建該容器。舊版專案路徑
`../video/catalog` 仍可使用。其他啟動失敗維持告警。

## 影片服務

主機透過 Tailscale IP 檢查 Baserow 的 `/api/_health/`，並在預覽和文件站運行時
檢查各自的首頁、`/episode.mp4` 和 `/search/search_index.json`。影片和索引使用
HEAD 檢查內容類型與檔案大小。連續三次失敗才通知。手動停止預覽或文件站時，
監控會清除該項失敗計數，systemd 執行失敗仍會通知。

## 部署活動與容器重啟

部署包裝工具自動記錄 Compose 專案、部署開始／結束、前後容器 ID、啟動時間及健康狀態。
目前 `evshary-services` 的 `just up-prod`、課輔 `just up`／`just restart` 和
`just dev-up` 等開發 Compose 啟動入口會在同一主機上使用此工具。沒有監控專案時仍可照常部署。
直接執行 Compose 時，在容器專案目錄使用下列命令（可用 `--service` 指定受影響服務）：

```sh
python3 ../evshary-monitor/scripts/track_deploy.py --project evshary-services --service news -- \
  docker compose --env-file .env.production up -d --build --wait news
```

完整部署會依 Compose 服務清單檢查應運行的容器。局部部署請用 `--service` 指定
目標和必要依賴。一次性工作如課輔資料庫遷移需用 `--one-shot migrate` 明確標示，
並確認退出碼為 0。容器消失、意外退出或健康檢查未通過會記錄為部署失敗。
部署期間舊容器因停止逾時而以 137 退出時，會等待部署結果。確認原容器 ID、
服務名稱與時間吻合，且新容器通過檢查後才將事件歸入部署紀錄。OOM 仍會立即通知。
只有時間及容器身分與部署紀錄相符的正常停啟／重建列入每日報告。部署失敗、超過
30 分鐘、OOM、異常退出或健康檢查失敗仍即時告警。未記錄的單次重啟會通知但省略
AI 分析；同一容器 10 分鐘內反覆重啟兩次或 Docker 提供故障證據才觸發分析。
部署紀錄保存在私有的 `runtime/deployments/`，不記錄指令內容或憑證。

## AI Token 用量

Grafana 的 [AI Token 用量](http://127.0.0.1:3010/d/evshary-ai-usage) Dashboard
顯示各服務過去 24 小時、7 天及 30 天已知用量、功能與模型、呼叫情況及採集狀態。
每日報告也列入各服務的過去 24 小時用量。

| 服務 | 資料來源 |
| --- | --- |
| evshary-news | 新聞 systemd worker 的 `news-token-usage` journald 紀錄 |
| evshary-study | 字典服務 `evshary-study-dictionary.service` 的 `news-token-usage` 紀錄 |
| evshary-monitor | 每日 AI 摘要的 Codex JSON 完成事件 |
| tutoring-production | 正式課輔 OCRAttempt 已完成的嘗試 |
| tutoring-development | 開發課輔 OCRAttempt 已完成的嘗試 |

主機端 `evshary-monitor-ai-usage.timer` 每五分鐘採集一次；首次讀取最近
30 天仍可取得的紀錄，其後以重疊時間範圍補收，依 journal cursor 或 OCR attempt ID
去重。只保存時間、操作類型、模型、結果及用量，不輸出 prompt、回應或 OCR 個資。
舊紀錄或失敗呼叫可能未提供用量，已知總數是已取得的下限；零筆用量紀錄不代表
未啟用追蹤前沒有使用。OCR 統計以已結束的處理嘗試計數，並包含重試。

總 Token = Input + Output。Cached Input 和 Reasoning Output 分別為其子集。
來源未回報的模型或用量顯示未知，訂閱額度不能由此精確換算。
監控摘要本身在報告生成後發生的用量將計入後續統計。

若某服務最近 24 小時已知用量超過 `AI_TOKEN_SPIKE_MIN`（預設 100000），
且超過前七天日均的 `AI_TOKEN_SPIKE_RATIO` 倍（預設 3），在具備足夠歷史與基準
用量紀錄時發出即時通知。設成 `AI_TOKEN_SPIKE_RATIO=0` 停用突增告警。
資料來源失敗及採集資料過期也會告警。Grafana 趨勢圖自啟用採集起累積歷史。

## auditd

當稽核事件能對應到 `/etc/sudoers` 的權限或擁有者變更，通知會列出實際操作。
若時間也符合本機的 sudo 套件設定紀錄，會一併標示更新背景。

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
