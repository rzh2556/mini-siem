# Mini SIEM

轻量日志威胁检测平台：采集 Linux（Nginx / Apache / SSH / 系统日志）与 Windows 事件日志，YAML 规则引擎检测攻击，聚合降噪产生告警，提供 GeoIP 攻击地图与可视化控制台。

```
Agent / 上传 → 归一化解析 → 规则引擎 → 告警聚合降噪 → SQLite（默认）/ Elasticsearch → React 控制台
```

## 功能

| 模块 | 能力 |
| --- | --- |
| 采集 | Agent 增量读日志（轮转、断点续采）、Windows 事件日志（pywin32）、`curl` 推送、页面上传文本日志与 `.evtx` |
| 解析 | Nginx / Apache、SSH 认证、Syslog、Windows 事件 XML / EVTX、CEF / LEEF / IDS / 防火墙 / auditd |
| 检测 | YAML 规则：正则 / 等值 / 包含 / 数值、`all_of` + `any_of`、时间窗；`match`、`threshold`、`first_seen`；内置规则支持后台维护与 Sigma 导入 |
| 降噪 | 阈值窗口、冷却合并、IP 白名单、内网源抑制、最低等级过滤、样本留存 |
| 资产 / 风险 | 资产库（自动发现 + 手工维护）、重要性标注、关联告警与趋势；四因子风险评分，按风险分排序 |
| 关联溯源 | 攻击链串联、攻击路径还原、疑似失陷资产、影响范围 |
| 威胁情报 / 漏洞 | IOC 库（TTL）、日志匹配、命中提升风险分；漏洞发现→评估→修复→复核生命周期、CVSS 推断 |
| 工单 / 合规 | 告警转工单、状态机流转、SLA、处置记录；3 套安全基线，支持「无法判断」三态结论 |
| 预警 / 响应 | Webhook / 邮件 / 钉钉 / 企业微信；剧本引擎（封禁 / 建单 / 通知 / 关告警 / Webhook 等）+ 演练与冷却 |
| 报表 / 预测 | 日报 / 周报 / 月报、CSV 导出；线性回归趋势预测 + 置信带 + 异常点 |
| 知识库 / 审计 | 处置经验分类检索；写操作自动审计、敏感字段脱敏 |
| 自动封禁（C/S） | 由被监控主机 Agent 在本机执行（nftables / iptables / firewalld / ufw / Windows 防火墙）；服务端只下发指令、记录、到期补发；默认关闭，支持演练模式 |
| 可视化 | 指标卡、趋势、分布、TOP 攻击源 / 规则、GeoIP 攻击地图、全屏态势大屏 |
| AI 研判 | 可选接 DeepSeek / OpenAI / 通义千问 / Anthropic / Ollama，按需研判单条告警 |
| 账号 | 多用户 + 角色（管理员 / 处置人员 / 只读观察者），PBKDF2 + JWT，首登强制改密，登录失败限流；非管理员按「负责主机」限定数据范围 |

## 技术栈

- 后端：Python 3.10+ / FastAPI / Pydantic v2
- 存储：SQLite（默认）或 Elasticsearch 8（`siem-logs-*` + `siem-alerts`）
- 前端：React 18 + TypeScript + Vite + Ant Design 5 + ECharts + Leaflet
- 部署：systemd 裸机单进程（推荐）或 Docker Compose

## 裸机部署（推荐）

要求：Linux + Python 3.10+，无需 Docker 与 nginx（后端直接托管前端）。

```bash
git clone <仓库地址> mini-siem && cd mini-siem
sudo bash deploy/install.sh                      # 交互式
sudo SERVICE_PORT=8889 bash deploy/install.sh    # 指定端口
sudo bash deploy/install.sh -y                   # 全部提示自动确认
```

安装脚本依次完成：环境预检（Python / Node / curl / 端口，缺项询问后安装）→ 准备前端 `dist`（缺失时现场构建，内存不足自动建 swap）→ 复制代码与规则到 `/opt/mini-siem` → 建 venv 装依赖 → 生成 `.env`（含随机 `AGENT_TOKEN`）→ 导入自检 → 注册并启动 `mini-siem` → 健康检查。

| 变量 / 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `INSTALL_DIR` | `/opt/mini-siem` | 安装目录 |
| `SERVICE_PORT` | `8000` | 监听端口 |
| `AGENT_TOKEN` | 随机生成 | 采集令牌 |
| `PYTHON_BIN` | 自动探测 | 指定 Python 3.10+ 解释器 |
| `PYPI_MIRROR` / `NPM_REGISTRY` | 清华源 / npmmirror | 依赖源 |
| `NODE_VERSION` | `20.19.0` | 自动安装的 Node 版本 |
| `-y` / `MINI_SIEM_YES=1` | 关闭 | 全部提示自动确认 |

```bash
systemctl status mini-siem
journalctl -u mini-siem -f
curl http://127.0.0.1:8000/api/v1/health
```

首次登录：账号 `admin`，初始密码只打印一次（`journalctl -u mini-siem -n 30 | grep 初始密码`），登录后强制改密。忘记密码：`cd /opt/mini-siem/backend && ../venv/bin/python reset_admin.py`。修改 `.env` 后 `systemctl restart mini-siem`；记得放行安全组 / 防火墙端口。

### 多用户与主机权限（管理员在「用户与权限」页配置）

| 角色 | 权限 |
| --- | --- |
| 管理员 admin | 全部权限，含系统设置、规则管理、用户与主机分配 |
| 处置人员 operator | 查看并处置**分配给自己负责的主机**的数据：确认/关闭告警、建工单、封禁/解封、AI 研判等 |
| 只读观察者 viewer | 只能查看负责主机数据，不能做处置 |

- **主机范围**：管理员在账号上选择「负责主机」（取自资产库）。非管理员的告警、日志、仪表盘、地图、溯源、资产、工单等只返回自己负责主机的数据；未分配主机看不到数据。管理员不受限。
- 新账号默认首次登录改密；管理员可启停账号、重置密码、调整角色与主机范围。
- **资产责任人绑定账号**：资产「责任人」填成系统账号用户名，该主机自动绑定到该账号的负责主机范围（换责任人时切换绑定）。
- 漏洞 / 合规 / 报表 / 静默 / 响应编排均按负责主机范围过滤；邮箱告警按主机路由（负责账号邮箱自动加入收件人）。

## Docker 部署

```bash
cp .env.example .env
# 必填：AGENT_TOKEN 与 JWT_SECRET（留空拒绝启动）
#   AGENT_TOKEN=$(openssl rand -hex 32)
#   JWT_SECRET=$(openssl rand -hex 32)
docker compose up -d --build  # 默认 SQLite，不启动 ES
```

需要 Elasticsearch 时：`.env` 设 `STORAGE_BACKEND=elasticsearch`，先 `sudo sysctl -w vm.max_map_count=262144`，再 `docker compose --profile es up -d --build`（建议 4G 以上内存）。

| 地址 | 说明 |
| --- | --- |
| `http://<IP>/` | 控制台（Docker，nginx 80，上传上限 200MB；`FRONTEND_PORT` 可改端口） |
| `http://<IP>:8000/` | 控制台 / API（裸机部署） |
| `http://127.0.0.1:8000/` | 后端 API（Docker 只绑回环；远程 Agent 走 nginx 的 `/api` 反代） |
| `http://127.0.0.1:8000/docs` | Swagger API 文档 |

容器已限制 `cap_drop: ALL`、`no-new-privileges`、内存上限与日志轮转。

## 采集 Agent

脚本不安装 Agent，需单独部署。先取令牌：`grep AGENT_TOKEN /opt/mini-siem/.env`。Agent 通过控制通道（心跳 + 拉指令）执行服务端下发的**本机防火墙封禁/解封**并回报结果，需要 **root / 管理员** 权限（权限不足或未探测到防火墙时回报失败）；同一 `AGENT_TOKEN` 用于采集与控制通道。完整配置见 [agent/配置要求.md](agent/配置要求.md)。

```bash
# 与 SIEM 同机：直接拷贝
sudo mkdir -p /opt/siem-agent/state && sudo cp -r agent/. /opt/siem-agent/
# 另一台主机
scp -r agent/ <账号>@<目标IP>:/opt/siem-agent/

cd /opt/siem-agent && cp config.example.yml config.yml
```

```yaml
server:
  url: http://127.0.0.1:8000    # 改过端口写 :新端口
  token: <AGENT_TOKEN>          # 取自 /opt/mini-siem/.env
  interval: 5
  batch_size: 500
  timeout_seconds: 30
  control_enabled: true         # 控制通道（封禁/解封、资产上报、远程配置、升级）
sources:
  - name: linux-ssh-auth
    enabled: true
    source_type: ssh
    path: /var/log/secure          # Debian/Ubuntu 为 /var/log/auth.log
  - name: nginx-access
    enabled: true
    source_type: nginx
    path: /var/log/nginx/access.log
```

```bash
# 试跑一轮（同机可用后端 venv 的 Python；独立主机先 pip install pyyaml）
/opt/mini-siem/venv/bin/python siem_agent.py --config config.yml --once
```

常驻服务（Linux）：创建 `/etc/systemd/system/siem-agent.service`，`WorkingDirectory=/opt/siem-agent`，`ExecStart=/usr/bin/python3 /opt/siem-agent/siem_agent.py --config /opt/siem-agent/config.yml`，`Restart=always`，然后 `systemctl daemon-reload && systemctl enable --now siem-agent`。

Windows：`pip install -r requirements-windows.txt`，把 `windows-security` / `windows-system` 的 `enabled` 改为 `true`，以管理员权限运行。

权限：读系统日志需权限（ACL 或 root）；防火墙执行必须以 root / 管理员运行。Agent 同机只允许一个实例（`state/agent.lock`，第二个退出码 3）；断网上报失败的批次会缓存到 `state/outbox.jsonl` 并在恢复后补传。

**其他接入**：无需 Agent 时可直接推送或上传。

```bash
tail -n 100 /var/log/nginx/access.log | curl -X POST \
  "http://127.0.0.1:8000/api/v1/ingest/raw?host=web-01&source_type=nginx" \
  -H "X-Agent-Token: <AGENT_TOKEN>" --data-binary @-

curl -X POST "http://127.0.0.1:8000/api/v1/ingest/upload" \
  -H "Authorization: Bearer <JWT 或 API_TOKEN>" \
  -F "file=@/tmp/security.evtx" -F "host=dc-01" -F "source_type=auto"
```

## 检测规则

规则文件在 `backend/rules/*.yml`，保存后 60 秒内热加载，也可在「规则管理」点「重新加载规则文件」。

```yaml
id: ssh-bruteforce
name: SSH 暴力破解
severity: high                    # low / medium / high / critical
type: threshold                   # match 单条即告警 / threshold 窗口计数 / first_seen 首次出现
log_types: [ssh, linux, syslog]   # any 表示全部
all_of:                           # 组内 AND；any_of 为组内 OR，两组之间也是 AND
  - field: raw
    regex: "Failed password for (?:invalid user )?(?P<user>\\S+) from (?P<src_ip>[0-9a-fA-F:.]+)"
threshold:
  count: 5
  window: 300
  group_by: [src_ip]
suppression:
  cooldown: 900
  ignore_ips: []
  ignore_internal: false
```

- 算子：`equals`、`contains` / `not_contains`、`regex`（命名分组提取字段）、`in` / `not_in`、`gt` / `lt`。
- 字段：`raw`、`message`、`host`、`src_ip`、`dst_ip`、`user`、`method`、`url`、`path`、`status_code`、`user_agent`、`event_id`、`channel`、`process`、`command`。
- 时间窗：`time_window: {start: "08:00", end: "20:00", mode: outside}`。
- 支持 Sigma（`and`/`or`/`not`、`1 of them`、`N of`、`contains|all`、`windash`、`gte/lte`、`keywords` 列表等；暂不支持聚合 `| count()`、`near`、`cidr`、`null`、`expand`）。**导入支持批量**：`POST /api/v1/rules/import-sigma` 传 `documents: [{name, content}, ...]`（每个文件独立解析，单文件失败不影响其它文件，单次最多 500 个文件 / 32MB），或传 `content`（内部可用 `---` 分隔多条规则文档）。

## 降噪与自动封禁

降噪：阈值窗口 → 冷却期同规则同组合并累加 → 白名单 / 内网抑制 → 最低等级过滤 → 每条告警最多留 10 条样本。

自动封禁在「系统设置 → 防火墙封禁」，默认关闭；开启后先保持演练模式（只记录不下发）。只有**实时采集**的新告警会触发封禁，上传的历史日志只入库告警。

- 防火墙实现：全局默认 `auto`，或指定 `nftables / iptables / firewalld / ufw / windows`；**每台主机负责人在「我的主机防火墙」(`/firewall`) 可单独选择该主机使用哪种实现**（可选 `auto` 或该主机 Agent 上报的可用实现），优先于全局默认；指令随 `params.provider` 下发给目标主机 Agent 执行。
- 负责人（operator）可在「我的主机防火墙」查看自己负责主机的 Agent 在线状态、生效封禁与指令记录，并对自己负责的在线 Agent 主机下发封禁/解封；viewer 只读；管理员看到全部主机。策略配置仍只有管理员可改（`/admin/firewall`）。

| 配置项 | 默认值 |
| --- | --- |
| 触发最低等级 | `high` |
| 封禁时长 | 1 小时（每 60 秒巡检并发解封） |
| 生效封禁上限 / 每小时上限 | 500 / 60 |
| 不封禁的 IP | 内网与回环始终排除 |

- 服务端不授予 `CAP_NET_ADMIN`（`deploy/mini-siem.service` 与 `docker-compose.yml` 已移除）；防火墙由主机 Agent 执行，需要该主机的 root/管理员权限。

## 配置（.env）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STORAGE_BACKEND` | `sqlite` | `sqlite` / `elasticsearch` |
| `SQLITE_PATH` / `SYSTEM_DB_PATH` | `data/siem.db` / `data/system.db` | 日志库 / 账号与后台配置库 |
| `FRONTEND_DIST` | 空 | 非空且存在时由后端托管前端 |
| `ES_URL` / `ES_RETENTION_DAYS` | `http://elasticsearch:9200` / `30` | ES 地址 / 日志保留天数 |
| `AGENT_TOKEN` | 空 | 采集令牌；留空或占位值时 ingest 接口 503，Docker 为空拒绝启动 |
| `AGENT_INGEST_ENABLED` | `true` | 关闭后 ingest 返回 403，仅保留手动上传 |
| `API_TOKEN` | 空 | 第三方调用的静态 Bearer 令牌 |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 空 | 留空则随机生成并打印一次 |
| `JWT_SECRET` / `TOKEN_EXPIRE_HOURS` | 空 / `12` | 留空则首次启动生成并持久化（Docker 必须显式设置）；改密使旧令牌失效 |
| `GEOIP_DB_PATH` / `GEOIP_ONLINE_FALLBACK` | 空 / `true` | 离线库路径 / 无库时是否在线解析 |
| `ALERT_COOLDOWN` / `MIN_ALERT_SEVERITY` | `300` / `low` | 合并窗口 / 最低告警等级 |
| `IP_WHITELIST` / `IGNORE_INTERNAL_SRC` | `127.0.0.1,::1` / `false` | IP 白名单 / 忽略内网源 |
| `MAX_UPLOAD_MB` / `MAX_UPLOAD_LINES` | `200` / `200000` | 上传大小 / 条数上限 |
| `CORS_ORIGINS` / `LOCAL_TIMEZONE` / `LOG_LEVEL` | `http://localhost:8080` / `Asia/Shanghai` / `INFO` | 生产请改成控制台实际地址，不要用 `*` |
| `SIEM_GEOIP_ALLOWED_HOSTS` | 空 | 允许在线解析访问的内网主机（逗号分隔） |
| `OPS_DB_PATH` | `data/ops.db` | 资产 / 工单 / 漏洞 / 情报 / 合规 / 知识库 / 审计库 |
| `ASSET_AUTO_DISCOVERY` | `true` | 资产自动发现开关 |
| `RISK_HALF_LIFE_HOURS` | `24` | 风险分衰减半衰期 |
| `AUDIT_RETENTION_DAYS` | `180` | 操作审计保留天数 |

多数参数也可在「系统设置」热改；`CORS_ORIGINS`、`GEOIP_DB_PATH` 等启动项需重启。改端口：裸机重跑 `sudo SERVICE_PORT=9000 bash deploy/install.sh`。

## 升级（已部署实例）

裸机：`cd /root/mini-siem && sudo git pull && sudo bash deploy/install.sh`（幂等重跑：备份 → 覆盖程序 → 装依赖 → 重启 → 健康检查；`data/`、`.env`、`venv/` 保留）。

只更新前端：在 `frontend` 下 `npm ci && npm run build`，把 `dist/` 覆盖到 `/opt/mini-siem/frontend/dist`，浏览器刷新即可（`index.html` 不缓存，产物带哈希）。

Docker：`git pull && docker compose up -d --build`。

核验：`curl -s 127.0.0.1:8000/api/v1/health` 看 `version / commit`；「系统设置 → 系统信息」显示版本号与提交号。

回滚：`systemctl stop mini-siem` → 从 `backups/backup-<时间戳>.tar.gz` 恢复 `data/` 与 `.env` → `git checkout` 回到旧提交 → 重跑 `deploy/install.sh`。

## GeoIP

优先读离线库：把 `GeoLite2-City.mmdb` 放到 `geoip/`，并设置 `GEOIP_DB_PATH`。无离线库时按「系统设置 → IP 定位与系统」的在线接口解析（ip-api.com / ipinfo.io / 高德 / 自定义），内网与保留地址不解析。在线解析默认拒绝内网 / 环回 / 云元数据地址（防 SSRF），确需访问内建服务用 `SIEM_GEOIP_ALLOWED_HOSTS` 放行。

## AI 研判（可选）

默认关闭。在「系统设置 → AI 分析」选服务商、填 Key、测试连通性后保存（密钥只回掩码）。仅在「告警详情 → AI 研判」时分析这一条告警及最多 5 条日志样本，结果落库、10 分钟内复用。样本会发往所配置的第三方接口。

- 每个账号可在「个人 → 我的 AI 配置」(`/my/ai`) 配置自己的服务商、接口、模型与 API Key。
- 研判优先级：**个人 API（启用且完整）→ 管理员 AI（仅管理员或被授权 `admin_ai` 的账号）→ 提示去配置**。
- 管理员在「用户与权限」可勾选「可使用管理员 AI」授权某账号使用全局 AI。

## 加密上报（数字信封，可选）

没有 HTTPS 时，Agent 可用**服务端 RSA 公钥 + AES-256-GCM 混合加密**传输日志：Agent 每次生成临时 AES 密钥与 IV，用服务端公钥（RSA-OAEP-SHA256）加密临时密钥，再用 AES-256-GCM 加密日志载荷；**明文/密文共四份哈希**参与完整性校验：

- 加密前哈希 `h_plain`（原始明文载荷的 SHA-256，随载荷一起被加密）；
- 加密后哈希 `h_cipher`（密文字节 SHA-256，与信封一起传输）；
- 接收密文哈希 `h_recv`（服务端对收到的密文重算，与 `h_cipher` 比对）；
- 解密后明文哈希 `h_dec`（服务端解密后重算，与 `h_plain` 比对）。

两对哈希都必须一致才会入库；另有 GCM 认证标签、时间窗（±300 秒）与 nonce 去重防重放。每次信封的四份哈希与校验结果都会记录到系统库 `ingest_envelopes`，可在「系统设置 → 加密上报」查看。

启用步骤：
1. 服务端「系统设置 → 加密上报」复制 **RSA 公钥（PEM）** 与公钥指纹；
2. 每台 Agent 的 `config.yml` 中配置 `server.ingest_public_key`（PEM）或 `server.ingest_public_key_file`（文件路径），并安装 `cryptography`（`pip install cryptography`）；
3. 在「加密上报」页开启**强制加密上报**：之后明文 `/api/v1/ingest` 与 `/ingest/raw` 返回 426，只接受 `/api/v1/ingest/encrypted`；
4. 可随时轮换服务端密钥对（旧公钥立即失效，需同步更新所有 Agent 的公钥）。

私钥保存在 `data/ingest_private.pem`（0600），接口不会返回私钥。Agent 断网缓存的 `outbox.jsonl` 也会用由 `AGENT_TOKEN` 派生的本机密钥加密落盘。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/ingest`、`/ingest/raw`、`/ingest/upload` | 批量上报 / 文本推送 / 文件上传 |
| POST | `/api/v1/auth/login`、`/auth/me`、`/auth/change-password` | 登录与会话 |
| GET | `/api/v1/logs/search`、`/logs/filters`、`/logs/uploads` | 日志检索与上传批次 |
| GET/PATCH | `/api/v1/alerts`、`/alerts/{id}` | 告警列表、详情与处置 |
| POST | `/api/v1/alerts/{id}/ban`、`/alerts/{id}/analyze` | 封禁源 IP / AI 研判 |
| GET/POST/PUT/DELETE | `/api/v1/rules`、`/rules/reload`、`/rules/import-sigma` | 规则管理 |
| GET | `/api/v1/stats/overview`、`/timeline`、`/geo`、`/attackers`、`/risk`、`/forecast`、`/anomaly` | 统计、地图、风险量化、趋势与异常基线 |
| GET/PUT/POST/DELETE | `/api/v1/admin/settings`、`/admin/firewall`、`/admin/firewall/bans`、`/admin/geoip`、`/admin/ai`、`/admin/audit` | 后台配置与审计（仅管理员） |
| GET/POST/PATCH/DELETE | `/api/v1/admin/users` | 账号与主机范围管理（仅管理员） |
| GET/PUT/POST/DELETE | `/api/v1/my/ai`、`/my/ai/test` | 个人 AI 配置 |
| POST | `/api/v1/ingest/encrypted` | 加密上报（数字信封） |
| GET/PUT/POST | `/api/v1/admin/ingest-encryption`、`/admin/ingest-encryption/rotate`、`/admin/ingest-encryption/envelopes` | 加密上报设置/公钥/轮换/完整性记录（仅管理员） |
| GET/POST/PUT/DELETE | `/api/v1/firewall/status`、`/firewall/bans`、`/firewall/hosts/{host}/provider` | 负责人主机防火墙与实现选择 |
| GET | `/api/v1/user-options` | 用户下拉选项（分配人） |
| GET/POST/PUT/DELETE | `/api/v1/assets`、`/assets/ignored` | 资产库与忽略列表 |
| GET/POST/PATCH/DELETE | `/api/v1/tickets`、`/tickets/{id}/comments` | 工单协同处置（创建默认分配主机负责人，管理员可指定） |
| GET | `/api/v1/correlation/chains`、`/trace/impact/{ip}`、`/trace/compromised`、`/trace/timeline` | 关联分析与溯源 |
| GET/POST/DELETE | `/api/v1/intel`、`/intel/bulk`、`/intel/stats` | 威胁情报 |
| GET/POST/PATCH/DELETE | `/api/v1/vulns`、`/vulns/bulk` | 漏洞管理 |
| GET/POST | `/api/v1/compliance/baselines`、`/compliance/check`、`/compliance/results` | 配置合规 |
| GET/POST/PUT/DELETE | `/api/v1/kb` | 安全知识库 |
| GET/PUT/POST | `/api/v1/notify`、`/notify/test` | 预警通知 |
| GET/POST/PUT/DELETE | `/api/v1/response/playbooks`、`/response/runs` | 响应编排 |
| GET | `/api/v1/reports`、`/reports/export` | 报表 |
| GET | `/api/v1/health` | 健康检查 |
| POST | `/api/v1/agent/heartbeat`、`/agent/commands/{id}/result` | Agent 控制通道 |
| GET/POST/PUT/DELETE | `/api/v1/admin/agents`、`/admin/agents/upgrade`、`/admin/agents/{id}/config` | Agent 管理与远程配置 |

完整参数与响应见 `http://<IP>:8000/docs`。

## 目录结构

```
backend/app/{api,engine,normalize,storage,models,system}/   # 接口、规则引擎、解析、存储、模型、系统库
backend/app/{assets,tickets,intel,ops}/                     # 资产、工单、情报、运营台账
backend/rules/*.yml                                         # 内置检测规则
frontend/                                                   # React 控制台
agent/                                                      # 采集 Agent（siem_agent.py + agent_control.py + agent_extras.py + 配置要求.md）
deploy/                                                     # install.sh + mini-siem.service
data/{siem,system,ops}.db                                   # 日志、账号配置、运营数据
```

## 常见问题

- **日志进不来 / 检索为空**：`curl 127.0.0.1:8000/api/v1/health` 确认 `storage:true`；Agent 报 `Permission denied` 是日志不可读，`Connection refused` 是地址/端口错。历史日志不自动补采。
- **告警不出现**：频率规则需达到阈值；确认 `MIN_ALERT_SEVERITY` 没过滤掉。
- **自动封禁不生效**：确认总开关、演练模式、最低等级、规则白名单、IP 是否内网/回环；「重新探测」看 Agent 在线、可用防火墙与 root 权限。
- **上传报 413**：调大「系统设置 → 文件上传」；Docker 另有 nginx 上限。
- **ES 起不来**：确认 `vm.max_map_count=262144`、内存 ≥ 4G，或改回 SQLite。
- **时间不对**：前端按浏览器时区展示；被采集主机时区需与 `LOCAL_TIMEZONE` 一致。
- **改完密码其它设备掉线**：预期行为（旧 JWT 立即失效）。
- **版本号**：`1.6.0+a1b2c3d`，发版号 + git 短哈希（未提交改动带 `.dirty`）。

## 安全与卸载

- 首次登录立即改密；修改 `AGENT_TOKEN`；仅在需要时设 `API_TOKEN`。
- 生产环境前置 HTTPS 或仅内网 / VPN 暴露；`CORS_ORIGINS` 改成实际地址。
- 收紧 `data/` 权限（`chmod 700`）：AI 密钥、JWT 密钥在此，AI 密钥为明文存储。
- 开启自动封禁前先演练，避免误封合作方 / CDN 出口 IP。
- 平台内置：JWT 固定 HS256、改密作废旧令牌；SQL 参数绑定；SPA 回退越权校验；React 文本插值防 XSS；登录双维度限流；在线 GeoIP / 通知 Webhook 拒绝内网与云元数据地址（防 SSRF）；规则正则静态风险检查（防 ReDoS）；审计敏感字段打码；密码 PBKDF2-SHA256。
- 已知限制：AI 密钥明文存储于 `data/system.db`（接口只回掩码）；前端令牌在 `localStorage`；依赖版本见 `requirements.txt`。

```bash
# 裸机卸载
sudo systemctl disable --now mini-siem
sudo rm -rf /opt/mini-siem /etc/systemd/system/mini-siem.service && sudo systemctl daemon-reload && sudo userdel minisiem

# Docker 卸载
docker compose down        # 保留数据
docker compose down -v     # 连同数据卷删除
```
