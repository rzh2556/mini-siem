# Mini SIEM

轻量日志威胁检测平台：采集 Linux（Nginx / Apache / SSH / 系统日志）与 Windows 事件日志，用 YAML 规则引擎检测暴力破解、SQL 注入、目录扫描、异常登录等攻击，聚合降噪后产生告警，并提供 GeoIP 攻击地图与可视化控制台。

```
Agent / 上传 → 归一化解析 → 规则引擎 → 告警聚合降噪 → SQLite（默认）/ Elasticsearch → React 控制台
```

## 功能

| 模块 | 能力 |
| --- | --- |
| 采集 | Agent 增量读日志文件（支持轮转、断点续采）、Windows 事件日志（pywin32）、`curl` 推送、页面上传文本日志与 `.evtx` |
| 解析 | Nginx / Apache 访问与错误日志、SSH 认证、Syslog（RFC3164/5424）、Windows 事件 XML / EVTX → 统一字段 |
| 检测 | YAML 规则：正则 / 等值 / 包含 / 数值、`all_of` + `any_of`、时间窗；`match`、`threshold`、`first_seen` 三类；内置 26 条，支持后台可视化增删改与 Sigma 导入 |
| 降噪 | 阈值滑动窗口、冷却合并、IP 白名单、内网源抑制、最低等级过滤、样本留存 |
| 告警治理 | 状态流转、批量处置、按批次删除日志、一键封禁源 IP |
| 自动封禁 | 自动探测 firewalld / ufw / nftables / iptables / Windows 防火墙，按等级与时长封禁并到期解封；默认关闭 + 演练模式 |
| 可视化 | 指标卡、日志与告警趋势、等级分布、TOP 攻击源 / 规则、GeoIP 世界攻击地图 |
| AI 研判 | 可选接 DeepSeek / OpenAI / 通义千问 / Anthropic / Ollama，按需研判单条告警 |
| 账号 | 管理员 PBKDF2 + JWT 登录，首登强制改密，登录失败限流 |

## 技术栈

- 后端：Python 3.10+ / FastAPI / Pydantic v2
- 存储：SQLite（默认，零依赖）或 Elasticsearch 8（`siem-logs-*` + `siem-alerts`），接口一致可切换
- 前端：React 18 + TypeScript + Vite + Ant Design 5 + ECharts + Leaflet
- 部署：systemd 裸机单进程（约 100~200MB 内存，推荐）或 Docker Compose

## 裸机部署（推荐）

要求：Linux + Python 3.10+，无需 Docker 与 nginx（后端直接托管前端）。

```bash
git clone <仓库地址> mini-siem && cd mini-siem
sudo bash deploy/install.sh                      # 交互式，缺什么提示装什么
sudo SERVICE_PORT=8889 bash deploy/install.sh    # 指定端口
sudo bash deploy/install.sh -y                   # 全部提示自动确认
```

脚本依次完成：环境预检（Python / curl / Node / 端口，缺项询问后自动安装）→ 准备前端 `dist`（仓库不含构建产物，缺失时现场 `npm ci && npm run build`，内存不足自动建 1G swap）→ 复制代码与规则到 `/opt/mini-siem` → 建 venv 装依赖 → 生成 `.env`（含随机 `AGENT_TOKEN`）→ `import app.main` 冒烟自检 → 注册并启动 `mini-siem` 服务 → 健康检查（失败自动打印最近 40 行日志）。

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

首次登录：账号 `admin`，初始密码只打印一次（`journalctl -u mini-siem -n 30 | grep 初始密码`），登录后强制改密。忘记密码：

```bash
cd /opt/mini-siem/backend && ../venv/bin/python reset_admin.py
```

修改 `/opt/mini-siem/.env` 后 `systemctl restart mini-siem`；记得放行安全组 / 防火墙端口。

## Docker 部署

```bash
cp .env.example .env          # 修改 AGENT_TOKEN，可选设 ADMIN_PASSWORD
docker compose up -d --build  # 默认 SQLite，不启动 ES
```

需要 Elasticsearch 时：`.env` 设 `STORAGE_BACKEND=elasticsearch`，先 `sudo sysctl -w vm.max_map_count=262144`，再 `docker compose --profile es up -d --build`（建议 4G 以上内存，首次启动 1~2 分钟）。

| 地址 | 说明 |
| --- | --- |
| `http://<IP>/` | 控制台（Docker，nginx 80） |
| `http://<IP>:8000/` | 控制台（裸机） |
| `http://<IP>:8000/docs` | Swagger API 文档 |
| `http://127.0.0.1:9200` | Elasticsearch（仅本机，es profile） |

## 采集 Agent

脚本不安装 Agent，需单独部署。先取令牌：`grep AGENT_TOKEN /opt/mini-siem/.env`。

```bash
# A. Agent 与 SIEM 在同一台机器：直接拷贝，不需要 scp
sudo mkdir -p /opt/siem-agent/state && sudo cp -r agent/. /opt/siem-agent/

# B. Agent 在另一台被监控主机：<账号>@<目标IP> 是占位符，换成真实值再用
scp -r agent/ <账号>@<目标IP>:/opt/siem-agent/

cd /opt/siem-agent && cp config.example.yml config.yml
```

```yaml
server:
  url: http://127.0.0.1:8000    # 裸机默认 8000；改过端口写 :新端口
  token: <AGENT_TOKEN>          # 取自 /opt/mini-siem/.env
  interval: 5                   # 采集间隔（秒）
  batch_size: 500               # 单次上报上限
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
# 试跑一轮。与 SIEM 同机时用后端 venv 的 Python（已含 PyYAML）；
# 独立主机先 pip install pyyaml
/opt/mini-siem/venv/bin/python siem_agent.py --config config.yml --once
```

注册为常驻服务（Linux）：

```bash
sudo tee /etc/systemd/system/siem-agent.service > /dev/null <<'EOF'
[Unit]
Description=Mini SIEM Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/siem-agent
ExecStart=/usr/bin/python3 /opt/siem-agent/siem_agent.py --config /opt/siem-agent/config.yml
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now siem-agent
```

Windows：`pip install -r requirements-windows.txt`，把 `windows-security` / `windows-system` 的 `enabled` 改为 `true`，以管理员权限运行；开机自启用 `schtasks /create /tn MiniSIEMAgent /tr "python C:\siem-agent\siem_agent.py --config C:\siem-agent\config.yml" /sc onstart /ru SYSTEM /rl HIGHEST`。

> 同机部署时把 `ExecStart` 换成 `/opt/mini-siem/venv/bin/python`（免装 PyYAML）；读系统日志需要权限，最省事是加一行 `User=root`，否则按下面的 ACL 配置。

**权限**：`/var/log/secure` 属 `root:logreaders`，`/var/log/nginx/*.log` 属 `nginx:root`（非 root 用户无法靠加入 nginx 组解决）。保持专用用户运行时用 ACL：

```bash
sudo setfacl -m u:minisiem:x /var/log/nginx
sudo setfacl -m u:minisiem:r /var/log/nginx/*.log
sudo setfacl -m d:u:minisiem:r /var/log/nginx     # 轮转后的新文件继承读权限
```

读不到时 Agent 打印 `Permission denied`，该来源不产生数据；轮转文件（`access.log-2026...`、`.gz`）不在采集范围内。

**其他接入**：无需 Agent 时可直接推送或上传。

```bash
tail -n 100 /var/log/nginx/access.log | curl -X POST \
  "http://127.0.0.1:8000/api/v1/ingest/raw?host=web-01&source_type=nginx" \
  -H "X-Agent-Token: <AGENT_TOKEN>" --data-binary @-

curl -X POST "http://127.0.0.1:8000/api/v1/ingest/upload" \
  -H "Authorization: Bearer <JWT 或 API_TOKEN>" \
  -F "file=@/tmp/security.evtx" -F "host=dc-01" -F "source_type=auto"
```

控制台「日志检索 → 上传日志文件」同样支持文本日志与 `.evtx`，`auto` 自动识别类型。默认单文件 200MB / 20 万条，可在「系统设置 → 文件上传」热改（`MAX_UPLOAD_MB` / `MAX_UPLOAD_LINES`）。

## 检测规则

规则文件在 `backend/rules/*.yml`，保存后 60 秒内热加载，也可在「规则管理」点「重新加载规则文件」。

```yaml
id: ssh-bruteforce
name: SSH 暴力破解
description: "源 IP {src_ip} 在 300 秒内失败 {count} 次"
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

- 算子：`equals`、`contains` / `not_contains`、`regex`（`re.search`，命名分组可提取字段）、`in` / `not_in`、`gt` / `lt`，字符串匹配大小写不敏感。
- 字段：`raw`、`message`、`host`、`src_ip`、`dst_ip`、`user`、`method`、`url`、`path`、`status_code`、`user_agent`、`event_id`、`channel`、`process`、`command`。
- 时间窗：`time_window: {start: "08:00", end: "20:00", mode: outside}`。
- 内置 26 条只读规则：SSH/Linux 8 条（暴破、用户名枚举、root 远程登录、异常登录·陌生 IP、异常登录·非工作时间、sudo 失败、建号、authorized_keys 变更）、Web 9 条（SQL 注入、目录穿越、XSS、命令注入、敏感文件、WebShell、目录扫描、扫描器 UA、5xx 激增）、Windows 9 条（4625 暴破、4740 锁定、4648、4672、4720、4732、1102、7045、非工作时间 RDP）。
- Sigma：支持 `and`/`or`/`not`、`1 of them`、`contains|all`、`startswith`、`endswith`、`re`、`base64`、`windash`、比较修饰符；OR 条件会拆成多条规则（`-1`/`-2` 后缀，上限 16 条）。暂不支持聚合 `| count()`、`near`、`cidr`、`null`、`expand`。

## 降噪与自动封禁

降噪：阈值窗口 → 冷却期同规则同组合并累加 → 白名单 / 内网抑制 → 最低等级过滤 → 每条告警最多留 10 条样本。

自动封禁在「系统设置 → 防火墙封禁」，默认关闭；开启后先保持演练模式（只记录不下发）。只有**实时采集**的新告警会触发封禁，上传的历史日志只入库告警。

| 配置项 | 默认值 |
| --- | --- |
| 触发最低等级 | `high` |
| 封禁时长 | 1 小时（每 60 秒巡检并发解封） |
| 生效封禁上限 / 每小时上限 | 500 / 60 |
| 不封禁的 IP | 内网与回环始终排除 |

- 裸机已授予 `CAP_NET_ADMIN`（`deploy/mini-siem.service`），改单元文件后需 `daemon-reload`；Docker 内封禁只作用于容器网络命名空间。
- nftables 用独立表 `inet minisiem`，同时挂 input 与 forward 链；规则带 `counter`，累计丢弃数不涨说明没有流量命中（多为 NAT / SLB / 动态出口 IP 导致源地址不一致）。
- 「重新探测」会真实执行只读命令校验权限；失败原因见 `journalctl -u mini-siem -n 50 | grep 防火墙命令失败`。

## 配置（.env）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STORAGE_BACKEND` | `sqlite` | `sqlite` / `elasticsearch` |
| `SQLITE_PATH` / `SYSTEM_DB_PATH` | `data/siem.db` / `data/system.db` | 日志库 / 账号与后台配置库 |
| `FRONTEND_DIST` | 空 | 非空且存在时由后端托管前端 |
| `ES_URL` / `ES_RETENTION_DAYS` | `http://elasticsearch:9200` / `30` | ES 地址 / 日志保留天数（两种后端都生效） |
| `AGENT_TOKEN` | `change-me-agent-token` | 采集令牌，必须修改，可在后台轮换 |
| `AGENT_INGEST_ENABLED` | `true` | 关闭后 ingest 接口返回 403，仅保留手动上传 |
| `API_TOKEN` | 空 | 第三方调用用的静态 Bearer 令牌 |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 空 | 留空则随机生成并打印一次 |
| `JWT_SECRET` / `TOKEN_EXPIRE_HOURS` | 空 / `12` | 留空则首次启动生成并持久化 |
| `GEOIP_DB_PATH` / `GEOIP_ONLINE_FALLBACK` | 空 / `true` | 离线库路径 / 无库时是否在线解析 |
| `ALERT_COOLDOWN` / `MIN_ALERT_SEVERITY` | `300` / `low` | 合并窗口 / 最低告警等级 |
| `IP_WHITELIST` / `IGNORE_INTERNAL_SRC` | `127.0.0.1,::1` / `false` | 精确 IP 白名单 / 忽略内网源 |
| `MAX_UPLOAD_MB` / `MAX_UPLOAD_LINES` | `200` / `200000` | 上传大小 / 条数上限 |
| `CORS_ORIGINS` / `LOCAL_TIMEZONE` / `LOG_LEVEL` | `*` / `Asia/Shanghai` / `INFO` | 首次部署建议改为控制台实际地址 |

降噪、GeoIP、日志级别、上传限制等多数参数也可在「系统设置」页修改，保存即热生效；`CORS_ORIGINS`、`GEOIP_DB_PATH` 等启动项需重启。配置文件位置：裸机 `/opt/mini-siem/.env`，Docker 项目根目录 `.env`。

**改端口**：裸机重跑 `sudo SERVICE_PORT=9000 bash deploy/install.sh`；Docker 改 `.env` 的 `BACKEND_PORT` / `FRONTEND_PORT` 后 `docker compose up -d`。
**换存储**：切换 `STORAGE_BACKEND` 后重启即可，历史数据不迁移。

## 日常运维

| 操作 | 裸机 | Docker |
| --- | --- | --- |
| 状态 | `systemctl status mini-siem` | `docker compose ps` |
| 日志 | `journalctl -u mini-siem -f` | `docker compose logs -f backend` |
| 重启 | `systemctl restart mini-siem` | `docker compose restart backend` |
| 健康检查 | `curl 127.0.0.1:8000/api/v1/health` | 同左 |
| 升级 | `git pull` + 重建 dist + 重跑 install.sh（幂等，保留 `.env` 与 `data/`） | `git pull && docker compose up -d --build` |

```bash
# 备份（SQLite，WAL 模式需连 -wal/-shm 一起复制）
sudo systemctl stop mini-siem
sudo cp /opt/mini-siem/data/{siem,system}.db* /root/siem-backup-$(date +%F)/
sudo systemctl start mini-siem
```

## GeoIP

优先读离线库：把 `GeoLite2-City.mmdb` 放到 `geoip/`，并把 `GEOIP_DB_PATH` 指到该文件。没有离线库（或未收录）时按「系统设置 → IP 定位与系统」的在线接口解析，内置 ip-api.com（默认，45 次/分钟）、ipinfo.io、高德、自定义；返回字段用点号路径映射，可点「测试解析」核对。内网与保留地址不解析，全部失败时地图留空，不影响检测。

## AI 研判（可选）

默认关闭。在「系统设置 → AI 分析」选服务商、填 Key、测试连通性后保存（密钥只存本机 `data/system.db`，接口只回掩码）。仅在「告警详情 → AI 研判」时分析**这一条**告警及其最多 5 条日志样本，结果落库、10 分钟内复用。告警描述与样本会发往你配置的第三方接口，敏感环境请用本地 Ollama 或内部网关。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/ingest`、`/ingest/raw`、`/ingest/upload` | 批量上报 / 文本推送 / 文件上传（需 Agent 令牌或登录） |
| POST | `/api/v1/auth/login`、`/auth/me`、`/auth/change-password` | 登录与会话 |
| GET | `/api/v1/logs/search`、`/logs/filters` | 日志检索与筛选项 |
| GET/PATCH | `/api/v1/alerts`、`/alerts/{id}` | 告警列表与详情 |
| POST | `/api/v1/alerts/{id}/ban`、`/alerts/{id}/analyze` | 封禁源 IP / AI 研判 |
| GET/POST/PUT/DELETE | `/api/v1/rules`、`/rules/reload`、`/rules/import-sigma` | 规则管理 |
| GET | `/api/v1/stats/overview`、`/timeline`、`/geo`、`/attackers` | 统计与地图 |
| GET/PUT | `/api/v1/admin/settings`、`/admin/firewall`、`/admin/geoip`、`/admin/ai` | 后台配置 |
| GET | `/api/v1/health` | 健康检查 |

完整参数与响应见 `http://<IP>:8000/docs`。

## 目录结构

```
backend/
  app/{api,engine,normalize,storage,models,system}/   # 接口、规则引擎、解析、存储、模型、系统库
  rules/{ssh_auth,web_attacks,windows_events,custom_managed}.yml
  reset_admin.py
frontend/          # React 控制台（Vite 构建产物 dist/ 不入库）
agent/             # 采集 Agent（siem_agent.py + config.example.yml）
deploy/            # install.sh + mini-siem.service
scripts/           # generate_demo_logs.py
docker-compose.yml
```

## 常见问题

**日志进不来 / 检索为空**：先用 `curl 127.0.0.1:8000/api/v1/health` 确认 `storage:true`；再看 Agent 是否报 `Permission denied`（日志文件不可读）或 `Connection refused`（端口 / 地址错）。历史日志不会自动补采，需用 `/ingest/raw` 或页面导入，且只能查到保留期内的数据。

**来源类型下拉只有一种**：该列表来自库中现有数据（近 30 天），没有对应类型入库就不会出现。

**告警不出现**：频率类规则需达到阈值（如 300 秒内 5 次）；确认 `MIN_ALERT_SEVERITY` 没有把等级过滤掉。

**自动封禁不生效**：依次确认总开关、演练模式、最低等级、规则白名单、IP 是否内网 / 回环，再看「重新探测」是否提示权限不足。

**上传报 413**：调大「系统设置 → 文件上传」的 `max_upload_mb`；Docker 另有一层 nginx 限制（500MB），改后需重建 frontend 镜像。

**ES 起不来**：确认 `vm.max_map_count=262144`、内存 ≥ 4G，或调小 `ES_HEAP`，也可改回 SQLite。

**时间不对**：服务时区 `TZ=Asia/Shanghai`，前端按浏览器时区展示；被采集主机时区需与 `LOCAL_TIMEZONE` 一致，否则时段规则会误判。

**版本号**：`1.1.0+a1b2c3d`，发版号 + git 短哈希（有未提交改动带 `.dirty`），可用 `APP_VERSION` 覆盖。

## 安全与卸载

1. 首次登录立即改密；修改 `AGENT_TOKEN`；仅在需要时设 `API_TOKEN`。
2. 生产环境前置 HTTPS 或仅内网 / VPN 暴露；ES 端口保持 `127.0.0.1`。
3. Agent 上报走内网或专用通道；关注磁盘水位（`siem.db-wal`）。
4. 开启自动封禁前先演练，确认不会误封合作方 / CDN 出口 IP。

```bash
# 裸机
sudo systemctl disable --now mini-siem
sudo rm -rf /opt/mini-siem /etc/systemd/system/mini-siem.service && sudo systemctl daemon-reload && sudo userdel minisiem

# Docker
docker compose down        # 保留数据
docker compose down -v     # 连同数据卷一起删除
```
