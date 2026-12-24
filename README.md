# Mini SIEM

轻量日志威胁检测平台：采集 Linux（Nginx / Apache / SSH / 系统日志）与 Windows 事件日志，用 YAML 规则引擎检测暴力破解、SQL 注入、目录扫描、异常登录等攻击，聚合降噪后产生告警，并提供 GeoIP 攻击地图与可视化控制台。

```
Agent / 上传 → 归一化解析 → 规则引擎 → 告警聚合降噪 → SQLite（默认）/ Elasticsearch → React 控制台
```

## 功能

| 模块 | 能力 |
| --- | --- |
| 采集 | Agent 增量读日志文件（支持轮转、断点续采）、Windows 事件日志（pywin32）、`curl` 推送、页面上传文本日志与 `.evtx`；支持 CEF / LEEF / Snort·Suricata / 防火墙 / auditd 等安全设备格式 |
| 解析 | Nginx / Apache 访问与错误日志、SSH 认证、Syslog（RFC3164/5424）、Windows 事件 XML / EVTX、CEF / LEEF / IDS / 防火墙 / auditd → 统一字段 |
| 检测 | YAML 规则：正则 / 等值 / 包含 / 数值、`all_of` + `any_of`、时间窗；`match`、`threshold`、`first_seen` 三类；内置 27 条，支持后台可视化增删改与 Sigma 导入；**无监督异常基线**（登录时段 / 频率 / 来源多样性） |
| 降噪 | 阈值滑动窗口、冷却合并、IP 白名单、内网源抑制、最低等级过滤、样本留存 |
| **资产** | 资产库（自动发现 + 手工维护）、重要性标注、关联告警与日志趋势、永久忽略列表 |
| **风险量化** | 四因子评分模型（威胁等级 × 资产重要性 × 时间衰减 × 次数），告警可按风险分排序 |
| **关联溯源** | 攻击链串联（探测→利用→执行→横向→持久化）、攻击路径还原、疑似失陷资产、影响范围 |
| **威胁情报** | IOC 库（IP/域名/URL/Hash/UA，支持 TTL）、日志匹配、命中后提升风险分 |
| **漏洞管理** | 发现→评估→修复→复核生命周期、CVSS 推断、逾期未修统计 |
| **工单** | 告警转工单、状态机流转、SLA、处置记录、关闭联动告警 |
| **合规** | 3 套安全基线，基于日志推断，支持「无法判断」三态结论 |
| **预警通知** | Webhook / 邮件 / 钉钉 / 企业微信，按风险等级触发，带静默期 |
| **响应编排** | 8 种动作（封禁 / 建单 / 通知 / 打标签 / 关告警 / Webhook…）+ 剧本引擎，支持演练模式与冷却 |
| **趋势预测** | 线性回归外推 + 置信带 + 环比预警 + 异常点标记（纯统计，零依赖） |
| **报表** | 日报 / 周报 / 月报，CSV 导出 |
| **知识库** | 处置经验沉淀，分类 / 标签 / 全文检索 |
| **审计** | 中间件自动记录写操作，密码令牌脱敏，支持查询与保留期清理 |
| 告警治理 | 状态流转、批量处置、按批次删除日志、一键封禁源 IP |
| 自动封禁（C/S） | 封禁由**被监控主机上的 Agent** 在本机执行（nftables / iptables / firewalld / ufw / Windows 防火墙）；服务端不执行本机防火墙，只负责下发指令、记录与到期补发，按主机/Agent 归属；默认关闭，支持演练模式（只记录不下发） |
| 可视化 | 指标卡、日志与告警趋势、等级分布、TOP 攻击源 / 规则、GeoIP 世界攻击地图、**全屏态势大屏（支持专项监控）** |
| AI 研判 | 可选接 DeepSeek / OpenAI / 通义千问 / Anthropic / Ollama，按需研判单条告警 |
| 账号 | 多用户 + 角色（管理员 / 处置人员 / 只读观察者），PBKDF2 + JWT 登录，首登强制改密，登录失败限流；非管理员按「负责主机」限定数据范围 |

> 完整的功能对照与实现说明见 [ROADMAP.md](ROADMAP.md)。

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

### 多用户与主机权限（管理员在「用户与权限」页配置）

除内置管理员外，可创建多个账号并按角色分工：

| 角色 | 权限 |
| --- | --- |
| 管理员 admin | 全部权限，含系统设置、规则管理、用户与主机分配 |
| 处置人员 operator | 可查看并处置**分配给自己负责的主机**的数据：确认/关闭告警、建工单、封禁/解封源 IP、AI 研判等 |
| 只读观察者 viewer | 只能查看负责主机的数据，不能做任何处置 |

- **主机范围**：管理员在新建/编辑账号时选择「负责主机」（取自资产库）。非管理员的告警、日志、仪表盘统计、攻击地图、溯源、资产、工单等都只返回自己负责主机的数据；未分配主机则看不到任何数据。管理员不受限。
- 新账号默认要求首次登录改密；管理员在用户页可启停账号、重置密码、调整角色与主机范围。
- 登录接口 `/auth/me` 返回角色与可见主机；前端据此隐藏无权限的菜单与页面入口。
- **资产责任人绑定账号**：在资产管理里把资产的「责任人」填成系统账号的用户名，该主机会自动绑定到该账号的负责主机范围（换责任人时同步移除旧账号绑定）。
- **漏洞 / 合规 / 报表 / 静默 / 响应编排**均已按负责主机范围过滤；operator 可处置自己主机的漏洞、对自己主机的告警一键静默、手动执行响应剧本。
- **邮箱告警按主机路由**：账号资料里填写邮箱后，该主机负责账号的邮箱会自动附加到告警邮件收件人（与通知渠道里配置的收件人合并）。
- 忘记管理员密码仍用 `reset_admin.py`。

## Docker 部署

```bash
cp .env.example .env
# 必填：AGENT_TOKEN 与 JWT_SECRET（compose 里带 :? 校验，留空直接拒绝启动）
#   AGENT_TOKEN=$(openssl rand -hex 32)
#   JWT_SECRET=$(openssl rand -hex 32)
# 可选：ADMIN_PASSWORD、BACKEND_PORT（后端只绑 127.0.0.1，默认 8000）
docker compose up -d --build  # 默认 SQLite，不启动 ES
```

需要 Elasticsearch 时：`.env` 设 `STORAGE_BACKEND=elasticsearch`，先 `sudo sysctl -w vm.max_map_count=262144`，再 `docker compose --profile es up -d --build`（建议 4G 以上内存，首次启动 1~2 分钟）。

| 地址 | 说明 |
| --- | --- |
| `http://<IP>/` | 控制台（Docker，nginx 80，上传上限 200MB；可用 `FRONTEND_PORT` 改端口） |
| `http://<IP>:8000/` | 控制台 / API（裸机部署） |
| `http://127.0.0.1:8000/` | 后端 API（Docker 只绑回环；远程 Agent 走 nginx 的 `/api` 反代） |
| `http://127.0.0.1:8000/docs` | Swagger API 文档 |
| `http://127.0.0.1:9200` | Elasticsearch（仅本机，es profile） |

容器内已限制：`cap_drop: ALL`（C/S 架构下服务端不再需要 `NET_ADMIN`：封禁由主机 Agent 执行）、`no-new-privileges`、后端 512MB / 前端 128MB / ES 2GB 内存上限、json-file 日志轮转（10MB × 3）。

## 采集 Agent

脚本不安装 Agent，需单独部署。先取令牌：`grep AGENT_TOKEN /opt/mini-siem/.env`。

> **C/S 拆分（防火墙执行只在 Agent 端）**：Agent 除日志采集外，还通过控制通道（心跳 + 拉指令）执行服务端下发的**本机防火墙封禁/解封**并回报结果；服务端已移除本机防火墙执行代码，跨主机封禁真正作用在目标主机上。执行防火墙命令通常需要以 **root / 管理员** 身份运行 Agent；权限不足或未探测到防火墙时，指令会回报失败。同一令牌 `AGENT_TOKEN` 用于采集与控制通道。`server.control_enabled`（默认 true）与 `server.control_interval`（默认 5 秒）可调。
>
> **Agent 其他能力**：断网本地缓存（上报失败落盘 `state/outbox.jsonl`，恢复后自动补传）；本机资产与监听端口上报（心跳携带，服务端可在 Agent 列表看到）；远程配置下发（管理员调 `PUT /api/v1/admin/agents/{agent_id}/config` 设置采集源启停/采集间隔等，Agent 下轮心跳热更新）；版本上报；自升级（`POST /api/v1/admin/agents/upgrade` 下发 `{hostname,url,version,sha256}`，Agent 下载校验 sha256 后替换自身文件，重启生效）。服务端不再需要 `CAP_NET_ADMIN`（已从 `deploy/mini-siem.service` 与 `docker-compose.yml` 移除）。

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
  token: <AGENT_TOKEN>          # 取自 /opt/mini-siem/.env，留空会直接拒绝启动
  interval: 5                   # 采集间隔（秒），失败时按来源指数退避（上限 300s）
  batch_size: 500               # 单次上报上限
  timeout_seconds: 30           # 单次上报超时（5~120）
  max_bytes_per_round: 8388608  # 单轮最多读取字节数，防止日志暴涨时一次性吃满内存
  max_events_per_round: 2000    # Windows 事件单轮上限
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

> Agent 同一台主机只允许一个实例：启动时会在 `state/agent.lock` 上抢单实例锁，抢不到直接退出（退出码 3）。读到换行不完整的半行会留到下一轮，不会上报截断数据；单行超过读取预算时整行丢弃并在状态里记 `skip`。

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

**防火墙实现选择**：同一处的「防火墙实现」可选 `auto`（由各主机 Agent 自选第一个可用实现）或指定 `nftables / iptables / firewalld / ufw / windows`。指定后会随封禁/解封指令下发给目标主机的 Agent，Agent 按该实现执行；该主机未安装或不可用该实现时指令回报失败。

**负责人（operator）也可管理自己主机的防火墙**：侧边栏「个人 → 我的主机防火墙」(`/firewall`) 按负责主机范围展示 Agent 在线状态、生效封禁与指令记录；operator 可对自己负责的在线 Agent 主机下发封禁/解封，viewer 只读。管理员在同页看到全部主机；策略配置仍只有管理员可改（`/admin/firewall`，operator 访问返回 403）。

| 配置项 | 默认值 |
| --- | --- |
| 触发最低等级 | `high` |
| 封禁时长 | 1 小时（每 60 秒巡检并发解封） |
| 生效封禁上限 / 每小时上限 | 500 / 60 |
| 不封禁的 IP | 内网与回环始终排除 |

- C/S 架构下服务端不再授予 `CAP_NET_ADMIN`（`deploy/mini-siem.service` 与 `docker-compose.yml` 均已移除）；防火墙封禁由被监控主机上的 Agent 在本机执行，Agent 需要该主机的 root/管理员权限。改单元文件后需 `systemctl daemon-reload`。
- nftables 用独立表 `inet minisiem`，同时挂 input 与 forward 链；规则带 `counter`，累计丢弃数不涨说明没有流量命中（多为 NAT / SLB / 动态出口 IP 导致源地址不一致）。
- 「重新探测」会真实执行只读命令校验权限；失败原因见 `journalctl -u mini-siem -n 50 | grep 防火墙命令失败`。

## 配置（.env）

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STORAGE_BACKEND` | `sqlite` | `sqlite` / `elasticsearch` |
| `SQLITE_PATH` / `SYSTEM_DB_PATH` | `data/siem.db` / `data/system.db` | 日志库 / 账号与后台配置库 |
| `FRONTEND_DIST` | 空 | 非空且存在时由后端托管前端 |
| `ES_URL` / `ES_RETENTION_DAYS` | `http://elasticsearch:9200` / `30` | ES 地址 / 日志保留天数（两种后端都生效） |
| `AGENT_TOKEN` | 空（示例文件）/ `change-me-agent-token`（代码默认） | 采集令牌；**留空或仍是占位值时 ingest 接口一律 503**，Docker 部署为空直接拒绝启动 |
| `AGENT_INGEST_ENABLED` | `true` | 关闭后 ingest 接口返回 403，仅保留手动上传 |
| `API_TOKEN` | 空 | 第三方调用用的静态 Bearer 令牌 |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 空 | 留空则随机生成并打印一次 |
| `JWT_SECRET` / `TOKEN_EXPIRE_HOURS` | 空 / `12` | 留空则首次启动生成并持久化（Docker 部署必须显式设置）；改密会使已签发令牌立即失效 |
| `GEOIP_DB_PATH` / `GEOIP_ONLINE_FALLBACK` | 空 / `true` | 离线库路径 / 无库时是否在线解析 |
| `ALERT_COOLDOWN` / `MIN_ALERT_SEVERITY` | `300` / `low` | 合并窗口 / 最低告警等级 |
| `IP_WHITELIST` / `IGNORE_INTERNAL_SRC` | `127.0.0.1,::1` / `false` | 精确 IP 白名单 / 忽略内网源 |
| `MAX_UPLOAD_MB` / `MAX_UPLOAD_LINES` | `200` / `200000` | 上传大小 / 条数上限 |
| `CORS_ORIGINS` / `LOCAL_TIMEZONE` / `LOG_LEVEL` | `http://localhost:8080` / `Asia/Shanghai` / `INFO` | 首次部署请改成控制台实际地址；不要用 `*` |
| `SIEM_GEOIP_ALLOWED_HOSTS` | 空 | 允许在线解析访问的内网主机（逗号分隔），见下文「在线 GeoIP 的内网白名单」 |
| `OPS_DB_PATH` | `data/ops.db` | 资产 / 工单 / 漏洞 / 情报 / 合规 / 知识库 / 审计库（与 `system.db` 分离） |
| `ASSET_AUTO_DISCOVERY` | `true` | 资产自动发现开关（后台可热切换） |
| `RISK_HALF_LIFE_HOURS` | `24` | 风险分时间衰减半衰期 |
| `AUDIT_RETENTION_DAYS` | `180` | 操作审计保留天数 |

降噪、GeoIP、日志级别、上传限制等多数参数也可在「系统设置」页修改，保存即热生效；`CORS_ORIGINS`、`GEOIP_DB_PATH` 等启动项需重启。配置文件位置：裸机 `/opt/mini-siem/.env`，Docker 项目根目录 `.env`。

**改端口**：裸机重跑 `sudo SERVICE_PORT=9000 bash deploy/install.sh`；Docker 改 `.env` 的 `BACKEND_PORT` / `FRONTEND_PORT` 后 `docker compose up -d`。
**换存储**：切换 `STORAGE_BACKEND` 后重启即可，历史数据不迁移。

## 界面

控制台是「Aurora Glass」风格的单页应用：左侧玻璃岛导航、顶栏状态胶囊、卡片浮起与图表渐变。外观不是写死的——顶栏右侧的 **外观与配色** 按钮（调色板图标）打开右侧抽屉，可以实时预览并切换：

| 设置 | 说明 |
| --- | --- |
| 预设 | `星云`（暮紫，默认）、`极光`（青碧）、`熔岩`（赤铜）、`曜石`（石墨流金）、`日光`（浅色瓷白）；切换立即生效，无需刷新 |
| 主色 | 10 个推荐色 + 取色器自定义任意颜色；只改主色时强调色按色环自动配比，不会撞色 |
| 背景纹理 | 极光 / 网格 / 纯净三档，控制背景光斑与网格线 |
| 恢复默认 | 抽屉右上角的刷新图标，回到「星云 + 极光」 |

选择保存在浏览器 `localStorage`（键 `siem.theme.v2`），只影响当前浏览器；服务端与其它用户不受影响。所有颜色都会先过一遍 WCAG 对比度校验（正文 ≥4.5:1、主色按钮文字按主色明暗自动选深墨或白），换任何配色都不会出现看不清的灰字。

告警中心：

- 表头 **关联次数 / 首次发现 / 最近发现** 三列可点击排序，升序 ↔ 降序 ↔ 恢复默认三态循环；排序走服务端（`GET /api/v1/alerts?sort=count|first_seen|last_seen&order=asc|desc`），**跨页也保持顺序**，不是只排当前页。
- 行内操作是三个图标按钮（查看详情 / 标记已处理 / 关闭），悬停提示在按钮正上方，不会遮挡；也可以直接点整行进详情。
- 表格上方会显示当前排序，便于确认列表口径。

## 日常运维

| 操作 | 裸机 | Docker |
| --- | --- | --- |
| 状态 | `systemctl status mini-siem` | `docker compose ps` |
| 日志 | `journalctl -u mini-siem -f` | `docker compose logs -f backend` |
| 重启 | `systemctl restart mini-siem` | `docker compose restart backend` |
| 健康检查 | `curl 127.0.0.1:8000/api/v1/health` | 同左 |
| 升级 | 见下一节「升级（已部署的实例）」 | 同左 |

```bash
# 备份（SQLite，WAL 模式需连 -wal/-shm 一起复制）
sudo systemctl stop mini-siem
sudo cp /opt/mini-siem/data/{siem,system}.db* /root/siem-backup-$(date +%F)/
sudo systemctl start mini-siem
```

## 升级（已部署的实例）

已经跑起来的实例升级只有两步：**换代码 + 重跑部署脚本**。数据（`data/`）、配置（`.env`）和虚拟环境都在安装目录里，覆盖程序文件不会动它们。

### 裸机（install.sh 部署）

```bash
cd /root/mini-siem              # 当初 git clone 的目录（脚本里的 SRC_DIR）
sudo git pull                   # 或 git fetch && git checkout <tag/commit>
sudo bash deploy/install.sh     # 幂等重跑：备份 → 覆盖程序 → 装依赖 → 重启 → 健康检查
```

脚本自己会把这几件事做完，不需要手工介入：

| 阶段 | 行为 |
| --- | --- |
| 备份 | 先把 `${INSTALL_DIR}/data/`（SQLite 含 `-wal`/`-shm`）与 `.env` 打包到 `backups/backup-<时间戳>.tar.gz`；备份失败直接中止，不会覆盖任何文件 |
| 程序文件 | 只覆盖 `backend/app`、`requirements.txt`、`reset_admin.py` 与内置 `rules/`；`data/`、`.env`、`venv/` 原样保留 |
| 前端 | 源码比 `frontend/dist` 新时**自动重建**（`sudo REBUILD_FRONTEND=1 bash deploy/install.sh` 可强制重建）；服务器没有 Node.js 但已有旧产物时，会明确提示「本次沿用旧界面」，不会静默跳过 |
| 依赖 | 复用已有 `venv/`，按新的 `requirements.txt` 增量安装（本版新增 `defusedxml`） |
| 配置 | 保留 `.env` 现有内容，只把实际端口写回并同步到 systemd unit；`AGENT_TOKEN` 为空时会自动补随机值 |
| 服务 | 重装 unit 并重启，最后做健康检查；失败时打印 `journalctl` 最近 40 行与排查命令 |

升级后确认：

```bash
curl -s 127.0.0.1:8000/api/v1/health    # 看 version / commit 是否已更新
journalctl -u mini-siem -n 50           # 看启动有没有异常堆栈
```

页面上「系统设置 → 系统信息」也会显示版本号与提交号，可用来核对前端与后端是不是同一版。

### Docker Compose

```bash
cd /path/to/mini-siem
sudo git pull
docker compose up -d --build
```

- `data/` 与 Elasticsearch 数据在卷/绑定挂载里，重建镜像不会丢；
- `.env` 里新增的可选键（例如 `SIEM_GEOIP_ALLOWED_HOSTS`）不填也能用，走默认值；
- compose 会校验 `AGENT_TOKEN` / `JWT_SECRET` 必填，升级时不要删除已有值，否则容器起不来。

### 手工部署（不用 install.sh）

```bash
cd /path/to/mini-siem
git pull
cd backend && ../venv/bin/pip install -r requirements.txt   # 或 venv/bin/pip
cd ../frontend && npm ci && npm run build
sudo systemctl restart mini-siem
```

后端启动时会自动补新的数据表列（见下方兼容性说明），不需要手写 SQL。

### 只更新前端（后端代码没变）

```bash
cd /path/to/mini-siem/frontend && npm ci && npm run build
sudo rm -rf /opt/mini-siem/frontend/dist
sudo cp -a dist /opt/mini-siem/frontend/dist
# 后端直接托管静态文件，无需重启；浏览器按 Ctrl+F5 强制刷新即可
```

构建产物的文件名带哈希，新旧 chunk 不会互相顶替；`index.html` 本身已设为不缓存（后端 `spa_fallback` 与 `frontend/nginx.conf` 都加了 `Cache-Control: no-cache`），所以正常情况下刷新一次就能拿到新版本，只有极旧的缓存才需要 Ctrl+F5。

### 回滚

```bash
sudo systemctl stop mini-siem
sudo ls -t /opt/mini-siem/backups/                     # 找到升级前的备份
sudo tar -xzf /opt/mini-siem/backups/backup-<时间戳>.tar.gz -C /opt/mini-siem
cd /root/mini-siem && sudo git checkout <上一个提交>
sudo bash deploy/install.sh
```

`backups/` 里只有 `data/` 与 `.env`，程序文件用 `git checkout` 回到旧提交即可，两者一起才算完整回滚。

### 兼容性说明（1.5.x → 1.6.0）

| 变化 | 对升级的影响 |
| --- | --- |
| `users` 表新增 `token_version` 列 | 启动时自动 `ALTER TABLE`（幂等），无需手工迁移；已有登录态继续有效 |
| 改密后旧令牌立即失效 | 改过密码的设备需要重新登录（此前旧令牌能用到过期） |
| 初始密码未修改时读写接口返回 403 | 首次登录必须先改密；用脚本单独调用接口做自动化时要注意这一点 |
| 新增 `defusedxml` 依赖 | 由 `install.sh` 或镜像构建自动安装；手工部署请重跑 `pip install -r requirements.txt` |
| 告警列表新增可选 `sort` / `order` | 不传即保持原有「按最近发生时间倒序」行为，老调用方无需改动 |
| 前端整体换肤 | 纯前端改动，首次登录会在浏览器 `localStorage` 里写入 `siem.theme.v2`，与服务端无关 |

## GeoIP

优先读离线库：把 `GeoLite2-City.mmdb` 放到 `geoip/`，并把 `GEOIP_DB_PATH` 指到该文件。没有离线库（或未收录）时按「系统设置 → IP 定位与系统」的在线接口解析，内置 ip-api.com（默认，45 次/分钟）、ipinfo.io、高德、自定义；返回字段用点号路径映射，可点「测试解析」核对。内网与保留地址不解析，全部失败时地图留空，不影响检测。

## AI 研判（可选）

默认关闭。在「系统设置 → AI 分析」选服务商、填 Key、测试连通性后保存（密钥只存本机 `data/system.db`，接口只回掩码）。仅在「告警详情 → AI 研判」时分析**这一条**告警及其最多 5 条日志样本，结果落库、10 分钟内复用。告警描述与样本会发往你配置的第三方接口，敏感环境请用本地 Ollama 或内部网关。

**个人 AI 配置与管理员授权**：
- 每个登录账号都可以在「个人 → 我的 AI 配置」（`/my/ai`）配置自己的服务商、接口地址、模型与 API Key，并启用后用于告警研判；密钥只回掩码。
- 研判时配置的优先级：**自己的 API（启用且完整）→ 管理员全局 AI（仅管理员、或被管理员授权 `users.admin_ai=1` 的账号）→ 都没有则提示去配置自己的 API**。
- 管理员在「用户与权限」新建/编辑账号时可勾选「可使用管理员 AI」，授权该账号在未配置个人 API 时使用管理员在系统设置里配置的 API；未授权账号只能用自己的 API。
- 管理员的全局 AI 配置（`/admin/ai`）不变；个人配置接口 `/my/ai`（GET/PUT/DELETE，`/my/ai/test`）只操作当前登录账号自己的配置。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/v1/ingest`、`/ingest/raw`、`/ingest/upload` | 批量上报 / 文本推送 / 文件上传（需 Agent 令牌或登录） |
| POST | `/api/v1/auth/login`、`/auth/me`、`/auth/change-password` | 登录与会话 |
| GET | `/api/v1/logs/search`、`/logs/filters` | 日志检索与筛选项 |
| GET/PATCH | `/api/v1/alerts`、`/alerts/{id}` | 告警列表与详情 |
| POST | `/api/v1/alerts/{id}/ban`、`/alerts/{id}/analyze` | 封禁源 IP / AI 研判 |
| GET/POST/PUT/DELETE | `/api/v1/rules`、`/rules/reload`、`/rules/import-sigma` | 规则管理 |
| GET | `/api/v1/stats/overview`、`/timeline`、`/geo`、`/attackers`、`/risk`、`/forecast`、`/anomaly` | 统计、地图、风险量化、趋势预测与异常基线 |
| GET/PUT | `/api/v1/admin/settings`、`/admin/firewall`、`/admin/geoip`、`/admin/ai`、`/admin/audit` | 后台配置与操作审计 |
| GET/POST/PUT/DELETE | `/api/v1/assets`、`/assets/ignored` | 资产库与永久忽略列表 |
| GET/POST/PATCH/DELETE | `/api/v1/tickets`、`/tickets/{id}/comments` | 工单协同处置 |
| GET | `/api/v1/correlation/chains`、`/trace/impact/{ip}`、`/trace/compromised`、`/trace/timeline` | 关联分析与溯源 |
| GET/POST/DELETE | `/api/v1/intel`、`/intel/bulk`、`/intel/stats` | 威胁情报 |
| GET/POST/PATCH/DELETE | `/api/v1/vulns`、`/vulns/bulk` | 漏洞管理 |
| GET/POST | `/api/v1/compliance/baselines`、`/compliance/check`、`/compliance/results` | 配置合规 |
| GET/POST/PUT/DELETE | `/api/v1/kb` | 安全知识库 |
| GET/PUT/POST | `/api/v1/notify`、`/notify/test` | 预警通知 |
| GET/POST/PUT/DELETE | `/api/v1/response/playbooks`、`/response/runs` | 自动化响应编排 |
| GET | `/api/v1/reports`、`/reports/export` | 报表生成与导出 |
| GET | `/api/v1/health` | 健康检查 |

完整参数与响应见 `http://<IP>:8000/docs`。

## 目录结构

```
backend/
  app/{api,engine,normalize,storage,models,system}/   # 接口、规则引擎、解析、存储、模型、系统库
  app/{assets,tickets,intel,ops}/                     # 资产、工单、情报、运营台账（漏洞/合规/知识库）
  rules/{ssh_auth,web_attacks,windows_events,custom_managed}.yml
  reset_admin.py
frontend/          # React 控制台（Vite 构建产物 dist/ 不入库）
agent/             # 采集 Agent（siem_agent.py + config.example.yml）
deploy/            # install.sh + mini-siem.service
scripts/           # generate_demo_logs.py
data/
  siem.db          # 日志与告警（可切换 Elasticsearch）
  system.db        # 账号、JWT 密钥、后台配置
  ops.db           # 资产 / 工单 / 漏洞 / 情报 / 合规 / 知识库 / 审计
docker-compose.yml
ROADMAP.md         # 功能对照与后续规划
```

## 加固与性能（v1.6）

| 领域 | 变更 | 影响 |
| --- | --- | --- |
| 正则安全 | 单条正则上限 512 字符，拒绝 `(a+)+` 这类嵌套量词；编译失败只停用该规则 | 防止恶意 / 复杂正则把事件循环卡死（ReDoS） |
| Sigma 导入 | 条件展开后的合取项上限 16，超出直接报错「过于复杂」 | 复杂规则不再可能展开成 2^N 项吃光内存 |
| 在线 GeoIP | 拒绝内网 / 环回 / 保留地址，密钥打码，限流加锁，缓存改 LRU | 堵住「改配置读云元数据」的 SSRF 通道 |
| 会话 | 改密后此前的 JWT 立即失效；首登未改密时除改密接口外一律 403 | 令牌泄露后改密才真正有效，而不是再撑 12 小时 |
| 入库吞吐 | GeoIP 去重后并发 8；规则匹配移出事件循环；按 1000 条分片写库 | 大批量上传不再阻塞其它请求（500 个源 IP 的 2000 条日志：2.5s → 0.69s） |
| ES 写入 | bulk 按 500 条 / 5MB 分块，逐条检查错误并按类型汇总告警；文档 `_id` 确定性生成 | 部分失败不再被当成全部成功；重复投递 / 重试变为幂等覆盖 |
| 解析 | 支持文本上传的 Windows 事件 XML；SSH PAM 长行由二次方降为线性；`...Z` 时间按 UTC 解析 | 4625 类规则对文本 XML 也能命中；16KB 畸形行 742ms → 0.37ms；UTC 日志不再偏 8 小时 |
| EVTX | 达到 `MAX_UPLOAD_LINES` 立即停止读取，响应回传 `truncated` | 大文件不再空转解析整份，用户能看出「被截断」而非「解析失败」 |
| 前端 | 路由懒加载、搜索防抖、详情请求序号守卫、改密后自动换新令牌 | 登录页不再下载 echarts/leaflet；快速切换告警不会被旧响应覆盖 |

### 在线 GeoIP 的内网白名单

在线解析默认**拒绝**解析到内网 / 环回 / 保留地址的主机（包括 `169.254.169.254` 这类云元数据端点），后台的「测试解析」同样受此限制，以免它变成读取云元数据的通道。若确实要连内网自建的 GeoIP 服务，只能在服务端 `.env` 里显式放行：

```bash
SIEM_GEOIP_ALLOWED_HOSTS=geoip.corp.local,10.0.0.9
```

该变量只能通过部署端环境变量设置，后台界面写不进去，普通管理员无法借此绕过校验。

### 令牌与改密

登录令牌里带账号的「令牌版本号」。修改密码会让版本号 +1，此前签发的所有 JWT 立刻失效，所以改密接口会直接返回新令牌，避免把当前会话自己踢下线。同一账号在其它浏览器 / 脚本里的旧令牌需要重新登录。首次登录（使用启动日志里打印的随机密码）时，除 `/auth/me` 与改密接口外，所有接口都返回 403，必须先在页面上改密——这一条由服务端强制，绕不过去。

### 已知限制

- `starlette 0.38.6`（`fastapi 0.115.0` 的依赖）受 CVE-2024-47874（multipart 表单内存消耗）与 CVE-2025-54121 影响。修复需要 `fastapi>=0.115.3`，离线环境请在联网机器上 `pip download` 后同步升级。
- AI 密钥以明文存放在 `data/system.db`，接口只回掩码；建议 `data/` 目录权限收紧到 700。
- 前端令牌存在 `localStorage`（改 httpOnly Cookie 需要后端增加 CSRF 防护，暂未改）。
- 新主题用到 CSS `color-mix()` 与 `:focus-visible`，需要 Chrome/Edge 111+、Safari 16.2+、Firefox 113+；更旧的浏览器会退化成半透明底色，不影响功能。

## 常见问题

**日志进不来 / 检索为空**：先用 `curl 127.0.0.1:8000/api/v1/health` 确认 `storage:true`；再看 Agent 是否报 `Permission denied`（日志文件不可读）或 `Connection refused`（端口 / 地址错）。历史日志不会自动补采，需用 `/ingest/raw` 或页面导入，且只能查到保留期内的数据。

**来源类型下拉只有一种**：该列表来自库中现有数据（近 30 天），没有对应类型入库就不会出现。

**告警不出现**：频率类规则需达到阈值（如 300 秒内 5 次）；确认 `MIN_ALERT_SEVERITY` 没有把等级过滤掉。

**自动封禁不生效**：依次确认总开关、演练模式、最低等级、规则白名单、IP 是否内网 / 回环，再看「重新探测」是否提示权限不足。

**上传报 413**：调大「系统设置 → 文件上传」的 `max_upload_mb`；Docker 另有一层 nginx 限制（500MB），改后需重建 frontend 镜像。

**ES 起不来**：确认 `vm.max_map_count=262144`、内存 ≥ 4G，或调小 `ES_HEAP`，也可改回 SQLite。

**时间不对**：服务时区 `TZ=Asia/Shanghai`，前端按浏览器时区展示；被采集主机时区需与 `LOCAL_TIMEZONE` 一致，否则时段规则会误判。带 `Z` 结尾的 ISO 时间按 UTC 解析，会被正确换算成本地时间。

**导入 Sigma 报「条件组合展开后达 N 条规则，过于复杂」**：该规则的条件展开成析取范式后超过 16 项，继续展开会占满内存（2^20 项约 400MB）。请把它的 `condition` 拆成多条规则，或简化 `and`/`or` 组合。

**在线解析提示「地址不安全」**：目标主机只解析到内网 / 回环 / 保留地址，属于有意拦截（防 SSRF）。确认要用内网自建服务时，在服务端 `.env` 设置 `SIEM_GEOIP_ALLOWED_HOSTS` 后重启。

**改完密码其它设备掉线**：这是预期行为。改密会作废此前签发的所有 JWT，其它浏览器或脚本需用新密码重新登录。

**上传 EVTX 只入库了一部分**：文件事件数超过 `MAX_UPLOAD_LINES` 时会在上限处停止读取，响应里的 `truncated` 为 `true`。调大该上限或按时间切片导出后分次上传。

**版本号**：`1.6.0+a1b2c3d`，发版号 + git 短哈希（有未提交改动带 `.dirty`），可用 `APP_VERSION` 覆盖。

## 安全与卸载

1. 首次登录立即改密（服务端会强制）；修改 `AGENT_TOKEN`；仅在需要时设 `API_TOKEN`。
2. 生产环境前置 HTTPS 或仅内网 / VPN 暴露；ES 端口保持 `127.0.0.1`；把 `CORS_ORIGINS` 改成控制台的实际地址。
3. Agent 上报走内网或专用通道；关注磁盘水位（`siem.db-wal`）。
4. 开启自动封禁前先演练，确认不会误封合作方 / CDN 出口 IP。
5. 收紧 `data/` 权限（`chmod 700`）：AI 密钥、JWT 密钥都在这里，AI 密钥为明文存储。
6. 升级 `fastapi` 以修掉 starlette 已知 CVE（见「加固与性能 → 已知限制」）。

### 平台内置的安全防护

| 攻击面 | 防护措施 |
| --- | --- |
| **鉴权** | 120 条 API 路由仅 4 条公开（登录 / 改密 / 健康检查）；JWT 显式限定 HS256，`alg=none` 与算法混淆均无效；改密后旧令牌立即作废 |
| **SQL 注入** | 所有查询值走参数绑定；排序 / 聚合字段只接受白名单映射，非法值回落到默认 |
| **路径穿越** | SPA 静态回退用 `is_relative_to` 校验；规则 ID 限 `[a-z0-9_-]{1,63}`；规则文件名为固定值 |
| **XSS** | 前端不使用 `dangerouslySetInnerHTML`，所有用户输入走 React 文本插值 |
| **CSRF** | 鉴权走 `Authorization` 头，不使用 Cookie，天然免疫 |
| **暴力破解** | 登录失败按账号与 IP 双维度限流，约 5 次后返回 429 |
| **SSRF** | 在线 GeoIP 与通知 Webhook 均拒绝内网 / 环回 / 云元数据地址；只允许 http/https；多地址解析时任一为内网即拒绝。自建内网服务通过 `SIEM_GEOIP_ALLOWED_HOSTS` / `SIEM_NOTIFY_ALLOWED_HOSTS` 放行 |
| **传输安全** | 出站 HTTPS 请求校验证书，不关闭 TLS 验证 |
| **点击劫持** | 响应头带 `X-Frame-Options: SAMEORIGIN` 与 CSP `frame-ancestors 'self'` |
| **内容嗅探** | 响应头带 `X-Content-Type-Options: nosniff` |
| **正则 DoS** | 规则正则做静态风险检查（长度上限 + 量词嵌套检测），拒绝后才编译 |
| **敏感信息** | 审计日志对密码 / 令牌 / 密钥整值打码；AI 密钥与 SMTP 密码回显时打码 |
| **密码存储** | PBKDF2-SHA256，20 万次迭代，随机盐 |

> 未设置 `Strict-Transport-Security`（HSTS）：本项目常见内网 HTTP 部署，强制 HSTS 会把用户挡在门外；
> 若前面有 nginx 并已启用 HTTPS，建议在 nginx 层添加。

```bash
# 裸机
sudo systemctl disable --now mini-siem
sudo rm -rf /opt/mini-siem /etc/systemd/system/mini-siem.service && sudo systemctl daemon-reload && sudo userdel minisiem

# Docker
docker compose down        # 保留数据
docker compose down -v     # 连同数据卷一起删除
```
