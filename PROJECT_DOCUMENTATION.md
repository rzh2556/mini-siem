# Mini SIEM 项目文档

> 版本：v1.6.0  
> 生成日期：2026-12-15

---

## 目录

1. [项目概述](#1-项目概述)
2. [系统架构](#2-系统架构)
3. [核心功能](#3-核心功能)
4. [技术栈](#4-技术栈)
5. [模块详解](#5-模块详解)
6. [部署方案](#6-部署方案)
7. [API 接口](#7-api-接口)
8. [安全设计](#8-安全设计)
9. [开发与测试](#9-开发与测试)
10. [版本管理](#10-版本管理)

---

## 1. 项目概述

**Mini SIEM** 是一个轻量级的 SIEM（Security Information and Event Management，安全信息与事件管理）平台，用于**日志采集、威胁检测、告警聚合、攻击地图可视化、自动化响应编排与安全运营**。

### 1.1 设计目标

- **低资源占用**：默认使用 SQLite 零依赖存储，2GB 内存即可运行完整功能
- **开箱即用**：Docker Compose 一键部署，5 分钟上线
- **持续检测**：支持 Sigma 规则（社区标准）与自定义 YAML 规则
- **实时联动**：Agent 实时采集 → 规则匹配 → 告警聚合 → 防火墙封禁 → 通知推送 → 工单流转
- **可扩展**：预留 Elasticsearch 后端（可选）、AI 研判、多通知渠道等扩展点

### 1.2 适用场景

- 中小企业安全日志集中管理与告警
- 开发运维环境的安全态势监控
- 等保合规的日志留存与审计
- 个人/团队的安全研究实验平台

---

## 2. 系统架构

### 2.1 整体架构图

```
┌─────────────────────────────────────────────────────────────────┐
│                        用户浏览器                                │
│                   http://localhost:80                            │
└──────────────────────────┬──────────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────────┐
│  frontend (Nginx)                                                │
│  • SPA 静态资源托管 (React + Ant Design + ECharts + Leaflet)      │
│  • /api 反向代理 → backend:8000                                  │
└──────────────────────────┬───────────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────────┐
│  backend (FastAPI + Uvicorn)                端口: 8000           │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐           │
│  │ API 层   │ │ 归一化层 │ │ 检测引擎 │ │ 响应编排 │           │
│  │ 19 个路由│ │ 11 种格式│ │ 规则匹配 │ │ 剧本执行 │           │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘           │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐           │
│  │ 存储层   │ │ 告警聚合 │ │ GeoIP    │ │ 防火墙   │           │
│  │ SQLite/ES│ │ 降噪去重 │ │ 地理位置 │ │ 联动封禁 │           │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘           │
└──────────────────────────┬───────────────────────────────────────┘
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
      ┌──────────┐ ┌──────────┐ ┌──────────┐
      │ Agent    │ │ 文件上传 │ │ API 推送 │
      │ (Python) │ │ (Web UI) │ │ (HTTP)   │
      └──────────┘ └──────────┘ └──────────┘
```

### 2.2 组件清单

| 组件 | 技术 | 职责 |
|------|------|------|
| **frontend** | React 18 + TypeScript + Ant Design 5 + Vite 5 | Web 管理界面，16 个功能页面 |
| **backend** | Python 3 + FastAPI + Uvicorn | API 服务、日志采集接收、规则检测引擎 |
| **agent** | Python 3 标准库（可选 pywin32） | 采集主机日志/Windows 事件日志并上报 |
| **elasticsearch** | ES 8.15（可选 profile） | 大规模日志存储与全文检索 |
| **nginx** | nginx:alpine | SPA 托管 + API 反向代理 + gzip |

---

## 3. 核心功能

### 3.1 日志采集

| 功能 | 说明 |
|------|------|
| **Agent 实时采集** | Python Agent 采集 Linux 日志文件（tail -f 模式）与 Windows 事件日志（pywin32） |
| **Web 上传** | 支持 .log / .txt / .csv / .evtx 文件上传解析，最大 200MB/20 万行 |
| **API 推送** | 提供 RESTful 采集接口，支持第三方脚本/设备 HTTP 推送 |
| **多格式归一化** | 支持 11 种日志来源类型（见下表） |

#### 支持的日志来源类型

| 来源类型 | 说明 |
|----------|------|
| `nginx` | Nginx 访问日志（combined/simple/error） |
| `apache` | Apache HTTP Server 日志 |
| `ssh` | SSH 认证日志（Linux auth.log） |
| `windows` | Windows 安全/系统事件日志（.evtx 或结构化字段） |
| `syslog` | 通用系统日志（支持 RFC 3164/5424） |
| `linux` | Linux 系统/审计日志（auditd） |
| `firewall` | 防火墙日志：iptables/ufw/pfsense/华为/思科 ACL |
| `ids` | 入侵检测告警：Snort/Suricata |
| `vpn` | VPN 与堡垒机登录日志 |
| `waf` | Web 应用防火墙日志 |
| `cef` | 通用 CEF 格式（ArcSight 系安全设备） |
| `leef` | 通用 LEEF 格式（QRadar 系安全设备） |

### 3.2 威胁检测

| 功能 | 说明 |
|------|------|
| **规则引擎** | 支持 `match`（匹配型）、`threshold`（频率阈值型）、`first_seen`（首次出现型）三类规则 |
| **Sigma 规则** | 兼容社区 Sigma 规则格式，支持 YAML 导入、condition 表达式、字段映射与 DNF 拆解 |
| **自定义规则** | Web UI 在线创建/编辑 YAML 规则，支持正则、等值、包含、大小比较、in/not_in 等条件 |
| **时间窗规则** | 按本地时区判定事件是否落在特定时段内/外（如非工作时间登录） |
| **威胁情报匹配** | 内存 IOC 索引（IP/域名/URL/Hash/User-Agent）实时对比，命中提升风险分 |
| **异常行为检测** | 无监督统计基线：登录时段、频率、来源多样性异常，结果作为线索标注 |
| **关联分析** | 按攻击阶段（探测→执行→横向→持久化→凭据→利用→破坏）串联孤立告警为攻击链 |
| **风险评分** | 威胁等级 × 资产重要性 × 时间衰减 × 命中次数 → 0~100 风险分，实时动态更新 |

### 3.3 告警聚合与降噪

- **冷却窗口合并**：同规则 + 同分组在冷却期内合并为一条告警（累加命中次数）
- **白名单抑制**：全局/规则级 IP 白名单，内网地址可选抑制
- **等级过滤**：可设置最低告警等级阈值
- **未来时间钳制**：防御时间戳注入，防止攻击者操控冷却窗口
- **静默规则**：临时放行已知安全测试来源，告警入库但不通知/不执行剧本

### 3.4 自动化响应编排

| 原子动作 | 说明 |
|----------|------|
| `ban_ip` | 联动操作系统防火墙封禁源 IP |
| `unban_ip` | 解封指定 IP |
| `create_ticket` | 自动创建工单（同一告警幂等跳过） |
| `notify` | 推送到 Webhook/邮件/钉钉/企业微信 |
| `tag_alert` | 给告警追加自定义标签 |
| `close_alert` | 自动关闭低风险告警 |
| `webhook` | 调用外部系统（SOAR/EDR）接口 |
| `wait` | 等待指定秒数（编排时序控制） |

剧本支持：触发条件（风险等级/分数/规则/主机/仅实时告警）、冷却、演练模式（dry_run）、失败隔离。

### 3.5 防火墙联动

- 自动探测本机防火墙：**nftables** > **firewalld** > **ufw** > **iptables** > **Windows 防火墙**
- 只对 Agent 实时采集触发（历史日志/文件上传不封禁）
- 支持演练模式（dry_run）：先记录不做真实操作
- 内网/回环/链路本地 IP 永不下发命令
- 到期自动解封 + 防火墙重载后自动核对补回
- 支持速率限制：活跃封禁上限、每小时上限

### 3.6 安全运营功能

| 功能 | 说明 |
|------|------|
| **资产管理** | 自动发现 + 手工录入，主机名→属性（IP/OS/重要性/部门/责任人） |
| **工单管理** | 创建/指派/流转（开→处理中→复核→关闭），关联告警与资产 |
| **漏洞管理** | 记录/追踪漏洞生命周期（发现→评估→修复→验证→忽略），支持批量导入/导出 |
| **配置合规** | 预设基线检查（等保/Linux/CIS），自动比对历史告警与资产状态 |
| **威胁情报** | IOC 录入/批量导入，内存索引实时匹配，TTL 过期自动清理 |
| **知识库** | 安全事件处置经验沉淀，Markdown 富文本 |
| **操作审计** | 所有写操作（POST/PUT/PATCH/DELETE）自动记录，支持按用户/IP/路径检索 |
| **报表中心** | 安全周报/月报自动生成，含告警趋势、Top 攻击者、风险分布 |

### 3.7 AI 告警分析

- 支持 **DeepSeek / OpenAI / 通义千问 / Anthropic Claude / 本地 Ollama** 等大模型
- 管理员点击"AI 分析"时才调用（非自动，成本可控）
- 输出结构化研判：结论/判断依据/攻击链推测/处置建议/建议排查字段
- 并发闸门限制（最多 2 个同时分析），防止刷爆额度
- 密钥掩码存储，API Key 绝不进日志

### 3.8 可视化

- **仪表盘**：核心指标（总日志/告警/规则命中）、趋势图、分布图、Top 排行，30 秒自动刷新
- **攻击地图**：Leaflet 世界地图按源 IP 地理定位实时展示攻击来源
- **大屏展示**：独立投屏页面（无侧边导航），适合 SOC 大屏
- **趋势预测**：历史数据拟合 + 短期预测曲线

---

## 4. 技术栈

### 4.1 后端

| 技术 | 版本 | 用途 |
|------|------|------|
| **Python** | 3.11+ | 主语言 |
| **FastAPI** | 0.115.0 | Web 框架，异步支持 |
| **Uvicorn** | 0.30.6 | ASGI 服务器 |
| **Pydantic** | 2.9.2 | 数据模型与验证 |
| **Elasticsearch** | 8.15.0 | 可选存储后端（默认 SQLite） |
| **PyYAML** | 6.0.2 | YAML 规则文件解析 |
| **httpx** | 0.27.2 | 异步 HTTP 客户端（AI/通知/GeoIP 外呼） |
| **PyJWT** | 2.9.0 | JWT 令牌签发与验证 |
| **python-evtx** | 0.7.4 | Windows .evtx 日志文件解析 |
| **defusedxml** | 0.7.1 | XML 安全解析 |
| **geoip2** | 4.8.0 | MaxMind GeoIP 离线库 |
| **tzdata** | 2024.2 | IANA 时区数据库 |

### 4.2 前端

| 技术 | 版本 | 用途 |
|------|------|------|
| **React** | 18.3.1 | UI 框架 |
| **TypeScript** | 5.6.3 | 类型安全 |
| **Vite** | 5.4.10 | 构建工具 |
| **Ant Design** | 5.21.6 | UI 组件库 |
| **ECharts** | 5.5.1 | 图表渲染 |
| **Leaflet** | 1.9.4 + react-leaflet 4.2.1 | 交互式地图 |
| **Axios** | 1.7.7 | HTTP 请求 |
| **dayjs** | 1.11.13 | 日期处理 |
| **React Router** | 6.27.0 | SPA 路由 |

### 4.3 基础设施

| 技术 | 用途 |
|------|------|
| **Docker + Docker Compose** | 容器化编排部署 |
| **Nginx** | 前端静态资源托管 + /api 反向代理 |
| **Elasticsearch** | 可选日志存储（需额外启用 es profile） |
| **SQLite** | 默认存储后端（零依赖） |

---

## 5. 模块详解

### 5.1 项目目录结构

```
mini-siem/
├── docker-compose.yml         # 一键部署编排（frontend + backend + 可选 ES）
├── agent/
│   └── siem_agent.py          # 采集 Agent（Linux 日志 + Windows 事件）
├── backend/
│   ├── Dockerfile             # 后端容器构建
│   ├── requirements.txt       # Python 依赖
│   ├── pytest.ini             # 测试配置
│   ├── reset_admin.py         # 管理员密码重置工具
│   ├── rules/                 # 检测规则 YAML 目录（挂载热加载）
│   │   ├── windows_events.yml
│   │   ├── ssh_auth.yml
│   │   ├── web_attacks.yml
│   │   └── custom_managed.yml
│   ├── app/
│   │   ├── __init__.py        # 包定义 + 版本号
│   │   ├── main.py            # FastAPI 应用入口、组件装配、生命周期
│   │   ├── config.py          # 全局配置（环境变量 → pydantic Settings）
│   │   ├── state.py           # 全局单例状态容器
│   │   ├── version.py         # 版本信息（语义版本 + git 哈希）
│   │   ├── api/               # 19 个 API 路由模块
│   │   │   ├── auth.py        # 登录 / 修改密码
│   │   │   ├── ingest.py      # Agent 上报 / 文件上传 / EVTX 解析
│   │   │   ├── logs.py        # 日志检索 / 统计 / 批量删除
│   │   │   ├── alerts.py      # 告警列表 / 详情 / 状态更新 / AI 分析
│   │   │   ├── rules.py       # 规则 CRUD / Sigma 导入 / 格式帮助
│   │   │   ├── stats.py       # 仪表盘统计 / 趋势 / 地理分布 / 预测
│   │   │   ├── admin.py       # 系统设置 / 防火墙配置 / GeoIP / AI 配置
│   │   │   ├── assets.py      # 资产 CRUD / 统计 / 忽略列表
│   │   │   ├── tickets.py     # 工单 CRUD / 流转 / 统计
│   │   │   ├── trace.py       # 关联分析 / 攻击链 / 溯源 / 影响范围
│   │   │   ├── intel.py       # 情报 IOC 录入 / 批量导入 / 统计
│   │   │   ├── vulns.py       # 漏洞 CRUD / 批量导入 / 导出
│   │   │   ├── compliance.py  # 合规检查 / 基线结果
│   │   │   ├── kb.py          # 知识库文章 CRUD
│   │   │   ├── notify.py      # 通知渠道配置 / 测试
│   │   │   ├── reports.py     # 报表生成
│   │   │   ├── response.py    # 响应剧本 CRUD / 执行记录
│   │   │   ├── silence.py     # 静默规则 CRUD / 统计
│   │   │   └── utils.py       # 认证依赖 / 辅助工具
│   │   ├── engine/            # 核心检测引擎
│   │   │   ├── pipeline.py    # 采集管道：归一化→GeoIP→情报→匹配→聚合→落库
│   │   │   ├── matcher.py     # 规则匹配引擎（正则/条件/时间窗/ReDoS 防护）
│   │   │   ├── aggregator.py  # 告警聚合、降噪、风险评分
│   │   │   ├── rule_loader.py # 规则 YAML 加载、版本追踪、热加载
│   │   │   ├── sigma.py       # Sigma 规则转换器（condition 表达式→DNF→内部规则）
│   │   │   ├── geoip.py       # IP 地理位置解析（离线 + 在线）
│   │   │   ├── firewall.py    # 防火墙联动（nftables/firewalld/ufw/iptables/WinFW）
│   │   │   ├── ai.py          # AI 分析模块（大模型调用 + 并发闸门）
│   │   │   ├── response.py    # 自动化响应编排引擎
│   │   │   ├── correlation.py # 关联分析：攻击链/溯源/影响范围
│   │   │   ├── anomaly.py     # 异常行为基线检测
│   │   │   ├── risk.py        # 风险评分模型
│   │   │   ├── notify.py      # 通知调度器（Webhook/邮件/钉钉/企微）
│   │   │   ├── silence.py     # 告警静默规则引擎
│   │   │   ├── forecast.py    # 趋势预测（指数平滑）
│   │   │   └── __init__.py
│   │   ├── normalize/         # 日志归一化
│   │   │   ├── parsers.py     # 文本日志解析（Nginx/Apache/SSH/Syslog/Firewall 等）
│   │   │   └── evtx_parser.py # Windows .evtx 事件日志解析
│   │   ├── storage/           # 存储层
│   │   │   ├── sqlite_client.py  # SQLite 实现
│   │   │   └── es_client.py      # Elasticsearch 实现
│   │   ├── system/            # 系统模块
│   │   │   ├── store.py       # 系统库（账号/密钥/配置持久化）
│   │   │   ├── audit.py       # 操作审计存储
│   │   │   ├── audit_middleware.py  # HTTP 审计中间件
│   │   │   ├── security_headers.py  # 安全响应头中间件
│   │   │   ├── env_file.py    # .env 文件工具
│   │   │   └── __init__.py
│   │   ├── assets/            # 资产管理
│   │   │   ├── store.py       # 资产 CRUD 存储
│   │   │   └── discovery.py   # 自动发现调度器
│   │   ├── tickets/           # 工单存储
│   │   ├── intel/             # 情报存储
│   │   ├── ops/               # 运营数据存储（漏洞/合规/知识库/报表）
│   │   ├── models/
│   │   │   └── schemas.py     # 全部 Pydantic 数据模型（943 行）
│   │   └── utils/
│   │       ├── net.py         # IP 校验、内网判断
│   │       └── outbound.py    # 出站 URL SSRF 防护
│   └── tests/                 # 后端测试
│       ├── conftest.py
│       ├── test_sigma.py
│       ├── test_rule_loader.py
│       ├── test_sqlite_client.py
│       ├── test_matcher.py
│       ├── test_parsers.py
│       └── test_api_utils.py
├── frontend/
│   ├── Dockerfile             # 前端构建容器（node:20 + nginx:alpine）
│   ├── package.json           # 依赖与脚本
│   ├── nginx.conf             # Nginx 配置（SPA fallback + /api 反代 + gzip）
│   ├── index.html             # Vite 入口 HTML
│   ├── src/
│   │   ├── main.tsx           # React 入口
│   │   ├── App.tsx            # 路由表（lazy + Suspense 分包加载）
│   │   ├── api/               # API 调用层（endpoints / types / constants）
│   │   ├── components/        # 通用组件
│   │   │   ├── AppLayout.tsx          # 整体布局（侧边导航 + 顶栏）
│   │   │   ├── RequireAuth.tsx        # 登录守卫
│   │   │   ├── AttackMap.tsx          # Leaflet 攻击地图
│   │   │   ├── StatCard.tsx           # 统计卡片
│   │   │   ├── SeverityTag.tsx        # 严重等级标签
│   │   │   ├── AlertDetailDrawer.tsx  # 告警详情抽屉
│   │   │   ├── RuleEditModal.tsx      # 规则编辑弹窗
│   │   │   ├── SigmaImportModal.tsx   # Sigma 导入弹窗
│   │   │   ├── RuleFormatHelpDrawer.tsx  # 规则格式帮助
│   │   │   ├── AssetDrawer.tsx        # 资产详情抽屉
│   │   │   ├── AssetEditModal.tsx     # 资产编辑弹窗
│   │   │   ├── UploadLogModal.tsx     # 日志上传弹窗
│   │   │   ├── ThemeStudio.tsx        # 主题/换肤
│   │   │   ├── AISettingsCard.tsx     # AI 配置卡片
│   │   │   ├── FirewallSettingsCard.tsx # 防火墙配置卡片
│   │   │   ├── GeoSettingsCard.tsx    # GeoIP 配置卡片
│   │   │   ├── NotifySettingsCard.tsx # 通知配置卡片
│   │   │   ├── AuditLogCard.tsx       # 审计日志组件
│   │   │   └── ChangePasswordModal.tsx # 修改密码弹窗
│   │   ├── pages/             # 业务页面
│   │   │   ├── Dashboard.tsx      # 仪表盘
│   │   │   ├── AttackMapPage.tsx  # 攻击地图
│   │   │   ├── Alerts.tsx         # 告警列表
│   │   │   ├── Logs.tsx           # 日志检索
│   │   │   ├── Rules.tsx          # 规则管理
│   │   │   ├── Assets.tsx         # 资产管理
│   │   │   ├── Tickets.tsx        # 工单管理
│   │   │   ├── Trace.tsx          # 关联溯源
│   │   │   ├── Intel.tsx          # 威胁情报
│   │   │   ├── Vulnerabilities.tsx # 漏洞管理
│   │   │   ├── Compliance.tsx     # 配置合规
│   │   │   ├── Knowledge.tsx      # 知识库
│   │   │   ├── Reports.tsx        # 报表
│   │   │   ├── Response.tsx       # 响应剧本
│   │   │   ├── Screen.tsx         # 大屏展示
│   │   │   ├── Silence.tsx        # 静默规则
│   │   │   ├── AdminSettings.tsx  # 系统设置
│   │   │   └── Login.tsx          # 登录页
│   │   ├── theme/             # 主题系统
│   │   │   └── ThemeProvider.tsx
│   │   ├── styles/
│   │   │   └── global.css
│   │   └── utils/
│   │       └── format.ts         # 数字/时间格式化
│   └── dist/                  # 构建产物
├── data/                      # 运行时数据目录（Docker volume 挂载）
├── geoip/                     # GeoIP 离线库目录
├── scripts/
│   └── generate_demo_logs.py  # 演示日志生成脚本
├── sigma-master/              # Sigma 社区规则仓库（参照）
└── backups/                   # 历史代码备份
```

### 5.2 核心数据流

```
┌─────────┐
│ Agent   │  POST /api/v1/ingest  {host, source_type, events: [{raw, fields}]}
│ 文件上传│  POST /api/v1/ingest/upload  multipart/form-data
│ API推送 │  POST /api/v1/ingest/raw  {host, source_type, lines: [...]}
└────┬────┘
     ▼
┌─────────────┐
│ 1. 归一化    │  parsers.py: 原始文本 → LogEvent（11 种格式）
│    + EVTX    │  evtx_parser.py: Windows .evtx → LogEvent
└─────┬───────┘
      ▼
┌─────────────┐
│ 2. 资产发现  │  旁路：首次出现的主机名自动注册为资产
└─────┬───────┘
      ▼
┌─────────────┐
│ 3. GeoIP     │  并发解析源 IP 地理位置（先离线库、也可先在线、可 fallback）
└─────┬───────┘
      ▼
┌─────────────┐
│ 4. 情报匹配  │  IOC 内存索引实时比对，命中打标签 + 风险加成
└─────┬───────┘
      ▼
┌─────────────┐
│ 5. 规则匹配  │  多线程 regex + 条件判断（all_of / any_of / time_window）
└─────┬───────┘
      ▼
┌─────────────┐
│ 6. 告警聚合  │  白名单抑制 / 等级过滤 / 阈值计数 / 冷却合并 / 风险评分
└─────┬───────┘
      ▼
┌─────────────┐
│ 7. 落库      │  SQLite / Elasticsearch 写入日志 + 告警
└─────┬───────┘
      ▼
┌─────────────┐
│ 8. 旁路      │  防火墙封禁 / 通知推送 / 响应剧本 / 静默判断（后台任务）
└─────────────┘
```

### 5.3 Agent 数据采集

采集 Agent（`agent/siem_agent.py`）是纯 Python 3.8+ 标准库实现的独立进程：

- **Linux 日志**：按状态文件记录偏移量，tail -f 增量采集；支持日志轮转（截断/inode 变化检测）
- **Windows 事件**：通过 pywin32 读取安全/系统事件日志（增量拉取）
- **可靠性**：上报成功后才推进游标；服务端不可达时下轮从同一位置重试（不丢日志）
- **安全性**：单实例锁文件；Token 认证；敏感信息不进入日志
- **容错**：指数退避（每个源独立）、单批超限自动拆半重发、单轮字节数上限

---

## 6. 部署方案

### 6.1 快速部署（Docker Compose）

```bash
# 1. 配置环境
cp .env.example .env
# 编辑 .env：设置 AGENT_TOKEN 和 JWT_SECRET 为随机强密钥

# 2. 启动服务（默认 SQLite 模式，< 2GB 内存）
docker compose up -d --build

# 3. 如需 Elasticsearch 全文检索
docker compose --profile es up -d --build
```

### 6.2 服务端口

| 服务 | 端口 | 说明 |
|------|------|------|
| frontend (Nginx) | 80 | Web 控制台入口 |
| backend (FastAPI) | 8000 | 仅绑定 127.0.0.1，通过 nginx 反代对外 |
| elasticsearch | 9200 | 可选，仅绑定 127.0.0.1 |

### 6.3 环境变量关键配置

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `STORAGE_BACKEND` | `sqlite` | 存储后端：sqlite / elasticsearch |
| `AGENT_TOKEN` | **必填** | Agent 上报认证令牌 |
| `JWT_SECRET` | **必填** | 登录会话签名密钥 |
| `ADMIN_USERNAME` | `admin` | 管理员账号 |
| `ADMIN_PASSWORD` | 随机生成 | 首次启动时打印在日志中 |
| `ES_RETENTION_DAYS` | `30` | 日志保留天数 |
| `ALERT_COOLDOWN` | `300` | 告警冷却窗口（秒） |
| `RULES_RELOAD_INTERVAL` | `60` | 规则热加载检查间隔（秒） |

---

## 7. API 接口

所有 API 前缀：`/api/v1`

### 7.1 接口列表

| 路由前缀 | 认证方式 | 功能 |
|----------|----------|------|
| `/auth` | 公开 | 登录、修改密码 |
| `/ingest` | Agent Token / API Token | 日志采集上报、文件上传 |
| `/logs` | JWT（登录态） | 日志检索、统计、批量删除 |
| `/alerts` | JWT | 告警列表、详情、状态更新、AI 分析 |
| `/rules` | JWT | 规则 CRUD、Sigma 导入、格式帮助 |
| `/stats` | JWT | 仪表盘统计、趋势、地理分布、预测 |
| `/admin` | JWT（管理员） | 系统设置、防火墙/GeoIP/AI 配置 |
| `/assets` | JWT | 资产 CRUD、统计、忽略列表 |
| `/tickets` | JWT | 工单 CRUD、流转、统计 |
| `/trace` | JWT | 关联分析、攻击链、溯源、影响范围 |
| `/intel` | JWT | IOC 录入、批量导入、统计 |
| `/vulns` | JWT | 漏洞 CRUD、批量导入 |
| `/compliance` | JWT | 合规检查、基线结果 |
| `/kb` | JWT | 知识库文章 CRUD |
| `/notify` | JWT | 通知渠道配置、测试 |
| `/reports` | JWT | 报表生成 |
| `/response` | JWT | 响应剧本 CRUD、执行记录 |
| `/silence` | JWT | 静默规则 CRUD、统计 |
| `/health` | 公开 | 健康检查（存储状态、规则加载数） |

### 7.2 认证模式

| 模式 | 适用场景 | 传递方式 |
|------|----------|----------|
| **JWT** | Web UI 登录 | `Authorization: Bearer <token>`，12 小时过期 |
| **Agent Token** | Agent 采集上报 | `Authorization: Bearer <agent_token>` |
| **API Token** | 第三方脚本/设备 | `Authorization: Bearer <api_token>`（可选启用） |

---

## 8. 安全设计

### 8.1 认证与鉴权

- JWT 签名密钥在首次启动时随机生成并持久化（非弱默认值）
- 管理员初始密码随机生成并在日志中打印一次（首次登录强制修改）
- Agent Token / API Token 独立于管理后台登录
- 所有 Agent/API 认证失效时返回 401，不泄露系统是否存在

### 8.2 SSRF 防护

- 所有出站请求（GeoIP 在线查询、Webhook 通知、AI 模型调用）必须经过 URL 校验
- 默认拒绝内网地址；可通过 `SIEM_NOTIFY_ALLOWED_HOSTS` / `SIEM_GEOIP_ALLOWED_HOSTS` 白名单放行自建服务
- Webhook 剧本动作同样受 SSRF 校验约束

### 8.3 命令注入防护

- 防火墙命令全部以参数数组执行（不经过 shell）
- IP 地址一律先经 `ipaddress` 库校验，内网/回环地址永不写入防火墙
- Windows netsh 封禁规则使用固定前缀命名

### 8.4 ReDoS 防护

- 规则正则表达式在编译前做静态安全审查：长度上限（512 字符）、拒绝量词嵌套（如 `(a+)+`）
- 恶意正则在规则加载阶段被拒绝并报告，不会进入运行时匹配

### 8.5 容器安全

- `cap_drop: ALL` + `no-new-privileges:true`（后端）
- 后端 8000 端口仅绑定 127.0.0.1，公网访问通过 nginx
- 不对外暴露 9200（ES）端口
- 日志轮转上限（10MB × 3 文件），防止容器磁盘写满

### 8.6 操作审计

- 所有写 HTTP 操作（POST/PUT/PATCH/DELETE）自动审计
- 记录：时间、用户、动作、路径、状态码、IP、User-Agent、详情
- 按保留期（默认 180 天）自动清理

---

## 9. 开发与测试

### 9.1 启动开发环境

```bash
# 后端
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload

# 前端
cd frontend
npm install
npm run dev
```

### 9.2 运行测试

```bash
cd backend
pytest
```

测试覆盖：
- Sigma 规则转换测试
- 规则加载器测试
- 规则匹配引擎测试
- 日志解析器测试
- API 工具函数测试
- SQLite 存储客户端测试

### 9.3 演示日志生成

```bash
python scripts/generate_demo_logs.py
```

---

## 10. 版本管理

- 语义化版本：`MAJOR.MINOR.PATCH`（当前 v1.6.0）
- 版本号定义在 `backend/app/__init__.py` 的 `__version__`
- 运行时自动附加 git 短哈希与提交日期（如 `v1.6.0+a11ff8a`）
- 容器/压缩包部署时可通过 `APP_VERSION` 环境变量显式指定
- 规则目录自动检测文件变更，60 秒内热加载（无需重启服务）