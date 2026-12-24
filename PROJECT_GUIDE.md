
mini-siem/
├── backend/            # 后端服务：FastAPI 应用、检测引擎、存储、API
├── frontend/           # 前端 SPA：React + TypeScript + Ant Design
├── agent/              # 采集端 Agent：从各主机采集日志并上报
├── deploy/             # 部署脚本与 systemd 单元
├── scripts/            # 辅助脚本（演示数据生成等）
├── geoip/              # GeoIP 离线库放置目录与说明
├── sigma-import/       # Sigma 规则素材/待导入清单
├── data/               # 运行时数据（SQLite 库、上传文件等，已被 git 忽略）
├── backups/            # 升级前自动备份目录（运行时生成）
├── 毕业设计/            # 毕业设计任务书等文档
├── .env.example        # 环境变量模板
├── docker-compose.yml  # Docker 编排（后端 + 前端）
├── README.md           # 主文档（安装、配置、API）
├── PROJECT_DOCUMENTATION.md  # 项目详细设计文档
├── ROADMAP.md          # 功能路线图与完成状态
├── CODE_REVIEW.md      # 代码审查记录
└── LICENSE             # 开源许可证
```

---

## 二、根目录文件

| 文件 | 用途 |
| --- | --- |
| `README.md` | 项目主文档：架构说明、安装部署、环境变量、API 列表、使用说明 |
| `PROJECT_DOCUMENTATION.md` | 详细设计文档：模块结构、数据流、能力清单、接口说明 |
| `ROADMAP.md` | 功能路线图：已实现/规划中的能力项（如威胁情报、响应剧本等） |
| `CODE_REVIEW.md` | 代码审查记录：已发现的问题 P0/P1/P2 清单与修复状态 |
| `LICENSE` | 开源许可证文件 |
| `.env.example` | 环境变量模板（存储后端、端口、令牌、GeoIP、时区等），复制为 `.env` 后生效 |
| `.gitignore` | Git 忽略规则：忽略运行时数据、依赖、密钥、构建产物、备份包等 |
| `.gitattributes` | Git 属性配置（换行符等） |
| `docker-compose.yml` | Docker 编排文件：定义后端与前端容器、卷挂载、网络与能力（C/S 后服务端 `cap_drop: ALL`，不再保留 NET_ADMIN） |
| `pdf-image-desk.html` | 独立的「样张台 · PDF 与图片互换」小工具页面（与主系统无关的辅助 HTML） |

---

## 三、backend/ —— 后端服务

后端是整个系统的核心，采用分层结构：`api`（HTTP 接口）→ `engine`（检测/处理引擎）→ `storage`（存储）→ `system`（系统与审计）→ 业务台账（assets/tickets/intel/ops）。

```
backend/
├── app/
│   ├── main.py              # FastAPI 入口：装配 state、注册路由、启动维护循环
│   ├── state.py             # 全局运行状态单例（AppState），各模块通过它共享实例
│   ├── config.py            # 配置模型：读取 .env，定义所有环境变量与默认值
│   ├── version.py           # 版本信息来源（基础版本 + git 短哈希）
│   ├── api/                 # 全部 HTTP 路由（按资源分文件）
│   ├── engine/              # 检测、聚合、AI、GeoIP、防火墙等核心引擎
│   ├── storage/             # 存储后端抽象：SQLite 与 Elasticsearch 两套实现
│   ├── normalize/           # 日志归一化：各类日志解析器 + Windows EVTX 解析
│   ├── models/              # Pydantic 数据模型与常量（schemas.py / constants.py）
│   ├── system/              # 系统级功能：系统库、审计、安全响应头、.env 回写
│   ├── assets/              # 资产管理：资产库 + 自动发现
│   ├── intel/               # 威胁情报：IOC 库、匹配与风险加权
│   ├── tickets/             # 工单系统
│   ├── ops/                 # 安全运营：合规基线检查、报表、运营库
│   └── utils/               # 工具函数：网络、时间、辅助、旁路、外联校验
├── rules/                   # 内置检测规则（YAML）
├── tests/                   # 后端单元测试（pytest）
├── requirements.txt         # Python 依赖
├── Dockerfile               # 后端镜像构建
├── .dockerignore            # Docker 构建忽略文件
├── pytest.ini               # pytest 配置
└── reset_admin.py           # 重置管理员密码的应急脚本
```

### 3.1 `backend/app/` 顶层文件

| 文件 | 用途 |
| --- | --- |
| `main.py` | FastAPI 应用入口。创建并装配所有运行期组件（存储、规则引擎、聚合器、GeoIP、防火墙、情报库等），注册全部 API 路由，定义后台维护循环（存储就绪、规则热加载、数据清理、防火墙到期解封与对账），以及响应剧本动作处理器（封禁/解封/建工单/通知/打标签/关闭/Webhook/等待） |
| `state.py` | 全局状态 `AppState` 单例，持有 `storage`/`engine`/`aggregator`/`geoip`/`pipeline`/`ai`/`firewall`/`intel` 等实例，供各 API 与引擎共享访问 |
| `config.py` | 配置类 `Settings`：从 `.env` 读取所有参数（存储后端、SQLite/ES 路径、令牌、GeoIP、时区、上传限制、告警降噪、GeoIP 解析优先级等），带默认值 |
| `version.py` | 版本信息：基础语义版本（来自 `app/__init__.py`）+ git 短哈希 + 提交日期，输出给 `/health` 与界面展示 |
| `__init__.py` | 应用包入口，定义 `__version__`（语义版本号） |

### 3.2 `backend/app/api/` —— HTTP 接口层

每个文件对应一类资源的路由，统一挂在 `/api/v1/` 下：

| 文件 | 用途 |
| --- | --- |
| `__init__.py` | api 包初始化 |
| `admin.py` | 系统管理接口（仅管理员）：系统参数读写、系统信息、GeoIP 配置与测试、AI 配置、防火墙配置与探测/封禁、再生成令牌、清空日志/告警、账号与主机归属管理（`/admin/users`）等 |
| `alerts.py` | 告警接口：列表查询（分页/筛选/排序）、详情、状态更新（已处理/关闭）、批量关闭、告警关联防火墙状态、手动封禁/解封、AI 研判与历史结果 |
| `assets.py` | 资产管理接口：列表、增删改、批量标注（重要性等）、自动发现结果 |
| `auth.py` | 认证接口：登录（带防爆破/时序均衡）、当前用户信息（含角色与可见主机）、修改密码 |
| `scope.py` | 数据范围辅助：按账号「负责主机」计算可见主机集合，供告警/日志/统计/资产/工单/溯源等读接口做范围过滤与越权校验 |
| `compliance.py` | 合规基线检查接口：基线项、执行检查、结果统计 |
| `ingest.py` | 日志采集入口：Agent 上报 `/ingest`、文件上传、令牌校验、采集开关 |
| `intel.py` | 威胁情报接口：IOC 增删查、批量导入、统计、类型枚举 |
| `kb.py` | 安全知识库接口：文章增删改查、分类 |
| `logs.py` | 日志检索接口：全文检索 + 多维过滤 + 分页、日志详情、批量删除、按上传批次管理 |
| `notify.py` | 通知配置接口：通知渠道（邮件/Webhook等）配置、测试、发送记录 |
| `reports.py` | 报表接口：周报/周期报生成与查询 |
| `response.py` | 响应剧本接口：剧本 CRUD、绑定规则、执行记录 |
| `rules.py` | 规则管理接口：规则列表、启停、改等级、自定义规则增删改、Sigma 规则导入、热加载、规则格式说明 |
| `silence.py` | 告警静默规则接口：静默规则 CRUD、命中统计 |
| `stats.py` | 统计接口：概览、时间趋势、等级分布、TOP 排行、地图 Geo、趋势预测、异常基线 |
| `tickets.py` | 工单接口：工单 CRUD、流转、指派、优先级、处置记录、按告警查工单 |
| `trace.py` | 关联溯源接口：攻击链列表、单个源 IP 的攻击链与攻击路径、影响范围、失陷资产 |
| `utils.py` | 通用接口：健康检查 `/health`、字典/枚举等 |
| `vulns.py` | 漏洞库接口：漏洞 CRUD、状态、统计 |

### 3.3 `backend/app/engine/` —— 核心引擎

| 文件 | 用途 |
| --- | --- |
| `pipeline.py` | 采集处理管道：解析事件 → 资产自动发现 → GeoIP 富化 → 威胁情报匹配 → 规则匹配 → 命中处理（创建/合并告警、风险评分、旁路动作：静默、封禁、通知、响应剧本）→ 写库。区分实时上报与历史上传（是否触发响应） |
| `matcher.py` | 规则匹配器：对归一化事件执行规则的 `all_of`/`any_of` 条件（正则/等值/包含/数值比较/时间窗等），命名分组提取字段 |
| `rule_loader.py` | 规则加载与热加载：从 YAML 加载规则、合并自定义规则、检测文件变化并重载、持久化启停/等级等覆盖项 |
| `sigma.py` | Sigma 规则转换：把 Sigma YAML 转换为内部规则格式 |
| `aggregator.py` | 告警聚合器：冷却窗口内同规则同分组合并；风险分计算（规则等级 × 资产重要性 × 时间衰减 × 次数 × 情报系数）；静默/白名单/内网抑制；聚合内存状态维护 |
| `risk.py` | 风险评分模型：`RiskParams` 与 `score()`/`level_for()`，按严重等级、资产重要性、时间新近度、命中次数计算风险分与等级 |
| `ai.py` | AI 告警研判：调用可配置的 AI 服务商（OpenAI 兼容 / Anthropic 等）对**单条告警**按需分析，返回结论、依据、攻击链推测、处置建议；结果持久化 |
| `geoip.py` | IP 地理定位：离线 mmdb 库 + 在线接口解析（可配优先级与自定义接口、字段映射、缓存、节流），解析失败不缓存 |
| `firewall.py` | 防火墙联动：探测本机防火墙（firewalld/ufw/nftables/iptables/Windows），封禁/解封 IP；自动封禁策略（等级阈值、规则过滤、上限、忽略内网/白名单）；到期自动解封；规则对账补齐；nftables 带计数便于核对 |
| `notify.py` | 通知引擎：按配置渠道（邮件、Webhook 等）推送告警，支持最小风险等级/分门槛 |
| `silence.py` | 告警静默匹配：按规则/源 IP/主机/账号匹配静默规则，命中则抑制通知与封禁 |
| `response.py` | 响应剧本引擎：按触发条件（风险等级/分、规则、主机、实时等）匹配剧本并执行动作（封禁、建工单、通知、打标签、Webhook、等待等） |
| `correlation.py` | 告警关联：以源 IP 为实体把时间窗内多条告警拼成攻击链，识别攻击阶段、计算影响范围与失陷资产 |
| `anomaly.py` | 异常行为基线：无监督统计方法（登录时段、登录频率 3σ、来源多样性）发现偏离常态的线索 |
| `forecast.py` | 趋势预测：移动平均、线性拟合、残差标准差，预测未来趋势、识别异常点、窗口对比 |
| `__init__.py` | engine 包初始化 |

### 3.4 `backend/app/storage/` —— 存储层

| 文件 | 用途 |
| --- | --- |
| `sqlite_client.py` | SQLite 存储后端实现：日志/告警/批次等读写、查询、批量操作；与 `sqlite_query.py` 协作实现查询翻译 |
| `sqlite_query.py` | 把 ES 风格的查询 DSL 翻译成 SQLite SQL 执行（过滤、聚合、排序、分页等） |
| `sqlite_schema.py` | SQLite 表结构定义、列映射与迁移（老的库自动补列），日志/告警行值与文档互转 |
| `es_client.py` | Elasticsearch 存储后端实现（可选后端） |
| `__init__.py` | storage 包初始化（存储后端选择与公共接口） |

### 3.5 `backend/app/normalize/` —— 日志归一化

| 文件 | 用途 |
| --- | --- |
| `parsers.py` | 各来源日志解析器：把原始日志（Nginx/Apache/SSH/Windows 安全事件等）解析成统一的 `LogEvent` 结构 |
| `evtx_parser.py` | Windows `.evtx` 二进制事件日志解析器 |
| `__init__.py` | normalize 包初始化 |

### 3.6 `backend/app/models/` —— 数据模型

| 文件 | 用途 |
| --- | --- |
| `schemas.py` | Pydantic 数据模型：日志事件、告警、规则、阈值、时间窗、各类请求/响应体、设置项等 |
| `constants.py` | 公共常量（如枚举、字段映射等） |
| `__init__.py` | models 包初始化 |

### 3.7 `backend/app/system/` —— 系统级功能

| 文件 | 用途 |
| --- | --- |
| `store.py` | 系统库访问：运行参数（可后台修改并持久化到系统库）、各类配置键值、防火墙封禁记录、AI 研判记录等表 |
| `audit.py` | 操作审计：记录并查询用户/系统的关键操作日志 |
| `audit_middleware.py` | 审计中间件：拦截请求并记录审计日志 |
| `security_headers.py` | 安全响应头中间件（防点击劫持、XSS、内容类型嗅探等） |
| `env_file.py` | `.env` 回写：将后台修改的参数同步回写 `.env`，便于查看概览与备份 |
| `__init__.py` | system 包初始化 |

### 3.8 业务台账子包

| 包/文件 | 用途 |
| --- | --- |
| `assets/store.py` | 资产库：资产 CRUD、重要性、责任人、部门等 |
| `assets/discovery.py` | 资产自动发现：从日志中出现的主机名自动登记为新资产 |
| `intel/store.py` | 威胁情报库：IOC（IP/域名/URL/Hash/User-Agent）存储、内存索引、TTL 过期、匹配与命中计数、风险加权系数 |
| `tickets/store.py` | 工单库：工单 CRUD、流转、指派、处置记录 |
| `ops/store.py` | 运营库（与资产/工单共用 ops.db 连接） |
| `ops/compliance.py` | 合规基线检查：按安全项从告警/日志数据判定通过/失败并给出建议 |
| `ops/report.py` | 报表生成：基于告警/日志数据生成周期报表 |
| 各子包 `__init__.py` | 包初始化 |

### 3.9 `backend/app/utils/` —— 工具函数

| 文件 | 用途 |
| --- | --- |
| `net.py` | 网络工具：IP 校验、内网/回环判断、从文本提取 IP |
| `time.py` | 时间工具：时间戳转换、时区处理、时间格式化 |
| `helpers.py` | 通用辅助函数（字符串/数据处理等） |
| `side_channel.py` | 旁路处理：不阻塞主流程的附带记录/写库（失败只记日志） |
| `outbound.py` | 出站地址校验：SSRF 防护（校验 Webhook/外部地址是否安全） |
| `__init__.py` | utils 包初始化 |

### 3.10 其它后端文件

| 文件/目录 | 用途 |
| --- | --- |
| `rules/ssh_auth.yml` | SSH 认证类检测规则（爆破、枚举、异常登录等） |
| `rules/web_attacks.yml` | Web 攻击类检测规则（注入、扫描、路径穿越、威胁引擎等） |
| `rules/windows_events.yml` | Windows 安全事件类检测规则（登录爆破、日志清空、创建账号等） |
| `rules/custom_managed.yml` | 后台新增的自定义规则（运行时生成，不入库） |
| `tests/` | 后端单元测试：`test_intel.py`（情报匹配/加权）、`test_aggregator.py`、`test_risk_pipeline.py`（风险分/情报加成保留）、`test_parsers.py`、`test_rule_loader.py`、`test_sigma.py`、`test_correlation.py`、`test_anomaly.py`、`test_forecast.py`、`test_response.py`、`test_tickets.py`、`test_silence.py` 等，覆盖各模块 |
| `tests/conftest.py` | pytest 公共夹具（临时存储、测试数据等） |
| `requirements.txt` | Python 依赖清单（fastapi、uvicorn、pydantic、httpx、geoip2、pyyaml 等） |
| `Dockerfile` | 后端 Docker 镜像构建定义 |
| `.dockerignore` | Docker 构建时忽略的文件 |
| `pytest.ini` | pytest 运行配置 |
| `reset_admin.py` | 忘记管理员密码时的重置脚本（在服务器上执行） |

---

## 四、frontend/ —— 前端 SPA

基于 React 18 + TypeScript + Ant Design 5 + Vite 构建，路由用 react-router-dom，图表用 ECharts，地图用 Leaflet（高德瓦片）。

```
frontend/
├── index.html           # SPA 入口 HTML
├── package.json         # 依赖与脚本（dev/build/preview）
├── package-lock.json    # 依赖锁文件
├── vite.config.ts       # Vite 构建/代理配置
├── tsconfig.json        # TS 配置
├── tsconfig.node.json   # TS 配置（node 侧）
├── nginx.conf           # 生产环境 nginx 配置（前端静态托管/反代）
├── Dockerfile           # 前端镜像构建
├── .env.example         # 前端环境变量模板
├── .dockerignore        # 构建忽略文件
└── src/
    ├── main.tsx         # 应用入口：挂载 React、注入主题与路由
    ├── App.tsx          # 路由表与懒加载页面
    ├── theme.ts         # 主题统一出口（转发到 theme/ 目录）
    ├── theme/           # 主题系统：调色板、antd 令牌映射、运行时切换
    ├── styles/global.css # 全局样式（布局、卡片、表格、登录页、响应式等）
    ├── api/             # 后端接口封装（按模块分文件）
    ├── components/      # 可复用组件
    ├── pages/           # 各功能页面
    └── utils/format.ts  # 时间/数字格式化工具
```

### 4.1 前端入口与主题

| 文件 | 用途 |
| --- | --- |
| `src/main.tsx` | React 挂载入口：用 `ConfigProvider` 注入主题、`dayjs` 中文本地化、引入全局样式 |
| `src/App.tsx` | 路由表：登录、仪表盘、攻击地图、告警、日志、溯源、资产、漏洞、工单、情报、合规、知识库、报表、响应、静默、规则、系统设置；未登录访问会重定向登录 |
| `src/theme.ts` | 主题统一出口（`export * from './theme/...'`），业务代码通过 `useTheme()` 读取颜色 |
| `src/theme/palettes.ts` | 配色预设与由基础色推导完整调色板 |
| `src/theme/antd.ts` | 把调色板映射为 Ant Design 主题令牌与 ECharts 配色 |
| `src/theme/ThemeProvider.tsx` | 主题运行时状态、持久化与 CSS 变量下发（支持切换主题） |
| `src/styles/global.css` | 全局样式：整体布局、登录页、卡片、指标卡、表格、设置卡片、移动端断点等 |

### 4.2 `src/api/` —— 接口封装

| 文件 | 用途 |
| --- | --- |
| `client.ts` | Axios 实例：baseURL、JWT 令牌注入、统一错误处理（错误提示由拦截器处理）、令牌存储 |
| `endpoints.ts` | 接口统一聚合出口（重新导出各模块 API） |
| `types.ts` | 所有接口与实体类型定义（Alert、Rule、Ioc、Vulnerability、Ticket 等） |
| `constants.ts` | 枚举/标签映射（严重等级、状态、IOC 类型、威胁类型等） |
| `helpers.ts` | 请求参数清理等辅助函数 |
| `auth.ts` | 认证 API：登录、当前用户、修改密码 |
| `stats.ts` | 统计 API：健康检查、概览、时间线、地理分布、风险概览、预测、异常基线 |
| `alerts.ts` | 告警 API：列表、详情、状态更新、批量关闭、AI 分析、封禁/解封 |
| `logs.ts` | 日志 API：检索、详情、上传、批量删除、批次 |
| `rules.ts` | 规则 API：列表、启停、自定义规则增删改、Sigma 导入、热加载 |
| `admin.ts` | 系统管理 API：设置、系统信息、AI 配置、GeoIP 配置、防火墙、令牌等 |
| `assets.ts` | 资产 API |
| `tickets.ts` | 工单 API（含按告警查工单、从告警创建工单） |
| `correlation.ts` | 关联溯源 API：攻击链、影响范围、失陷资产 |
| `intel.ts` | 威胁情报 API：IOC 列表、增删、批量导入、统计 |
| `ops.ts` | 运营 API：漏洞、合规、知识库 |
| `notify.ts` | 通知配置 API |

### 4.3 `src/components/` —— 可复用组件

| 文件 | 用途 |
| --- | --- |
| `AppLayout.tsx` | 整体布局：左侧可折叠分组导航 + 顶部状态栏（面包屑、健康状态、用户菜单）+ 内容区；移动端抽屉导航 |
| `RequireAuth.tsx` | 登录路由守卫：无令牌/失效时重定向登录页；提供当前用户（角色/可见主机）上下文，`AdminOnly` 限制管理员路由 |
| `StatCard.tsx` | 仪表盘指标卡（图标 + 数值 + 说明） |
| `SeverityTag.tsx` | 严重等级标签（统一颜色与中文文案） |
| `AttackMap.tsx` | 攻击地图组件（Leaflet + 高德瓦片，按攻击源打点、弹窗） |
| `AlertDetailDrawer.tsx` | 告警详情抽屉：字段展示、地理位置、威胁情报命中、关联工单、主机关联漏洞、封禁源 IP、AI 研判、原始日志样本 |
| `RuleEditModal.tsx` | 规则新增/编辑弹窗（表单组装条件） |
| `RuleFormatHelpDrawer.tsx` | 规则格式说明抽屉（YAML 标准、算子清单、模板下载） |
| `SigmaImportModal.tsx` | Sigma 规则导入弹窗（上传/粘贴并转换、逐条结果） |
| `UploadLogModal.tsx` | 日志上传弹窗（选择文件提交解析并预览结果） |
| `FirewallSettingsCard.tsx` | 防火墙联动设置卡片：探测结果、策略表单、手动封禁、生效封禁列表 |
| `GeoSettingsCard.tsx` | 在线 IP 解析设置卡片：接口类型/模板/字段映射、跳过离线库测试解析、解析优先级 |
| `AISettingsCard.tsx` | AI 分析设置卡片：服务商、密钥（掩码）、模型、提示词、测试连通性 |
| `NotifySettingsCard.tsx` | 通知渠道设置卡片 |
| `AuditLogCard.tsx` | 操作审计日志卡片 |
| `ChangePasswordModal.tsx` | 修改密码弹窗 |
| `ThemeStudio.tsx` | 主题工作台（调色/配色预设调整） |
| `AssetDrawer.tsx` | 资产详情抽屉 |
| `AssetEditModal.tsx` | 资产编辑弹窗 |

### 4.4 `src/pages/` —— 功能页面

| 文件 | 用途 | 路由 |
| --- | --- | --- |
| `Login.tsx` | 登录页（左侧品牌介绍 + 右侧登录卡片；默认密码首次登录强制改密） | `/login` |
| `Dashboard.tsx` | 仪表盘：核心指标、日志/告警趋势、等级分布、TOP 排行、攻击地图，30 秒自动刷新 | `/` |
| `AttackMapPage.tsx` | 攻击地图页：世界地图打点 + 右侧面板定位 | `/map` |
| `Alerts.tsx` | 告警中心：条件筛选、列表、详情、状态流转、批量关闭 | `/alerts` |
| `Logs.tsx` | 日志检索：全文检索 + 多维筛选 + 服务端分页 + 上传/删除 | `/logs` |
| `Trace.tsx` | 攻击链溯源：按源 IP 聚合攻击链、影响范围、失陷资产 | `/trace` |
| `Assets.tsx` | 资产管理：资产列表、增删改、重要性与自动发现 | `/assets` |
| `Vulnerabilities.tsx` | 漏洞库：漏洞列表与管理 | `/vulns` |
| `Tickets.tsx` | 工单中心：工单列表、流转、处置 | `/tickets` |
| `Intel.tsx` | 威胁情报：IOC 维护、批量导入、命中统计与排行 | `/intel` |
| `Compliance.tsx` | 合规基线检查 | `/compliance` |
| `Knowledge.tsx` | 安全知识库 | `/knowledge` |
| `Reports.tsx` | 报表中心 | `/reports` |
| `Response.tsx` | 响应剧本配置与执行 | `/response` |
| `Silence.tsx` | 告警静默规则管理 | `/silence` |
| `Rules.tsx` | 规则管理：查看、启停、调等级、自定义规则、Sigma 导入、热加载 | `/rules` |
| `AdminSettings.tsx` | 系统设置：多分区标签（概览、采集与上传、检测与降噪、防火墙封禁、IP 定位与系统、AI 分析、数据维护） | `/admin` |
| `UserManagement.tsx` | 用户与权限（仅管理员）：账号维护、角色分配（管理员/处置人员/只读观察者）、负责主机范围 | `/users` |
| `Screen.tsx` | 大屏/展示页 | - |

### 4.5 前端构建/部署配置

| 文件 | 用途 |
| --- | --- |
| `index.html` | SPA 根 HTML（主题色、favicon、首屏防白底） |
| `package.json` | 依赖与脚本（`dev` 启动开发服务器、`build` 生产构建等） |
| `vite.config.ts` | Vite 配置：插件、代理（开发时把 `/api` 代理到后端）、构建输出等 |
| `tsconfig.json` / `tsconfig.node.json` | TypeScript 编译配置 |
| `nginx.conf` | 生产 nginx 配置（托管前端静态资源、反向代理后端、大文件上传等） |
| `Dockerfile` | 前端镜像（多阶段构建） |
| `.env.example` | 前端环境变量模板 |

---

## 五、agent/ —— 采集端 Agent

| 文件 | 用途 |
| --- | --- |
| `siem_agent.py` | 采集 Agent 主程序：从本机各来源采集日志（SSH、Web、Windows 事件等），归一化/打包后通过 `/ingest` 上报后端（携带 Agent 令牌） |
| `config.example.yml` | Agent 配置示例（服务端地址、令牌、采集源、周期等） |
| `config.yml` | Agent 实际配置（含令牌，已被 git 忽略） |
| `requirements-windows.txt` | Windows 采集环境的 Python 依赖 |
| `state/agent.lock` | Agent 运行状态锁文件（运行时生成） |

---

## 六、deploy/ —— 部署脚本

| 文件 | 用途 |
| --- | --- |
| `install.sh` | 一键安装/升级脚本：安装依赖、生成配置、部署服务、升级前备份 data 与 .env 等 |
| `mini-siem.service` | systemd 服务单元：启动后端、能力限制等（C/S 后服务端不再授予 CAP_NET_ADMIN，防火墙封禁由主机 Agent 执行） |

---

## 七、scripts/ —— 辅助脚本

| 文件 | 用途 |
| --- | --- |
| `generate_demo_logs.py` | 生成并推送演示日志数据（SSH/Nginx/Windows 演示事件），用于体验/测试仪表盘与告警 |

---

## 八、geoip/ —— GeoIP 离线库

| 文件 | 用途 |
| --- | --- |
| `README.md` | 说明 GeoIP 离线库（如 GeoLite2-City.mmdb）的放置位置与获取方式 |
| `*.mmdb` | 离线地理库（运行时放置，已被 git 忽略） |

---

## 九、sigma-import/ 与 sigma-master/

| 路径 | 用途 |
| --- | --- |
| `sigma-import/list.md` | Sigma 规则素材清单/待导入列表 |
| `sigma-import/A-web.txt`、`B-linux-cmd-high.txt`、`B-linux-text.txt`、`C-windows.txt` | 分类整理的 Sigma 规则素材（Web / Linux 命令 / Linux 文本 / Windows） |
| `sigma-master/` | 上游 Sigma 规则仓库镜像（体积大，已忽略，可随时重新下载） |

---

## 十、运行时与文档目录

| 目录/文件 | 用途 |
| --- | --- |
| `data/` | 运行时数据目录：SQLite 业务库（`siem.db`）、系统库（`system.db`）、运营库（`ops.db`）、上传文件等（已被 git 忽略） |
| `backups/` | 升级前自动备份目录（install.sh 生成） |
| `毕业设计/` | 毕业设计相关文档（任务书 docx / pdf） |
| `.env.example` | 后端环境变量模板 |
| `mini-siem-backup-*.zip` | 本地整包备份（已被 git 忽略） |

---

## 十一、核心数据流一览

```
各主机日志（SSH/Web/Windows…）
        │ Agent 上报 / 网页上传 / API
        ▼
backend/app/api/ingest.py
        ▼
engine/pipeline.py ── 归一化(normalize/) ── 资产自动发现(assets/discovery.py)
        │                                └── GeoIP(engine/geoip.py)
        ├── 威胁情报匹配(intel/store.py) ── 命中 → 风险分加权 + 打标
        ├── 规则匹配(engine/matcher.py + rules/*.yml)
        ▼
engine/aggregator.py ── 告警创建/合并 + 风险评分(engine/risk.py)
        ▼
告警落库(storage/) ──► 告警中心页面 / 仪表盘 / AI 研判(engine/ai.py) / 关联溯源(engine/correlation.py)
        ▼
旁路响应：静默(engine/silence.py) / 通知(engine/notify.py) / 响应剧本(engine/response.py)
          / 防火墙联动(engine/firewall.py) / 工单(tickets/) / 情报命中记录(intel)
```

---

## 十二、快速上手

```bash
# 后端
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# 前端（开发）
cd frontend
npm install
npm run dev          # 默认 5173，/api 代理到后端

# 推送演示数据
python scripts/generate_demo_logs.py --url http://127.0.0.1:8000 --token <AGENT_TOKEN>
```

> 默认管理员账号 `admin`，初始密码在服务启动日志中随机生成并只打印一次，首次登录强制修改；忘记密码可执行 `backend/reset_admin.py` 重置。

---

*说明：`node_modules`、`dist`、`.git`、`data`、`backups`、`sigma-master`、`__pycache__` 等为依赖/构建产物/运行时数据，未逐个展开，其用途见上表。*
