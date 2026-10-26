"""FastAPI 应用入口：初始化组件、注册路由、启动后台维护任务。"""
from __future__ import annotations

import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import admin, alerts, auth, ingest, logs, rules, stats
from app.config import settings
from app.engine.ai import AnalysisGate, load_config as load_ai_config
from app.engine.aggregator import AlertAggregator
from app.engine.firewall import FirewallManager
from app.engine.geoip import GeoIPResolver, load_config as load_geo_config
from app.engine.matcher import RuleEngine
from app.engine.pipeline import IngestPipeline
from app.engine.rule_loader import RuleLoader
from app.state import state
from app.storage.es_client import ESStorage
from app.storage.sqlite_client import SQLiteStorage
from app.system import SystemStore
from app.system.store import EDITABLE_SETTINGS
from app.version import get_version_info, startup_banner, version_string

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("mini-siem")

# 维护循环的基础节流：实际间隔取「后台配置的规则热加载间隔」，避免该配置项形同虚设
MIN_MAINTENANCE_INTERVAL = 5
_cleanup_counter = 0


def _maintenance_interval() -> int:
    """返回维护循环间隔（秒），跟随后台可改的 rules_reload_interval 生效。"""
    return max(MIN_MAINTENANCE_INTERVAL, int(settings.rules_reload_interval))


async def _maintenance_loop() -> None:
    """后台维护任务：等待存储就绪、初始化表结构、热加载规则、定期清理数据。"""
    global _cleanup_counter
    storage_ready = False
    while True:
        interval = _maintenance_interval()
        try:
            if not storage_ready:
                storage_ready = await state.storage.ping()
                if not storage_ready:
                    logger.warning("存储后端未就绪，%s 秒后重试", interval)
                else:
                    await state.storage.ensure_indices()
                    logger.info("存储后端就绪（%s）", settings.storage_backend)

            state.pipeline.prune_state()

            # 到期解封：封禁是有期限的，必须由后台任务负责收尾
            await state.firewall.sweep()

            if state.loader.reload_if_changed():
                state.engine.set_rules(state.loader.rules)
                logger.info("检测到规则文件变更，已自动热加载")

            _cleanup_counter += interval
            if _cleanup_counter >= 3600:
                _cleanup_counter = 0
                await state.storage.cleanup_old_indices()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # 后台任务异常不应中断服务
            logger.error("后台维护任务异常: %s", exc)
            storage_ready = False
        await asyncio.sleep(interval)


def build_storage() -> ESStorage | SQLiteStorage:
    """按配置创建存储后端：默认 SQLite（零依赖、低负载），可选 Elasticsearch。"""
    if settings.storage_backend.strip().lower() == "elasticsearch":
        logger.info("存储后端：Elasticsearch（%s）", settings.es_url)
        return ESStorage(settings.es_url, settings.es_index_prefix, settings.es_retention_days)
    logger.info("存储后端：SQLite（%s）", settings.sqlite_path)
    return SQLiteStorage(settings.sqlite_path, settings.es_index_prefix, settings.es_retention_days)


def _apply_log_level() -> None:
    """把（可能来自系统库的）日志级别应用到根 logger 与 self 的 handler。

    ``logging.basicConfig`` 只在导入期跑过一次，那时后台配置还没从 system.db 读出来，
    所以必须在 lifespan 里再应用一次，否则后台改的 log_level 永远不生效。
    """
    level = getattr(logging, str(settings.log_level).upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in root.handlers:
        handler.setLevel(level)


def init_system() -> SystemStore:
    """初始化系统库：应用后台保存的运行参数，创建管理员账号与 JWT 密钥。"""
    system = SystemStore(settings.system_db_path)

    # 后台改过的配置优先于环境变量/.env，在组件装配前应用
    for key, value in system.get_settings_overrides().items():
        if key in EDITABLE_SETTINGS and value is not None:
            setattr(settings, key, value)

    _apply_log_level()

    # 首次启动时若未通过环境变量指定初始密码，则随机生成一次性密码并打印到日志，
    # 而不是使用众所周知的默认口令（admin123）：默认口令会让任何暴露到网络的服务
    # 在首次登录前处于可被直接接管的状态。
    generated_password: str | None = None
    if not settings.admin_password:
        generated_password = f"Ms-{secrets.token_urlsafe(12)}"
    initial_password = settings.admin_password or generated_password
    created = system.ensure_admin(
        settings.admin_username,
        initial_password,
        must_change=not settings.admin_password,
    )
    if created and generated_password:
        logger.warning(
            "已创建管理员账号 %s，初始密码（仅本次显示，请立即登录并修改）：%s",
            settings.admin_username,
            generated_password,
        )
    if not settings.jwt_secret:
        system.get_jwt_secret()
    return system


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理：启动时装配组件，关闭时释放资源。"""
    system = init_system()
    storage = build_storage()
    loader = RuleLoader(settings.rules_dir)
    engine = RuleEngine()
    engine.set_rules(loader.load())
    aggregator = AlertAggregator(
        cooldown=settings.alert_cooldown,
        whitelist=settings.whitelist_ips,
        ignore_internal=settings.ignore_internal_src,
        min_severity=settings.min_alert_severity,
    )
    geoip = GeoIPResolver(
        settings.geoip_db_path,
        settings.geoip_online_fallback,
        settings.geoip_offline_only,
        online_config=load_geo_config(system),
        prefer_online=settings.geoip_prefer_online,
    )
    firewall = FirewallManager(system)
    pipeline = IngestPipeline(storage, loader, engine, aggregator, geoip, firewall)

    state.system = system
    state.storage = storage
    state.loader = loader
    state.engine = engine
    state.aggregator = aggregator
    state.geoip = geoip
    state.pipeline = pipeline
    # 防火墙联动：只处理实时采集产生的新告警，配置持久化在系统库
    state.firewall = firewall
    # AI 分析配置常驻内存，后台保存时热更新；并发闸门限制同时请求的模型调用数
    state.ai = load_ai_config(system)
    state.ai_gate = AnalysisGate()

    task = asyncio.create_task(_maintenance_loop())
    logger.info(
        "Mini SIEM 后端启动完成 %s，规则 %s 条，存储后端 %s，AI 分析 %s",
        startup_banner(),
        len(engine.rules),
        settings.storage_backend,
        "已启用" if state.ai.enabled else "未启用",
    )

    yield

    task.cancel()
    await pipeline.close()
    await geoip.close()
    await storage.close()
    system.close()
    logger.info("Mini SIEM 后端已关闭")


app = FastAPI(
    title="Mini SIEM",
    description="迷你 SIEM / 日志威胁检测平台：日志采集、规则检测、告警聚合与攻击地图",
    version=version_string(),
    lifespan=lifespan,
)

_cors_origins = settings.cors_origin_list
# 通配来源 + 允许携带凭据，等于任何网站都能读走本接口的数据；本项目的鉴权走
# Authorization 头而非 Cookie，所以只需要放开来源时干脆关掉凭据支持。
_allow_credentials = "*" not in _cors_origins
if not _allow_credentials:
    logger.warning(
        "CORS_ORIGINS 为通配（*），已自动关闭 allow_credentials；"
        "若设置了 API_TOKEN，任意网站均可跨域读取日志与告警，生产环境请改为具体域名"
    )
if settings.api_token and "*" in _cors_origins:
    logger.warning(
        "已设置 API_TOKEN 且 CORS_ORIGINS=*：静态令牌可被任意网页跨域使用，"
        "请将 CORS_ORIGINS 收敛为控制台域名"
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = "/api/v1"
for module in (auth, ingest, logs, alerts, rules, stats, admin):
    app.include_router(module.router, prefix=API_PREFIX)


@app.get(f"{API_PREFIX}/health", tags=["系统"], summary="健康检查")
async def health() -> dict[str, object]:
    """返回服务与存储后端的健康状态。"""
    storage_ok = await state.storage.ping() if state.storage else False
    info = get_version_info()
    return {
        "status": "ok" if storage_ok else "degraded",
        "version": info.version,
        "base_version": info.base,
        "commit": info.commit,
        "commit_date": info.commit_date,
        "backend": settings.storage_backend,
        "storage": storage_ok,
        "rules_loaded": len(state.loader.rules) if state.loader else 0,
        "rules_enabled": len(state.engine.rules) if state.engine else 0,
    }


# ---------------- 前端静态资源托管 ----------------
# 配置 FRONTEND_DIST 且目录存在时，由后端直接托管前端构建产物，可省掉 nginx 容器
_static_dir = Path(settings.frontend_dist) if settings.frontend_dist else None
if _static_dir and _static_dir.is_dir():
    # 解析成绝对路径并用于后续越界校验，避免 ../ 穿越到静态目录之外
    _static_root = _static_dir.resolve()
    _assets_dir = _static_root / "assets"
    if _assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=_assets_dir), name="assets")

    # index.html 不能缓存：它引用的 chunk 文件名带哈希，一旦被浏览器缓存，
    # 升级后仍会请求旧资源，用户看到的就是「升级了但界面没变」。
    _index_headers = {"Cache-Control": "no-cache, must-revalidate"}

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str) -> FileResponse:
        """SPA 前端回退：命中静态目录内的真实文件则返回该文件，否则统一返回 index.html。

        必须做越界校验：路径来自 URL，`%2e%2e%2f` 会被解码成 `../`，
        不加校验就能读取静态目录之外的任意文件（如 .env、data/system.db）。
        """
        if full_path:
            target = (_static_root / full_path).resolve()
            if target.is_relative_to(_static_root) and target.is_file():
                headers = _index_headers if target.name == "index.html" else None
                return FileResponse(target, headers=headers)
        return FileResponse(_static_root / "index.html", headers=_index_headers)

    logger.info("已启用前端静态资源托管：%s", _static_root)
