"""GeoIP 解析模块：为攻击源 IP 补充地理坐标，用于攻击地图。

优先级：本地 MaxMind mmdb 文件 > 在线解析（接口、字段映射均可后台自定义）> 不解析。

在线解析的行为都在「系统设置 → GeoIP」里配置，支持 ip-api / ipinfo / 高德 / 自定义：
- 请求地址是模板，`{ip}` 会替换成目标 IP，`{key}` 会替换成 API Key；
- 返回字段用 JSON 路径（支持 `a.b.c` 与 `list.0.name`）映射到国家 / 国家码 / 城市 / 经纬度；
- 成功结果按 TTL 缓存；失败与限流不写缓存，避免「一次没查到就永远不再查」。
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import socket
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

import httpx

from app.models.schemas import GeoInfo
from app.utils.net import is_internal_ip, is_valid_ip

logger = logging.getLogger(__name__)

GEO_CONFIG_KEY = "geoip_online_config"
SECRET_TAIL = 4

# 缓存容量上限：超过后按 LRU 淘汰最久未使用的 IP（不再整表 clear，避免命中率抖动）
MAX_CACHE_ENTRIES = 20000
# 被限流 / 地址校验失败时的短期负缓存：同一批事件里对同一 IP 不再反复打网络
NEGATIVE_CACHE_SECONDS = 60.0
# 在线地址安全校验（含 DNS 解析）结果的有效期，避免每次请求都做一次 getaddrinfo
URL_VALIDATE_TTL = 300.0
# 校验失败结论的复用时长：模板不安全/DNS 挂掉时不必每个事件都重试解析
URL_VALIDATE_FAIL_TTL = 30.0
# 只允许 http/https：file://、gopher:// 等协议会显著扩大 SSRF 面
ALLOWED_SCHEMES = frozenset({"http", "https"})
# 逃生口：自建内网 GeoIP 服务可把主机名加进该环境变量（逗号分隔，精确匹配），
# 只有部署方能设置，后台配置界面无法写入，因此不会被普通用户用来绕过 SSRF 校验
INTERNAL_HOST_ENV = "SIEM_GEOIP_ALLOWED_HOSTS"
# 匹配 URL/文本里的密钥类查询参数，用于把 api_key 打码
_SECRET_QUERY_RE = re.compile(
    r"(?i)([?&](?:key|token|api_?key|apikey|access_?key|secret|password|auth)=)([^&\s'\"]*)"
)

# 在线接口预设：url_template 里的 {ip} / {key} 会被替换
ONLINE_PROVIDERS: dict[str, dict[str, Any]] = {
    "ip-api": {
        "label": "ip-api.com（免费，无需 Key）",
        "url_template": "http://ip-api.com/json/{ip}",
        "field_country": "country",
        "field_country_code": "countryCode",
        "field_city": "city",
        "field_lat": "lat",
        "field_lon": "lon",
        "success_path": "status",
        "success_value": "success",
        "coord_order": "latlon",
        "key_param": "",
        "need_key": False,
        "note": "免费接口限 45 次/分钟，建议请求间隔 ≥ 1.4 秒；只支持 HTTP。",
    },
    "ipinfo": {
        "label": "ipinfo.io",
        "url_template": "https://ipinfo.io/{ip}/json",
        "field_country": "country",
        "field_country_code": "country",
        "field_city": "city",
        "field_lat": "loc",
        "field_lon": "",
        "success_path": "",
        "success_value": "",
        "coord_order": "latlon",
        "key_param": "token",
        "need_key": False,
        "note": "loc 字段形如「纬度,经度」，会自动拆分；不带 Key 也可用但额度很低。",
    },
    "amap": {
        "label": "高德地图 IP 定位",
        "url_template": "https://restapi.amap.com/v3/ip?ip={ip}&key={key}",
        "field_country": "country",
        "field_country_code": "",
        "field_city": "city",
        "field_lat": "rectangle",
        "field_lon": "",
        "success_path": "status",
        "success_value": "1",
        "coord_order": "lonlat",
        "key_param": "key",
        "need_key": True,
        "note": "需要高德 Web 服务 Key；rectangle 形如「经度1,纬度1;经度2,纬度2」，取中心点；返回的是中文省份/城市，无经纬度时只能用城市级坐标。",
    },
    "custom": {
        "label": "自定义接口",
        "url_template": "",
        "field_country": "country",
        "field_country_code": "country_code",
        "field_city": "city",
        "field_lat": "latitude",
        "field_lon": "longitude",
        "success_path": "",
        "success_value": "",
        "coord_order": "latlon",
        "key_param": "",
        "need_key": False,
        "note": "填自己的地址模板与字段路径；`{ip}` 必填，`{key}` 可选。",
    },
}

DEFAULT_PROVIDER = "ip-api"


@dataclass
class OnlineGeoConfig:
    """在线 IP 解析配置（持久化在系统库 kv 表）。"""

    enabled: bool = True
    provider: str = DEFAULT_PROVIDER
    url_template: str = ONLINE_PROVIDERS[DEFAULT_PROVIDER]["url_template"]
    api_key: str = ""
    # 若模板里没有 {key}，可把 Key 作为该查询参数附在 URL 后；留空表示不加
    key_param: str = ""
    field_country: str = "country"
    field_country_code: str = "countryCode"
    field_city: str = "city"
    field_lat: str = "lat"
    field_lon: str = "lon"
    success_path: str = "status"
    success_value: str = "success"
    coord_order: str = "latlon"
    timeout_seconds: int = 5
    # 两次请求之间的最小间隔（秒），0 表示不节流
    min_interval: float = 1.4
    # 成功结果的缓存时长（秒）
    cache_seconds: int = 86400
    extra_headers: dict[str, str] = field(default_factory=dict)

    @property
    def preset(self) -> dict[str, Any]:
        return ONLINE_PROVIDERS.get(self.provider, ONLINE_PROVIDERS["custom"])

    @property
    def provider_label(self) -> str:
        return str(self.preset["label"])

    def is_ready(self) -> bool:
        """地址模板里必须有 {ip}，否则无法解析。"""
        if not self.enabled:
            return False
        return "{ip}" in (self.url_template or "")

    def public(self) -> dict[str, Any]:
        """给前端的视图：密钥只回掩码。"""
        data = asdict(self)
        data["api_key"] = mask_secret(self.api_key)
        data["api_key_set"] = bool(self.api_key)
        data["provider_label"] = self.provider_label
        data["ready"] = self.is_ready()
        return data


def mask_secret(secret: str) -> str:
    """把密钥变成 sk-****cdef 形式，空值返回空串。"""
    if not secret:
        return ""
    if len(secret) <= SECRET_TAIL + 2:
        return "*" * len(secret)
    return f"{secret[:3]}****{secret[-SECRET_TAIL:]}"


def _mask_url(url: str) -> str:
    """把 URL 里 key/token 等查询参数的值替换成 ***，用于返回前端或写日志。"""
    return _SECRET_QUERY_RE.sub(lambda m: f"{m.group(1)}***", str(url or ""))


def _mask_text(text: Any, secret: str = "") -> str:
    """把任意文本里的密钥打码（先按明文/URL 编码替换，再兜底打码 key=xxx）。

    httpx 的异常信息会把完整请求 URL 带出来（含 key），所以异常文本也必须过一遍。
    """
    result = str(text)
    if secret:
        variants = {secret, quote(secret, safe=""), quote_plus(secret, safe="")}
        # 太短的 key 全文替换会误伤正常内容，交给下面的查询参数正则兜底
        for variant in sorted((v for v in variants if v and len(v) >= 4), key=len, reverse=True):
            result = result.replace(variant, "***")
    return _mask_url(result)


def _allowed_internal_hosts() -> set[str]:
    """读取允许联机的内网主机白名单（环境变量，精确匹配主机名）。"""
    raw = os.environ.get(INTERNAL_HOST_ENV, "")
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _is_blocked_address(value: str) -> bool:
    """判断地址是否禁止联机：内网/环回/链路本地/保留/组播/未指定，解析不出也算。"""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)  # ::ffff:169.254.169.254 之类的映射地址
    if mapped is not None:
        ip = mapped
    if is_internal_ip(str(ip)):
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _resolve_host_addresses(host: str) -> list[str]:
    """把主机名解析成 IP 列表；字面量 IP 原样返回，解析失败返回空列表。"""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [host]
    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return []
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        address = str(sockaddr[0]).split("%", 1)[0]  # 去掉 IPv6 的 scope id
        if address and address not in addresses:
            addresses.append(address)
    return addresses


def _validate_online_url(url: str) -> None:
    """校验在线解析地址，阻断指向云元数据（169.254.169.254）/内网的 SSRF。

    规则：
    1. scheme 只允许 http/https（file://、gopher:// 等一律拒绝）；
    2. 模板必须包含 `{ip}` 占位符；
    3. `{ip}` 不能出现在主机名里，否则无法静态校验真正要连的主机；
    4. 主机名（或字面量 IP）解析出的地址不能**全部**是内网/环回/链路本地/保留/组播/
       未指定地址——任一解析结果是公网地址即视为可达公网服务。

    校验失败抛 `RuntimeError("在线解析地址不安全：…")`，由调用方降级为 warning + None，
    因此自定义模板配置错误时接口返回可读错误，而不是把请求发到内网去。

    注意：`socket.getaddrinfo` 是阻塞调用，异步路径通过 `asyncio.to_thread` 调用本函数。
    """
    candidate = (url or "").strip()
    if not candidate:
        raise RuntimeError("在线解析地址不安全：地址模板为空")
    if "{ip}" not in candidate:
        raise RuntimeError("在线解析地址不安全：地址模板必须包含 {ip} 占位符")
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise RuntimeError(f"在线解析地址不安全：地址无法解析（{exc}）") from exc

    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise RuntimeError(
            f"在线解析地址不安全：只允许 http/https，当前为 {parts.scheme or '（缺失）'}"
        )
    host = (parts.hostname or "").strip()
    if not host:
        raise RuntimeError("在线解析地址不安全：地址缺少主机名")
    if "{" in host or "}" in host:
        raise RuntimeError("在线解析地址不安全：主机名中不能包含占位符，请把 {ip} 放到路径或查询参数")
    if host.lower() in _allowed_internal_hosts():
        return

    addresses = _resolve_host_addresses(host)
    if not addresses:
        raise RuntimeError(f"在线解析地址不安全：无法校验主机 {host}（DNS 解析失败）")
    blocked = [address for address in addresses if _is_blocked_address(address)]
    if len(blocked) == len(addresses):
        raise RuntimeError(
            f"在线解析地址不安全：主机 {host} 只解析到内网/保留地址（{', '.join(blocked[:3])}），已拒绝"
        )


def _as_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(value), high))
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float, low: float, high: float) -> float:
    try:
        return max(low, min(float(value), high))
    except (TypeError, ValueError):
        return default


def config_from_dict(raw: Any) -> OnlineGeoConfig:
    """把任意输入钳制成合法配置，未知键丢弃。

    只传 `provider` 时会连带套用该预设的地址模板与字段映射，避免「换了接口但字段路径
    还是上一家的」，导致明明有响应却解析不出地理信息。
    """
    config = OnlineGeoConfig()
    if not isinstance(raw, dict):
        return config
    provider = str(raw.get("provider") or DEFAULT_PROVIDER).strip().lower()
    config.provider = provider if provider in ONLINE_PROVIDERS else "custom"
    preset = ONLINE_PROVIDERS[config.provider]

    def pick(name: str, current: Any) -> Any:
        """传了就用传的，没传就用预设默认值。"""
        if name in raw and raw[name] is not None:
            return raw[name]
        return preset.get(name, current)

    template = pick("url_template", config.url_template)
    config.url_template = str(template).strip()[:500]
    config.key_param = str(pick("key_param", config.key_param) or "")[:64]
    for name in (
        "field_country",
        "field_country_code",
        "field_city",
        "field_lat",
        "field_lon",
        "success_path",
        "success_value",
    ):
        setattr(config, name, str(pick(name, getattr(config, name)) or "")[:120])
    order = str(pick("coord_order", config.coord_order) or "").strip().lower()
    config.coord_order = order if order in {"latlon", "lonlat"} else "latlon"
    config.api_key = str(raw.get("api_key") or "")[:500]
    if "enabled" in raw and raw["enabled"] is not None:
        config.enabled = bool(raw["enabled"])
    config.timeout_seconds = _as_int(raw.get("timeout_seconds"), 5, 1, 30)
    config.min_interval = _as_float(raw.get("min_interval"), 1.4, 0.0, 60.0)
    config.cache_seconds = _as_int(raw.get("cache_seconds"), 86400, 0, 30 * 24 * 3600)
    headers = raw.get("extra_headers")
    if isinstance(headers, dict):
        config.extra_headers = {
            str(key)[:64]: str(value)[:200]
            for key, value in list(headers.items())[:10]
            if str(key).strip()
        }
    return config


def load_config(system: Any) -> OnlineGeoConfig:
    """从系统库读取在线解析配置；没有则返回默认值。"""
    if system is None:
        return OnlineGeoConfig()
    try:
        raw = system.get_value(GEO_CONFIG_KEY)
    except Exception:  # noqa: BLE001 - 库异常不应影响启动
        return OnlineGeoConfig()
    return config_from_dict(raw)


def save_config(system: Any, config: OnlineGeoConfig) -> OnlineGeoConfig:
    """持久化配置并返回钳制后的结果。"""
    cleaned = config_from_dict(asdict(config))
    if system is not None:
        system.set_value(GEO_CONFIG_KEY, asdict(cleaned))
    return cleaned


def apply_update(config: OnlineGeoConfig, changes: dict[str, Any]) -> OnlineGeoConfig:
    """增量合并：api_key 传 None 表示不改，传空串表示清空。

    切换 provider 时，若没有显式给出地址模板/字段路径，则套用新预设的默认值，
    避免「换了接口但字段路径还是上一家的」这类静默错误。
    """
    merged = asdict(config)
    for key, value in changes.items():
        if value is None:
            continue
        merged[key] = value
    new_provider = str(merged.get("provider") or "").strip().lower()
    if new_provider and new_provider != config.provider:
        preset = ONLINE_PROVIDERS.get(new_provider, ONLINE_PROVIDERS["custom"])
        for key in (
            "url_template",
            "key_param",
            "field_country",
            "field_country_code",
            "field_city",
            "field_lat",
            "field_lon",
            "success_path",
            "success_value",
            "coord_order",
        ):
            if changes.get(key) is None:
                merged[key] = preset.get(key, merged.get(key))
    return config_from_dict(merged)


def _dig(data: Any, path: str) -> Any:
    """按 `a.b.c` / `list.0.name` 取嵌套值。"""
    if not path:
        return None
    current = data
    for part in path.split("."):
        if current is None:
            return None
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def _to_float(value: Any) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number


def _parse_coords(lat_raw: Any, lon_raw: Any, order: str) -> tuple[float | None, float | None]:
    """解析经纬度：支持独立字段，以及「纬度,经度」/「经度1,纬度1;经度2,纬度2」这类合并字段。"""
    text = str(lat_raw).strip() if lat_raw not in (None, "") else ""
    if text and not str(lon_raw or "").strip() and "," in text:
        if ";" in text:
            # 高德 rectangle：取两个角点的中心
            pairs = [item.split(",") for item in text.split(";") if "," in item]
            if len(pairs) >= 2:
                try:
                    lon1, lat1 = float(pairs[0][0]), float(pairs[0][1])
                    lon2, lat2 = float(pairs[1][0]), float(pairs[1][1])
                    return (lat1 + lat2) / 2, (lon1 + lon2) / 2
                except (ValueError, IndexError):
                    return None, None
        parts = [item.strip() for item in text.split(",")]
        if len(parts) >= 2:
            first, second = _to_float(parts[0]), _to_float(parts[1])
            if first is None or second is None:
                return None, None
            return (first, second) if order == "latlon" else (second, first)
        return None, None
    lat = _to_float(lat_raw) if lat_raw not in (None, "") else None
    lon = _to_float(lon_raw) if lon_raw not in (None, "") else None
    return lat, lon


class GeoIPResolver:
    """IP 地理位置解析器（离线 mmdb 优先，在线接口可后台自定义）。"""

    def __init__(
        self,
        db_path: str = "",
        online_fallback: bool = True,
        offline_only: bool = False,
        online_config: OnlineGeoConfig | None = None,
        prefer_online: bool = False,
    ) -> None:
        """加载 mmdb 数据库（如存在），并初始化缓存。"""
        self.online_fallback = online_fallback
        # 离线库加载成功时是否跳过在线解析（由后台“离线优先”开关控制）
        self.offline_only = offline_only
        # 解析优先级：True 表示先请求在线接口，失败再回退本地离线库
        self.prefer_online = prefer_online
        self.online = online_config or OnlineGeoConfig()
        self._reader = None
        # ip -> (过期时间戳, GeoInfo | None)，OrderedDict 用于 LRU 淘汰
        self._cache: OrderedDict[str, tuple[float, GeoInfo | None]] = OrderedDict()
        # ip -> 负缓存过期时间戳（被限流/校验失败时短期不再重试）
        self._negative: OrderedDict[str, float] = OrderedDict()
        # 在线地址安全校验结论：模板 -> 过期时间戳
        self._url_safe_until: dict[str, float] = {}
        # 校验失败结论：模板 -> (过期时间戳, 错误文案)，避免每个事件重复解析
        self._url_error_until: dict[str, tuple[float, str]] = {}
        # 已经打过「不安全」告警的模板，避免每条事件刷一次日志
        self._url_warned: set[str] = set()
        self._not_ready_logged = False
        self._last_request = 0.0
        self._client: httpx.AsyncClient | None = None
        self._client_timeout: int | None = None
        # 懒创建：在事件循环里创建可避免绑定到旧的/不存在的事件循环
        self._rate_lock: asyncio.Lock | None = None
        self._client_lock: asyncio.Lock | None = None
        self.last_error = ""

        if db_path and Path(db_path).exists():
            try:
                import geoip2.database  # 延迟导入，未安装依赖时不影响服务启动

                self._reader = geoip2.database.Reader(db_path)
                logger.info("GeoIP 离线库加载成功: %s", db_path)
            except Exception as exc:  # noqa: BLE001 - 缺少依赖或库损坏时降级
                logger.warning("GeoIP 离线库加载失败(%s)，将使用在线解析: %s", db_path, exc)
        elif db_path:
            logger.warning("GeoIP 数据库文件不存在: %s", db_path)

    # ---------------------------------------------------------------- 配置热更新

    def apply_config(self, config: OnlineGeoConfig) -> None:
        """热更新在线解析配置；接口变了就清空缓存，避免旧结果与旧失败被沿用。"""
        self.online = config
        self._cache.clear()
        self._negative.clear()
        self._url_safe_until.clear()
        self._url_error_until.clear()
        self._url_warned.clear()
        self._not_ready_logged = False
        self.last_error = ""

    async def close(self) -> None:
        """释放资源。"""
        if self._client:
            await self._client.aclose()
            self._client = None
        if self._reader:
            self._reader.close()

    # ---------------------------------------------------------------- 解析

    async def resolve(self, ip: str | None) -> GeoInfo | None:
        """解析 IP 归属地，内网/非法 IP 直接返回 None。"""
        if not ip or not is_valid_ip(ip) or is_internal_ip(ip):
            return None
        cached = self._cache.get(ip)
        if cached is not None:
            expire_at, geo = cached
            if expire_at > time.monotonic():
                self._cache.move_to_end(ip)  # LRU：命中即视为最近使用
                return geo
            self._cache.pop(ip, None)

        # 开启“离线优先”且离线库已加载时，未命中的 IP 直接放弃，不再联网解析
        skip_online = self.offline_only and self._reader is not None
        # 配置没就绪（缺 {ip}/缺 key/已关闭）时不要发请求：直接走离线或 None，
        # 并且只 debug 一次，避免每个事件都刷日志
        online_ready = self.online_fallback and not skip_online and self._online_ready()
        if self.online_fallback and not skip_online and not online_ready:
            self._log_not_ready_once()
        if self.prefer_online and online_ready:
            # 用户选择「优先在线」：先请求接口，失败或没取到再回退本地库
            geo = await self._resolve_online(ip)
            if geo is None:
                geo = self._resolve_offline(ip)
        else:
            geo = self._resolve_offline(ip)
            if geo is None and online_ready:
                geo = await self._resolve_online(ip)
        if geo is not None:
            ttl = self.online.cache_seconds
            if ttl > 0:
                self._cache[ip] = (time.monotonic() + ttl, geo)
                self._cache.move_to_end(ip)
                self._trim_cache()
        return geo

    def _online_ready(self) -> bool:
        """在线通道是否可用：开关打开、模板含 {ip}、需要 Key 的预设已填 Key。"""
        config = self.online
        if not config.is_ready():
            return False
        preset = config.preset
        if preset.get("need_key") and not config.api_key:
            return False
        return True

    def _log_not_ready_once(self) -> None:
        """在线配置未就绪时只提示一次（debug 级别，不干扰正常日志）。"""
        if self._not_ready_logged:
            return
        self._not_ready_logged = True
        config = self.online
        missing = []
        if not config.enabled:
            missing.append("在线解析已关闭")
        if "{ip}" not in (config.url_template or ""):
            missing.append("地址模板缺少 {ip}")
        if config.preset.get("need_key") and not config.api_key:
            missing.append("缺少 API Key")
        logger.debug("在线 GeoIP 未就绪，已跳过在线解析：%s", "；".join(missing) or "配置未启用")

    def _trim_cache(self) -> None:
        """缓存超过 MAX_CACHE_ENTRIES 时按 LRU 淘汰最久未使用的条目。"""
        while len(self._cache) > MAX_CACHE_ENTRIES:
            self._cache.popitem(last=False)

    def _is_negative(self, ip: str) -> bool:
        """该 IP 是否处于短期负缓存中（限流/校验失败后不再打网络）。"""
        expire_at = self._negative.get(ip)
        if expire_at is None:
            return False
        if expire_at > time.monotonic():
            return True
        self._negative.pop(ip, None)
        return False

    def _mark_negative(self, ip: str, seconds: float = NEGATIVE_CACHE_SECONDS) -> None:
        """把 IP 放进短期负缓存，并做容量控制（超过上限淘汰最旧的）。"""
        self._negative[ip] = time.monotonic() + max(0.0, seconds)
        self._negative.move_to_end(ip)
        while len(self._negative) > MAX_CACHE_ENTRIES:
            self._negative.popitem(last=False)

    def _resolve_offline(self, ip: str) -> GeoInfo | None:
        """使用本地 mmdb 查询城市级位置。"""
        if not self._reader:
            return None
        try:
            resp = self._reader.city(ip)
        except Exception:  # 地址未收录时返回 None
            return None
        if resp.location.latitude is None:
            return None
        return GeoInfo(
            country=resp.country.name or resp.registered_country.name,
            country_code=resp.country.iso_code,
            city=resp.city.name,
            lat=resp.location.latitude,
            lon=resp.location.longitude,
        )

    def _build_url(self, ip: str) -> str:
        """按模板拼出请求地址，并把 API Key 填进去。

        `{key}` 一律用 `quote_plus` 编码后替换，避免明文 Key 里的 `&`、`#`、空格等
        字符篡改查询串（也是注入到别的参数里的入口）。
        """
        config = self.online
        url = config.url_template.replace("{ip}", quote(ip, safe=""))
        if "{key}" in url:
            return url.replace("{key}", quote_plus(config.api_key or "", safe=""))
        return url

    async def _ensure_url_safe(self) -> None:
        """请求前校验在线地址（SSRF 防护），成功结果按模板缓存 URL_VALIDATE_TTL 秒。

        getaddrinfo 会阻塞事件循环，放到线程池里执行；校验失败抛 RuntimeError。
        失败结论也短暂缓存（URL_VALIDATE_FAIL_TTL），避免模板配错/DNS 故障时
        每个事件都重复解析一次，但仍然继续拒绝请求。
        """
        template = self.online.url_template
        now = time.monotonic()
        failure = self._url_error_until.get(template)
        if failure is not None:
            expire_at, message = failure
            if expire_at > now:
                raise RuntimeError(message)
            self._url_error_until.pop(template, None)
        expire_at = self._url_safe_until.get(template)
        if expire_at is not None and expire_at > now:
            return
        try:
            await asyncio.to_thread(_validate_online_url, template)
        except RuntimeError as exc:
            if len(self._url_error_until) >= 64:  # 兜底：模板数量有限，正常不会触发
                self._url_error_until.clear()
            self._url_error_until[template] = (now + URL_VALIDATE_FAIL_TTL, str(exc))
            raise
        self._url_error_until.pop(template, None)
        self._url_safe_until[template] = time.monotonic() + URL_VALIDATE_TTL

    def _note_unsafe_url(self, message: str) -> None:
        """记录地址不安全的状态，同一模板只 warning 一次（否则每条事件刷一条）。"""
        self.last_error = message
        template = self.online.url_template
        if template in self._url_warned:
            return
        if len(self._url_warned) > 64:  # 模板很少，这里只是兜底防止无限增长
            self._url_warned.clear()
        self._url_warned.add(template)
        logger.warning("在线解析地址不安全，已跳过在线查询：%s", message)

    def _parse_payload(self, ip: str, payload: Any) -> GeoInfo | None:
        """按配置的字段路径把 JSON 转换成 GeoInfo。"""
        config = self.online
        if not isinstance(payload, dict):
            return None
        if config.success_path:
            actual = _dig(payload, config.success_path)
            if config.success_value and str(actual) != str(config.success_value):
                return None
        lat, lon = _parse_coords(
            _dig(payload, config.field_lat),
            _dig(payload, config.field_lon) if config.field_lon else None,
            config.coord_order,
        )
        country = _dig(payload, config.field_country) if config.field_country else None
        city = _dig(payload, config.field_city) if config.field_city else None
        country_code = (
            _dig(payload, config.field_country_code) if config.field_country_code else None
        )
        country = str(country).strip() if country not in (None, "") else None
        city = str(city).strip() if city not in (None, "") else None
        country_code = str(country_code).strip().upper() if country_code not in (None, "") else None
        if not any((country, city, country_code, lat, lon)):
            return None
        return GeoInfo(country=country, country_code=country_code, city=city, lat=lat, lon=lon)

    async def _ensure_client(self, config: OnlineGeoConfig) -> httpx.AsyncClient:
        """按配置的 timeout 复用/重建 HTTP 客户端。

        加锁：并发事件同时进来时可能各建一个 AsyncClient，旧的没人关就泄漏了。
        """
        lock = self._client_lock
        if lock is None:
            lock = self._client_lock = asyncio.Lock()
        async with lock:
            if self._client is None or self._client_timeout != config.timeout_seconds:
                if self._client is not None:
                    await self._client.aclose()
                self._client = httpx.AsyncClient(
                    timeout=config.timeout_seconds,
                    limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                )
                self._client_timeout = config.timeout_seconds
            return self._client

    async def _acquire_slot(self, config: OnlineGeoConfig) -> bool:
        """检查并占用一次请求配额；被限流返回 False。

        「读 _last_request → 判断 → 写 _last_request」必须原子：并发事件同时通过检查
        会直接打爆对方接口的免费额度（ip-api 45 次/分钟），所以用 asyncio.Lock 包住。
        """
        if config.min_interval <= 0:
            return True
        lock = self._rate_lock
        if lock is None:
            lock = self._rate_lock = asyncio.Lock()
        async with lock:
            now = time.monotonic()
            if now - self._last_request < config.min_interval:
                return False
            self._last_request = now
            return True

    async def _fetch(self, ip: str) -> GeoInfo | None:
        """真正发一次在线请求（含地址校验、节流与负缓存）。"""
        config = self.online
        try:
            await self._ensure_url_safe()
        except RuntimeError as exc:  # 自定义模板指向内网/云元数据时拒绝请求
            self._note_unsafe_url(str(exc))
            return None
        if self._is_negative(ip):
            # 短期负缓存：同一批事件里同一个 IP 不再反复打网络
            return None
        if not await self._acquire_slot(config):
            self._mark_negative(ip)
            logger.debug(
                "在线 GeoIP 被节流（min_interval=%ss），%s 进入 %.0fs 负缓存",
                config.min_interval,
                ip,
                NEGATIVE_CACHE_SECONDS,
            )
            return None
        client = await self._ensure_client(config)
        params: dict[str, str] = {}
        if config.api_key and config.key_param and "{key}" not in config.url_template:
            params[config.key_param] = config.api_key
        if config.provider == "ip-api":
            params.setdefault("fields", "status,country,countryCode,city,lat,lon")
            params.setdefault("lang", "zh-CN")
        try:
            response = await client.get(
                self._build_url(ip), params=params or None, headers=config.extra_headers or None
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            # httpx 的异常信息里带完整 URL（含 key），必须打码后再落日志/last_error
            detail = _mask_text(f"{type(exc).__name__}: {exc}", config.api_key)
            self.last_error = detail
            logger.debug("在线 GeoIP 查询失败 %s: %s", ip, detail)
            return None
        geo = self._parse_payload(ip, payload)
        if geo is None:
            self.last_error = "接口返回成功但未能解析出地理信息，请检查字段路径"
        else:
            self.last_error = ""
        return geo

    async def _resolve_online(self, ip: str) -> GeoInfo | None:
        return await self._fetch(ip)

    async def test(self, ip: str, force_online: bool = False) -> dict[str, Any]:
        """手动测试一次解析：不过缓存、不受节流影响，返回中间信息便于排错。

        force_online 为真时跳过本地离线库，直接请求在线接口——配置页测的就是在线通道，
        否则常见的公网 IP 会被离线库直接命中，看起来像「测了个假的」。
        """
        if not is_valid_ip(ip):
            return {
                "ok": False,
                "message": f"{ip} 不是合法 IP",
                "geo": None,
                "raw": None,
                "source": "",
            }
        if is_internal_ip(ip):
            return {
                "ok": False,
                "message": f"{ip} 是内网/回环地址，不做解析",
                "geo": None,
                "raw": None,
                "source": "",
            }
        if not force_online:
            offline = self._resolve_offline(ip)
            if offline is not None:
                return {
                    "ok": True,
                    "message": "命中本地离线库（如需验证在线接口，请勾选「跳过本地离线库」）",
                    "geo": offline.model_dump(),
                    "raw": None,
                    "url": "",
                    "source": "offline",
                }
        if not self.online.is_ready():
            return {
                "ok": False,
                "message": "在线解析未启用或地址模板缺少 {ip}",
                "geo": None,
                "raw": None,
                "url": "",
                "source": "",
            }
        config = self.online
        # 后台「测试」接口允许用户填自定义模板，因此这里同样要做 SSRF 校验，
        # 校验失败把可读原因放在 message 里返回（而不是抛 500 或把请求发到内网）
        try:
            await self._ensure_url_safe()
        except RuntimeError as exc:
            self._note_unsafe_url(str(exc))
            return {
                "ok": False,
                "message": str(exc),
                "geo": None,
                "raw": None,
                "url": _mask_url(config.url_template),
                "source": "",
            }
        client = await self._ensure_client(config)
        params: dict[str, str] = {}
        if config.api_key and config.key_param and "{key}" not in config.url_template:
            params[config.key_param] = config.api_key
        if config.provider == "ip-api":
            params.setdefault("fields", "status,country,countryCode,city,lat,lon")
            params.setdefault("lang", "zh-CN")
        url = self._build_url(ip)
        try:
            response = await client.get(
                url, params=params or None, headers=config.extra_headers or None
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            return {
                "ok": False,
                "message": _mask_text(f"请求失败：{type(exc).__name__}: {exc}", config.api_key),
                "geo": None,
                "raw": None,
                "url": _mask_url(url),
                "source": "",
            }
        geo = self._parse_payload(ip, payload)
        return {
            "ok": geo is not None,
            "message": "解析成功" if geo is not None else "接口有响应，但字段路径没取到地理信息",
            "geo": geo.model_dump() if geo else None,
            "raw": payload if isinstance(payload, dict) else {"payload": str(payload)[:500]},
            "url": _mask_url(url),
            "source": "online",
        }

    async def test_with(
        self, ip: str, config: OnlineGeoConfig, force_online: bool = False
    ) -> dict[str, Any]:
        """用临时配置测试（不清缓存、不影响已保存配置）。"""
        original = self.online
        self.online = config
        try:
            return await self.test(ip, force_online=force_online)
        finally:
            self.online = original

    def offline_loaded(self) -> bool:
        """离线库是否已成功加载。"""
        return self._reader is not None

    def cache_size(self) -> int:
        """当前缓存条数（用于界面展示）。"""
        return len(self._cache)
