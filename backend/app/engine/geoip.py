"""GeoIP 解析模块：为攻击源 IP 补充地理坐标，用于攻击地图。

优先级：本地 MaxMind mmdb 文件 > 在线解析（接口、字段映射均可后台自定义）> 不解析。

在线解析的行为都在「系统设置 → GeoIP」里配置，支持 ip-api / ipinfo / 高德 / 自定义：
- 请求地址是模板，`{ip}` 会替换成目标 IP，`{key}` 会替换成 API Key；
- 返回字段用 JSON 路径（支持 `a.b.c` 与 `list.0.name`）映射到国家 / 国家码 / 城市 / 经纬度；
- 成功结果按 TTL 缓存；失败与限流不写缓存，避免「一次没查到就永远不再查」。
"""
from __future__ import annotations

import logging
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx

from app.models.schemas import GeoInfo
from app.utils.net import is_internal_ip, is_valid_ip

logger = logging.getLogger(__name__)

GEO_CONFIG_KEY = "geoip_online_config"
SECRET_TAIL = 4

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
        # ip -> (过期时间戳, GeoInfo | None)
        self._cache: dict[str, tuple[float, GeoInfo | None]] = {}
        self._last_request = 0.0
        self._client: httpx.AsyncClient | None = None
        self._client_timeout: int | None = None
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
                return geo
            self._cache.pop(ip, None)

        # 开启“离线优先”且离线库已加载时，未命中的 IP 直接放弃，不再联网解析
        skip_online = self.offline_only and self._reader is not None
        online_ready = self.online_fallback and self.online.enabled and not skip_online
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
        if len(self._cache) > 20000:  # 简单容量控制
            self._cache.clear()
        return geo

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
        """按模板拼出请求地址，并把 API Key 填进去。"""
        config = self.online
        url = config.url_template.replace("{ip}", ip)
        if "{key}" in url:
            return url.replace("{key}", config.api_key)
        return url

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
        """按配置的 timeout 复用/重建 HTTP 客户端。"""
        if self._client is None or self._client_timeout != config.timeout_seconds:
            if self._client is not None:
                await self._client.aclose()
            self._client = httpx.AsyncClient(timeout=config.timeout_seconds)
            self._client_timeout = config.timeout_seconds
        return self._client

    async def _fetch(self, ip: str) -> GeoInfo | None:
        """真正发一次在线请求（含节流）。"""
        config = self.online
        elapsed = time.monotonic() - self._last_request
        if config.min_interval > 0 and elapsed < config.min_interval:
            # 被节流时直接放弃本次（不写缓存），后续事件或手动解析会再试
            return None
        client = await self._ensure_client(config)
        self._last_request = time.monotonic()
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
            self.last_error = f"{type(exc).__name__}: {exc}"
            logger.debug("在线 GeoIP 查询失败 %s: %s", ip, exc)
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
                "message": f"请求失败：{type(exc).__name__}: {exc}",
                "geo": None,
                "raw": None,
                "url": url,
                "source": "",
            }
        geo = self._parse_payload(ip, payload)
        return {
            "ok": geo is not None,
            "message": "解析成功" if geo is not None else "接口有响应，但字段路径没取到地理信息",
            "geo": geo.model_dump() if geo else None,
            "raw": payload if isinstance(payload, dict) else {"payload": str(payload)[:500]},
            "url": url,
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
