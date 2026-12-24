"""AI 告警分析：按需把「单条告警」连同它的日志样本发给大模型，产出研判结论。

设计要点：
1. 只在管理员点击「AI 分析」时调用，不自动分析全部告警（成本与数据外发都可控）；
2. 配置与密钥独立存放在系统库的 kv 表中（键 ``ai_config``），不写入 .env、
   也绝不进日志；接口对外只返回掩码后的密钥；
3. 支持所有 OpenAI 兼容接口（DeepSeek/通义/自建 vLLM/Ollama 等）以及 Anthropic
   Messages 接口；HTTP 直接用 httpx（后端已有依赖），不引入新的第三方包。
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# 系统库中保存 AI 配置的键名
AI_CONFIG_KEY = "ai_config"
# 密钥掩码后仍保留的尾部字符数，便于管理员确认「是不是同一把钥匙」
SECRET_TAIL = 4
# 单条告警最多喂给模型的原始日志条数（防止把整库日志发出去）
DEFAULT_MAX_SAMPLE_EVENTS = 5
# 同时进行的分析请求上限：超出直接拒绝，避免刷爆额度与内存
MAX_CONCURRENT_ANALYSES = 2


@dataclass
class ProviderPreset:
    """服务商预设：给出默认接口地址与默认模型，用户仍可覆盖。"""

    label: str
    base_url: str
    model: str
    protocol: str  # openai | anthropic


PROVIDERS: dict[str, ProviderPreset] = {
    "deepseek": ProviderPreset("DeepSeek", "https://api.deepseek.com/v1", "deepseek-chat", "openai"),
    "openai": ProviderPreset("OpenAI", "https://api.openai.com/v1", "gpt-4o-mini", "openai"),
    "qwen": ProviderPreset(
        "通义千问（DashScope 兼容模式）",
        "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "qwen-plus",
        "openai",
    ),
    "anthropic": ProviderPreset(
        "Anthropic Claude", "https://api.anthropic.com", "claude-3-5-sonnet-latest", "anthropic"
    ),
    "ollama": ProviderPreset("本地 Ollama", "http://127.0.0.1:11434/v1", "qwen2.5:7b", "openai"),
    "custom": ProviderPreset("自定义（OpenAI 兼容）", "", "", "openai"),
}


@dataclass
class AIConfig:
    """AI 分析的运行配置（密钥不参与日志输出）。"""

    enabled: bool = False
    provider: str = "deepseek"
    base_url: str = ""
    model: str = ""
    api_key: str = ""
    temperature: float = 0.2
    max_tokens: int = 1024
    timeout_seconds: int = 60
    max_sample_events: int = DEFAULT_MAX_SAMPLE_EVENTS
    system_prompt: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def preset(self) -> ProviderPreset:
        """取当前服务商预设（未知服务商退化为自定义）。"""
        return PROVIDERS.get(self.provider, PROVIDERS["custom"])

    @property
    def protocol(self) -> str:
        """请求协议：openai 或 anthropic。"""
        return self.preset.protocol

    @property
    def effective_base_url(self) -> str:
        """实际使用的接口地址（用户未填则用预设）。"""
        return (self.base_url or self.preset.base_url).rstrip("/")

    @property
    def effective_model(self) -> str:
        """实际使用的模型名（用户未填则用预设）。"""
        return self.model or self.preset.model

    def is_ready(self) -> bool:
        """配置是否足以发起一次分析。"""
        if not self.enabled:
            return False
        if not self.effective_base_url or not self.effective_model:
            return False
        # 本地 Ollama 通常不需要密钥
        return bool(self.api_key) or self.provider == "ollama"

    def public(self) -> dict[str, Any]:
        """对外展示用配置：密钥只回掩码；未配置时回空串以便前端区分「没配过」。"""
        data = asdict(self)
        data.pop("extra", None)
        data["api_key"] = mask_secret(self.api_key)
        data["api_key_set"] = bool(self.api_key)
        data["base_url"] = self.base_url
        data["effective_base_url"] = self.effective_base_url
        data["effective_model"] = self.effective_model
        data["ready"] = self.is_ready()
        data["protocol"] = self.protocol
        return data


def mask_secret(secret: str) -> str:
    """把密钥掩码成 ``sk-****abcd`` 形式；空值原样返回空串。"""
    if not secret:
        return ""
    if len(secret) <= SECRET_TAIL:
        return "*" * len(secret)
    return f"{secret[:3]}****{secret[-SECRET_TAIL:]}"


def config_from_dict(raw: dict[str, Any] | None) -> AIConfig:
    """从字典构造配置，忽略未知键，容忍类型不一致的历史数据。"""
    if not raw:
        return AIConfig()
    known = {f for f in AIConfig.__dataclass_fields__ if f != "extra"}
    kwargs: dict[str, Any] = {}
    for key in known:
        if key in raw and raw[key] is not None:
            kwargs[key] = raw[key]
    if "provider" in kwargs and kwargs["provider"] not in PROVIDERS:
        kwargs["provider"] = "custom"
    for name, caster, low, high in (
        ("temperature", float, 0.0, 2.0),
        ("max_tokens", int, 64, 32000),
        ("timeout_seconds", int, 5, 600),
        ("max_sample_events", int, 0, 50),
    ):
        if name in kwargs:
            try:
                value = caster(kwargs[name])
            except (TypeError, ValueError):
                continue
            kwargs[name] = min(max(value, low), high)
    return AIConfig(**kwargs)


def load_config(system: Any) -> AIConfig:
    """从系统库读取 AI 配置（读不到或解析失败时返回默认配置）。"""
    try:
        raw = system.get_value(AI_CONFIG_KEY)
    except Exception as exc:  # 配置损坏不应影响告警分析之外的任何功能
        logger.warning("读取 AI 配置失败：%s", exc)
        return AIConfig()
    return config_from_dict(raw if isinstance(raw, dict) else None)


def save_config(system: Any, config: AIConfig) -> None:
    """把 AI 配置写回系统库。"""
    payload = asdict(config)
    payload.pop("extra", None)
    system.set_value(AI_CONFIG_KEY, payload)


# ---------------- 每个账号自己的 AI 配置 ----------------


def get_user_config(system: Any, username: str) -> AIConfig:
    """读取某账号的个人 AI 配置（不存在返回未启用的默认配置）。"""
    try:
        raw = system.get_user_ai_config(username)
    except Exception as exc:  # noqa: BLE001 - 读取失败按未配置处理
        logger.warning("读取账号 %s 的个人 AI 配置失败：%s", username, exc)
        return AIConfig()
    return config_from_dict(raw if isinstance(raw, dict) else None)


def save_user_config(system: Any, username: str, config: AIConfig) -> None:
    """保存某账号的个人 AI 配置。"""
    payload = asdict(config)
    payload.pop("extra", None)
    system.save_user_ai_config(username, payload)


def resolve_for_user(
    system: Any, admin_config: AIConfig, username: str, role: str = "operator"
) -> tuple[AIConfig, str]:
    """决定某账号做 AI 研判时使用哪一套配置，返回 (配置, 来源)。

    优先级：
    1. 账号自己的个人 API（个人设置里启用且完整）→ 来源 personal；
    2. 管理员 API：仅当账号是管理员，或被管理员在「用户管理」里授权
       （users.admin_ai=1）时可用 → 来源 admin；
    3. 都没有则抛 AIError(400) 提示去「个人设置」配置自己的 API。
    """
    personal = get_user_config(system, username)
    if personal.is_ready():
        return personal, "personal"
    allowed = role == "admin"
    if not allowed:
        try:
            user = system.get_user(username) or {}
            allowed = bool(user.get("admin_ai"))
        except Exception:  # noqa: BLE001
            allowed = False
    if allowed and admin_config.is_ready():
        return admin_config, "admin"
    if personal.enabled:
        raise AIError(
            "你的个人 AI 配置不完整：请到「个人设置 → AI 配置」填写接口地址、模型与 API Key",
            status_code=400,
        )
    raise AIError(
        "尚未配置可用的 AI 接口：请到「个人设置 → AI 配置」填写自己的 API；"
        "或联系管理员在用户管理中授权使用管理员 API",
        status_code=400,
    )


def apply_update(config: AIConfig, changes: dict[str, Any]) -> AIConfig:
    """把管理接口传来的增量字段合并进现有配置。

    特殊约定：``api_key`` 为 None 表示「不修改」，为空串表示「清空」。
    """
    data = asdict(config)
    for key, value in changes.items():
        if key not in data or value is None:
            continue
        data[key] = value
    if data.get("provider") not in PROVIDERS:
        data["provider"] = "custom"
    return config_from_dict(data)


# ---------------------------------------------------------------- 提示词


SYSTEM_PROMPT = (
    "你是一名资深的安全运营（SOC）分析师，负责对 SIEM 告警做快速研判。\n"
    "请只依据用户提供的告警内容与日志样本作答，不要臆造不存在的事实；\n"
    "信息不足以判断时，明确指出还需要哪些日志或字段。\n"
    "输出使用简体中文，Markdown 格式，严格按以下小节组织：\n"
    "## 结论\n（一行给出 真实攻击 / 疑似攻击 / 误报 / 信息不足 之一，并说明置信度）\n"
    "## 判断依据\n（逐条对应日志事实）\n"
    "## 攻击链推测\n（若成立，说明阶段与可能技战术；不成立则写「不适用」）\n"
    "## 处置建议\n（可执行的具体动作，按优先级排序）\n"
    "## 建议排查的字段或日志\n（用于进一步确认）"
)


def build_prompt(alert: dict[str, Any], config: AIConfig) -> str:
    """把一条告警（含有限条日志样本）拼成给模型的用户消息。"""
    samples = alert.get("samples") or []
    try:
        limit = int(config.max_sample_events)
    except (TypeError, ValueError):
        limit = DEFAULT_MAX_SAMPLE_EVENTS
    selected = samples[:limit] if limit > 0 else []

    lines: list[str] = ["# 待分析告警"]
    for label, key in (
        ("告警名称", "rule_name"),
        ("规则 ID", "rule_id"),
        ("等级", "severity"),
        ("状态", "status"),
        ("首次出现", "first_seen"),
        ("最近出现", "last_seen"),
        ("合并次数", "count"),
        ("聚合分组", "group_key"),
        ("源 IP", "src_ip"),
        ("目的 IP", "dst_ip"),
        ("主机", "host"),
        ("账号", "user"),
        ("描述", "description"),
    ):
        value = alert.get(key)
        if value not in (None, "", []):
            lines.append(f"- {label}：{value}")

    tags = alert.get("tags") or []
    if tags:
        lines.append(f"- 标签：{', '.join(str(t) for t in tags)}")
    geo = alert.get("geo") or {}
    if geo:
        place = " / ".join(str(geo.get(k)) for k in ("country", "city") if geo.get(k))
        if place:
            lines.append(f"- 地理位置：{place}")

    if selected:
        lines.append(f"\n# 命中日志样本（共 {len(samples)} 条，已截取 {len(selected)} 条）")
        for index, sample in enumerate(selected, 1):
            if isinstance(sample, dict):
                stamp = sample.get("timestamp", "")
                raw = str(sample.get("raw", ""))[:1500]
                lines.append(f"{index}. [{stamp}] {raw}")
            else:
                lines.append(f"{index}. {str(sample)[:1500]}")
    else:
        lines.append("\n# 命中日志样本\n（无样本，仅依据告警描述判断）")

    lines.append("\n请给出研判结论。")
    return "\n".join(lines)


# ---------------------------------------------------------------- 模型调用


class AIError(Exception):
    """调用大模型失败；``status_code`` 为建议回给前端的 HTTP 状态码。"""

    def __init__(self, message: str, status_code: int = 502) -> None:
        """记录失败原因与建议状态码。"""
        super().__init__(message)
        self.status_code = status_code


def _extract_text(body: dict[str, Any], protocol: str) -> str:
    """按协议从响应体中取出正文文本。"""
    if protocol == "anthropic":
        blocks = body.get("content") or []
        parts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        return "\n".join(p for p in parts if p).strip()
    choices = body.get("choices") or []
    if not choices:
        return ""
    return str(choices[0].get("message", {}).get("content") or "").strip()


async def complete(config: AIConfig, prompt: str, timeout: float | None = None) -> str:
    """调用大模型补全，返回正文文本；失败抛 AIError。"""
    if not config.effective_base_url:
        raise AIError("未配置接口地址（base_url）", status_code=400)
    if not config.effective_model:
        raise AIError("未配置模型名称", status_code=400)

    protocol = config.protocol
    if protocol == "anthropic":
        url = f"{config.effective_base_url}/v1/messages"
        headers = {
            "x-api-key": config.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": config.effective_model,
            "max_tokens": int(config.max_tokens),
            "temperature": float(config.temperature),
            "messages": [{"role": "user", "content": prompt}],
        }
        if config.system_prompt or SYSTEM_PROMPT:
            payload["system"] = config.system_prompt or SYSTEM_PROMPT
    else:
        url = f"{config.effective_base_url}/chat/completions"
        headers = {"content-type": "application/json"}
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key}"
        payload = {
            "model": config.effective_model,
            "temperature": float(config.temperature),
            "max_tokens": int(config.max_tokens),
            "messages": [
                {"role": "system", "content": config.system_prompt or SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }

    wait = float(timeout if timeout is not None else config.timeout_seconds)
    try:
        async with httpx.AsyncClient(timeout=wait) as client:
            response = await client.post(url, json=payload, headers=headers)
    except httpx.TimeoutException as exc:
        raise AIError(f"调用大模型超时（{wait:.0f} 秒）：{exc}", status_code=504) from exc
    except httpx.HTTPError as exc:
        raise AIError(f"无法连接大模型接口 {url}：{exc}", status_code=502) from exc

    if response.status_code >= 400:
        # 注意：这里只截取响应体，绝不回显请求头里的密钥
        detail = response.text[:300].replace("\n", " ")
        if response.status_code in (401, 403):
            raise AIError(f"模型接口鉴权失败（HTTP {response.status_code}）：请检查 API Key。{detail}", status_code=400)
        if response.status_code == 404:
            raise AIError(f"模型接口返回 404：请检查 base_url 与模型名。{detail}", status_code=400)
        if response.status_code == 429:
            raise AIError(f"模型接口限流（HTTP 429）：{detail}", status_code=429)
        raise AIError(f"模型接口返回 HTTP {response.status_code}：{detail}", status_code=502)

    try:
        body = response.json()
    except ValueError as exc:
        raise AIError(f"模型返回非 JSON 响应：{exc}", status_code=502) from exc

    text = _extract_text(body, protocol)
    if not text:
        raise AIError("模型返回了空内容，请检查模型名或接口地址是否正确", status_code=502)
    usage = body.get("usage") or {}
    logger.info(
        "AI 分析完成：模型=%s 输入tokens=%s 输出tokens=%s",
        config.effective_model,
        usage.get("prompt_tokens", "-"),
        usage.get("completion_tokens", "-"),
    )
    return text


class AnalysisGate:
    """限制并发分析数量，避免一次点太多把额度与内存打满。"""

    def __init__(self, limit: int = MAX_CONCURRENT_ANALYSES) -> None:
        """初始化并发上限。"""
        self._semaphore = asyncio.Semaphore(limit)
        self._limit = limit
        self._active = 0

    @property
    def active(self) -> int:
        """当前进行中的分析数量。"""
        return self._active

    async def __aenter__(self) -> "AnalysisGate":
        """占用一个并发名额；已满则立即失败。"""
        if self._semaphore.locked() and self._active >= self._limit:
            raise AIError(f"同时进行的 AI 分析已达上限（{self._limit} 个），请稍后重试", status_code=429)
        await self._semaphore.acquire()
        self._active += 1
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        """释放并发名额。"""
        self._active -= 1
        self._semaphore.release()
