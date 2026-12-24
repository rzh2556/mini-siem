"""预警通知：按阈值把告警推送到 Webhook / 邮件 / 钉钉 / 企业微信。

设计要点：

1. **渠道抽象**：每个渠道实现 ``send(subject, content, payload)``，新增渠道只需加一个类；
2. **静默期**：同一（规则 + 主机）在静默期内只推送一次，避免攻击持续时刷屏；
3. **失败隔离**：发送失败只记日志与统计，绝不影响告警落库；
4. **异步旁路**：通知在后台任务里执行，不阻塞日志接收链路。
"""
from __future__ import annotations

import asyncio
import json
import logging
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.header import Header
from email.mime.text import MIMEText
from typing import Any

import httpx

from app.utils.outbound import UrlNotSafeError, validate_outbound_url

logger = logging.getLogger(__name__)

# 通知发送超时（秒）
SEND_TIMEOUT = 10.0
# 静默期：同规则同主机在该时间内只通知一次（秒）
DEFAULT_SILENCE_SECONDS = 600
# 内网 Webhook 的逃生口环境变量：自建内网通知服务（如钉钉代理、企业邮件网关）写这里。
# 与 GeoIP 的处理方式一致——只有部署方能设置，后台配置界面写不进去。
ALLOWED_HOSTS_ENV = "SIEM_NOTIFY_ALLOWED_HOSTS"


@dataclass
class NotifyConfig:
    """通知总配置。"""

    enabled: bool = False
    # 触发通知的最低风险等级
    min_risk_level: str = "high"
    # 触发通知的最低风险分（0 表示不限）
    min_risk_score: float = 0.0
    silence_seconds: int = DEFAULT_SILENCE_SECONDS
    channels: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """序列化（邮件密码打码，与 AI 配置的密钥处理方式一致）。"""
        channels = []
        for channel in self.channels:
            item = dict(channel)
            if item.get("smtp_password"):
                item["smtp_password"] = mask_secret(str(item["smtp_password"]))
            channels.append(item)
        return {
            "enabled": self.enabled,
            "min_risk_level": self.min_risk_level,
            "min_risk_score": self.min_risk_score,
            "silence_seconds": self.silence_seconds,
            "channels": channels,
        }


def mask_secret(value: str) -> str:
    """把密钥打码成 **** 加尾部若干位。"""
    if not value:
        return ""
    if len(value) <= 8:
        return "****"
    return f"{value[:2]}****{value[-4:]}"


RISK_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class Notifier:
    """通知调度器：判定是否要发、按渠道发送、维护静默期。"""

    def __init__(self, config: NotifyConfig | None = None) -> None:
        """初始化配置与静默期状态。"""
        self.config = config or NotifyConfig()
        # (rule_id, host) -> 上次通知时间
        self._last_sent: dict[tuple[str, str], datetime] = {}
        # 运行统计，便于在设置页显示「最近发了几条、失败几次」
        self.stats = {"sent": 0, "failed": 0, "skipped": 0, "last_error": None, "last_sent_at": None}
        # 系统库（可选）：用于按「主机负责账号」把告警邮件额外发给负责人
        self.system: Any = None

    def set_system(self, system: Any) -> None:
        """注入系统库，用于按主机归属解析负责人邮箱。"""
        self.system = system

    def _owner_emails(self, host: str | None) -> list[str]:
        """返回某主机负责账号（启用且有邮箱）的邮箱列表。"""
        if self.system is None or not host:
            return []
        try:
            return list(self.system.email_for_host(host))
        except Exception:  # noqa: BLE001 - 查询失败不影响正常通知
            return []

    @staticmethod
    def _channel_for_alert(channel: dict[str, Any], owner_emails: list[str]) -> dict[str, Any]:
        """邮件渠道附带主机负责人的邮箱（与渠道配置里的 mail_to 合并去重）。"""
        if channel.get("type") != "email" or not owner_emails:
            return channel
        configured = [
            addr.strip()
            for addr in str(channel.get("mail_to") or "").split(",")
            if addr.strip()
        ]
        seen: set[str] = set()
        merged: list[str] = []
        for addr in [*configured, *owner_emails]:
            lowered = addr.lower()
            if lowered not in seen:
                seen.add(lowered)
                merged.append(addr)
        return {**channel, "mail_to": ", ".join(merged)}

    def update_config(self, config: NotifyConfig) -> None:
        """热更新配置（后台保存设置时调用）。"""
        self.config = config

    def should_notify(self, alert: dict[str, Any], now: datetime | None = None) -> bool:
        """判断这条告警是否需要通知（等级、风险分与静默期）。"""
        if not self.config.enabled or not self.config.channels:
            return False
        risk_level = str(alert.get("risk_level") or alert.get("severity") or "low")
        if RISK_ORDER.get(risk_level, 1) < RISK_ORDER.get(self.config.min_risk_level, 3):
            return False
        if self.config.min_risk_score and float(alert.get("risk_score") or 0) < self.config.min_risk_score:
            return False
        moment = now or datetime.now(timezone.utc)
        key = (str(alert.get("rule_id") or ""), str(alert.get("host") or ""))
        last = self._last_sent.get(key)
        if last and (moment - last).total_seconds() < self.config.silence_seconds:
            return False
        self._last_sent[key] = moment
        return True

    def prune(self) -> None:
        """清理过期的静默期记录，防止内存无限增长。"""
        if not self._last_sent:
            return
        cutoff = datetime.now(timezone.utc).timestamp() - max(self.config.silence_seconds * 4, 3600)
        for key in [
            key for key, moment in self._last_sent.items() if moment.timestamp() < cutoff
        ]:
            self._last_sent.pop(key, None)

    async def notify_alert(self, alert: dict[str, Any]) -> int:
        """异步推送一条告警，返回成功发送的渠道数。"""
        if not self.should_notify(alert):
            self.stats["skipped"] += 1
            return 0
        subject, content = build_message(alert)
        sent = 0
        owner_emails = self._owner_emails(str(alert.get("host") or ""))
        for channel in self.config.channels:
            if not channel.get("enabled", True):
                continue
            try:
                target = self._channel_for_alert(channel, owner_emails)
                await send_to_channel(target, subject, content, alert)
                sent += 1
            except Exception as exc:  # noqa: BLE001 - 单个渠道失败不影响其它渠道
                self.stats["failed"] += 1
                self.stats["last_error"] = f"{channel.get('name')}: {exc}"
                logger.warning("通知渠道 %s 发送失败：%s", channel.get("name"), exc)
        if sent:
            self.stats["sent"] += 1
            self.stats["last_sent_at"] = datetime.now(timezone.utc).isoformat()
        return sent

    async def test_channel(self, channel: dict[str, Any]) -> tuple[bool, str]:
        """测试单个渠道连通性。"""
        try:
            await send_to_channel(
                channel,
                "【Mini SIEM】通知测试",
                "这是一条测试消息，收到说明渠道配置正确。",
                {"rule_name": "测试", "severity": "low", "host": "test-host"},
            )
            return True, "发送成功，请检查接收端"
        except Exception as exc:  # noqa: BLE001
            return False, f"发送失败：{exc}"


def build_message(alert: dict[str, Any]) -> tuple[str, str]:
    """生成通知标题与正文（Markdown，兼容钉钉/企微/邮件）。"""
    rule = alert.get("rule_name") or "安全告警"
    level = alert.get("severity") or "medium"
    host = alert.get("host") or "-"
    src = alert.get("src_ip") or "-"
    score = alert.get("risk_score")
    subject = f"【安全告警】{rule} · {level.upper()} · {host}"
    lines = [
        f"### {subject}",
        "",
        f"- **规则**：{rule}",
        f"- **等级**：{level}"
        + (f" · 风险分 {score}" if score is not None else ""),
        f"- **受影响主机**：{host}",
        f"- **源 IP**：{src}",
        f"- **关联次数**：{alert.get('count', 1)}",
        f"- **最近发生**：{alert.get('last_seen') or '-'}",
        "",
        f"{alert.get('description') or ''}",
    ]
    return subject, "\n".join(lines).strip()


async def send_to_channel(
    channel: dict[str, Any], subject: str, content: str, alert: dict[str, Any]
) -> None:
    """按渠道类型分发发送。"""
    kind = channel.get("type")
    if kind == "email":
        await asyncio.to_thread(_send_email, channel, subject, content)
        return
    # Webhook / 钉钉 / 企微都走 HTTP POST，只是 payload 结构不同
    await _send_http(channel, subject, content, alert)


async def _send_http(
    channel: dict[str, Any], subject: str, content: str, alert: dict[str, Any]
) -> None:
    """HTTP 推送：先做 SSRF 校验，再按渠道类型构造 payload 发送。

    推送地址由管理员在后台填写、由服务端发起请求，属于典型的 SSRF 攻击面：
    必须拒绝内网/环回/云元数据地址，否则可被用来探测内网或读取云厂商元数据。
    自建内网服务请把主机名加入 ``SIEM_NOTIFY_ALLOWED_HOSTS``。
    """
    url = channel.get("url")
    if not url:
        raise ValueError("未配置推送地址")

    # DNS 解析是阻塞调用，放到线程里避免卡住事件循环
    try:
        await asyncio.to_thread(
            validate_outbound_url, url, allow_env=ALLOWED_HOSTS_ENV, label="通知推送地址"
        )
    except UrlNotSafeError as exc:
        raise ValueError(str(exc)) from exc

    kind = channel.get("type")
    if kind == "dingtalk":
        payload = {"msgtype": "markdown", "markdown": {"title": subject, "text": content}}
    elif kind == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": content}}
    elif kind == "webhook":
        # 通用 webhook：直接把告警结构化数据发过去，便于对方程序处理
        payload = {
            "title": subject,
            "content": content,
            "alert": {
                "id": alert.get("id"),
                "rule_name": alert.get("rule_name"),
                "severity": alert.get("severity"),
                "risk_score": alert.get("risk_score"),
                "host": alert.get("host"),
                "src_ip": alert.get("src_ip"),
                "last_seen": alert.get("last_seen"),
            },
        }
    else:
        payload = {"subject": subject, "body": content}
    # 不要关闭证书校验：通知内容含 IP / 主机名 / 攻击详情，明文可被中间人截获
    async with httpx.AsyncClient(timeout=SEND_TIMEOUT) as client:
        resp = await client.post(url, json=payload)
        resp.raise_for_status()
        # 钉钉 / 企微即便 HTTP 200 也可能返回 errcode != 0
        try:
            data = resp.json()
        except ValueError:
            return
        code = data.get("errcode", data.get("code", 0))
        if isinstance(code, int) and code != 0:
            raise ValueError(f"接口返回错误 {code}：{data.get('errmsg') or data.get('message')}")


def _send_email(channel: dict[str, Any], subject: str, content: str) -> None:
    """SMTP 发送邮件（同步实现，由调用方放进线程池）。"""
    host = channel.get("smtp_host")
    if not host:
        raise ValueError("未配置 SMTP 服务器")
    port = int(channel.get("smtp_port") or 465)
    user = (channel.get("smtp_user") or "").strip()
    password = channel.get("smtp_password")
    recipients = [addr.strip() for addr in str(channel.get("mail_to") or "").split(",") if addr.strip()]
    if not recipients:
        raise ValueError("未配置收件人")

    # 发件人：优先用 smtp_user。
    # 绝大多数邮箱（163/QQ/企业邮）要求 From 与登录账号一致，否则直接拒信；
    # 拿不到发件人时不能用 SMTP 主机名顶替（From: smtp.163.com 是非法地址，必然被拒），
    # 直接给出可读错误，避免用户只看到「发送失败 553」。
    sender = user
    if not sender:
        raise ValueError("未配置发件邮箱（smtp_user），部分邮箱要求发件人与登录账号一致")
    if "@" not in sender:
        raise ValueError(f"发件邮箱格式不正确：{sender}（应为完整邮箱地址）")

    message = MIMEText(content, "plain", "utf-8")
    message["Subject"] = Header(subject, "utf-8")
    message["From"] = sender
    message["To"] = ", ".join(recipients)

    # use_ssl=true 走 465 的隐式 TLS；false 走 587/25 的 STARTTLS。
    # 端口决定协议模式：把 465 配成 use_ssl=false 会因服务器直接回 TLS 握手而挂住，
    # 因此这里按端口纠正，并在端口与模式明显矛盾时自动切换，避免用户配错后只看到超时。
    use_ssl = channel.get("use_ssl")
    if use_ssl is None:
        use_ssl = port == 465
    if port == 465 and not use_ssl:
        logger.warning("SMTP：端口 465 应使用隐式 TLS，已自动切换 use_ssl=true")
        use_ssl = True
    elif use_ssl and port in (25, 587):
        logger.warning("SMTP：端口 %s 应使用 STARTTLS，已自动切换 use_ssl=false", port)
        use_ssl = False

    if use_ssl:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=SEND_TIMEOUT, context=context) as server:
            if user and password:
                server.login(user, password)
            server.sendmail(sender, recipients, message.as_string())
    else:
        with smtplib.SMTP(host, port, timeout=SEND_TIMEOUT) as server:
            server.starttls(context=ssl.create_default_context())
            if user and password:
                server.login(user, password)
            server.sendmail(sender, recipients, message.as_string())


def config_from_dict(raw: dict[str, Any] | None) -> NotifyConfig:
    """从持久化字典还原配置。"""
    if not raw:
        return NotifyConfig()
    return NotifyConfig(
        enabled=bool(raw.get("enabled")),
        min_risk_level=str(raw.get("min_risk_level") or "high"),
        min_risk_score=float(raw.get("min_risk_score") or 0),
        silence_seconds=int(raw.get("silence_seconds") or DEFAULT_SILENCE_SECONDS),
        channels=list(raw.get("channels") or []),
    )


def load_config(system: Any) -> NotifyConfig:
    """从系统库加载通知配置。"""
    try:
        return config_from_dict(system.get_value("notify_config"))
    except Exception as exc:  # noqa: BLE001
        logger.warning("加载通知配置失败，使用默认值：%s", exc)
        return NotifyConfig()


def save_config(system: Any, config: NotifyConfig) -> None:
    """持久化通知配置。"""
    system.set_value("notify_config", json.loads(json.dumps(config.__dict__, ensure_ascii=False)))