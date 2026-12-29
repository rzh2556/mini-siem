"""Sigma 规则（YAML）到内部检测规则的转换器；不支持的写法标记为 error 跳过，不静默放宽。"""
from __future__ import annotations

import base64
import hashlib
import logging
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from app.models.schemas import Rule, RuleCondition
from app.models.constants import SIGMA_LEVEL_MAP

logger = logging.getLogger(__name__)

# 字段映射：Sigma 字段名（小写） -> 归一化 LogEvent 字段
SIGMA_FIELD_MAP: dict[str, str] = {
    "eventid": "event_id",
    "eventcode": "event_id",
    "eventtype": "event_id",
    "eventrecordid": "raw",
    "channel": "channel",
    "logname": "channel",
    "computername": "host",
    "workstationname": "host",
    "subjectusername": "user",
    "targetusername": "user",
    "newtargetusername": "user",
    "membername": "user",
    "accountname": "user",
    "clientusername": "user",
    "user": "user",
    "username": "user",
    "cs-username": "user",
    "ipaddress": "src_ip",
    "clientaddress": "src_ip",
    "sourcenetworkaddress": "src_ip",
    "sourceaddress": "src_ip",
    "sourceip": "src_ip",
    "src_ip": "src_ip",
    "c-ip": "src_ip",
    "ip": "src_ip",
    "destaddress": "dst_ip",
    "destinationip": "dst_ip",
    "destinationhostname": "host",
    "newprocessname": "process",
    "imagepath": "process",
    "processname": "process",
    "image": "process",
    "parentimage": "process",
    "parentprocessname": "process",
    "servicefilename": "process",
    "servicename": "process",
    "newservice": "process",
    "processcommandline": "command",
    "commandline": "command",
    "parentcommandline": "command",
    "servicestartname": "command",
    "method": "method",
    "requestmethod": "method",
    "cs-method": "method",
    "uri": "url",
    "url": "url",
    "requesturi": "url",
    "c-uri": "url",
    "c-uri-stem": "path",
    "status": "status_code",
    "statuscode": "status_code",
    "sc-status": "status_code",
    "useragent": "user_agent",
    "http_user_agent": "user_agent",
    "c-useragent": "user_agent",
    "cs-user-agent": "user_agent",
    # 归一化字段名直接作为 Sigma 字段名（不区分大小写）
    "host": "host",
    "hostname": "host",
    "computer": "host",
    "src_ip": "src_ip",
    "dst_ip": "dst_ip",
    "destinationip": "dst_ip",
    "destinationipaddress": "dst_ip",
    "dstip": "dst_ip",
    "src_port": "src_port",
    "sourcept": "src_port",
    "sourceport": "src_port",
    "sourceportnumber": "src_port",
    "srcport": "src_port",
    "dst_port": "dst_port",
    "destport": "dst_port",
    "destinationport": "dst_port",
    "destinationportnumber": "dst_port",
    "dstport": "dst_port",
    "status_code": "status_code",
    "path": "path",
    "cs-uri-path": "path",
    "cs-uri-query": "query",
    "query": "query",
    "user_agent": "user_agent",
    "event_id": "event_id",
    "process": "process",
    "command": "command",
    "message": "message",
    "raw": "raw",
    "level": "level",
}

_KNOWN_MODIFIERS = {
    "contains", "all", "startswith", "endswith", "re", "base64", "base64offset",
    "windash", "gt", "gte", "lt", "lte", "nocase",
    "utf16le", "utf16be", "utf16", "wide", "ascii",
}
_UNSUPPORTED_MODIFIERS = {"cidr", "null", "expand", "gt_field", "lt_field"}

MAX_DNF_TERMS = 16


class SigmaComplexityError(ValueError):
    """condition 过于复杂：展开后的分支数超过上限。"""


@dataclass
class SigmaItemResult:

    title: str
    sigma_id: str = ""
    rule_ids: list[str] = field(default_factory=list)
    severity: str = "medium"
    warnings: list[str] = field(default_factory=list)
    status: str = "ready"  # ready / error
    error: str = ""


@dataclass
class SigmaConvertResult:

    rules: list[Rule] = field(default_factory=list)
    items: list[SigmaItemResult] = field(default_factory=list)



def _slugify_id(sigma_id: str, title: str) -> str:
    hexpart = re.sub(r"[^a-z0-9]", "", str(sigma_id or "").lower())
    digest = hexpart[:12] if hexpart else hashlib.md5(title.encode("utf-8")).hexdigest()[:12]
    return f"sigma-{digest}"


def _map_field(field_name: str) -> tuple[str, str | None]:
    name = field_name.strip().lower()
    if "\\" in name:  # 形如 SubjectDomainName\\SubjectUserName，取最后一段
        name = name.rsplit("\\", 1)[1]
    mapped = SIGMA_FIELD_MAP.get(name)
    if mapped:
        return mapped, None
    return "raw", f"未识别字段「{field_name}」，已降级为 raw 全文匹配"


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _b64_variants(text: str) -> list[str]:
    variants: list[str] = []
    for raw in (text.encode("utf-8"), text.encode("utf-16le")):
        variants.append(base64.b64encode(raw).decode("ascii"))
        variants.append(base64.b64encode(b"\x00" + raw).decode("ascii")[2:])
        variants.append(base64.b64encode(b"\x00\x00" + raw).decode("ascii")[4:])
    return list(dict.fromkeys(v for v in variants if len(v) >= 4))


def _windash_pattern(text: str) -> str:
    # Sigma windash：命令中的 '-' 可能被写成 '/'（如 -enc / /enc）。
    # re.escape('-') 会得到 '\\-'，所以不能用 escaped[1:] 直接截一个字符。
    escaped = re.escape(text)
    if escaped.startswith("\\-"):
        return "[-/]" + escaped[2:]
    if escaped.startswith("-"):
        return "[-/]" + escaped[1:]
    return escaped


def _join_regex(patterns: list[str]) -> str:
    return "(?:" + "|".join(patterns) + ")"


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)



_ENCODING_MODIFIERS = frozenset({"utf16le", "utf16be", "utf16", "wide", "ascii"})
_REGEX_PATTERN_MODIFIERS = frozenset({"re", "startswith", "endswith", "base64", "base64offset"})
_NUMERIC_MODIFIERS = frozenset({"gt", "gte", "lt", "lte"})


def _parse_field_spec(key: str) -> tuple[str, set[str]]:
    raw_field, *modifier_list = key.split("|")
    return raw_field, {m.strip().lower() for m in modifier_list if m.strip()}


def _validate_modifiers(raw_field: str, mods: set[str], warnings: list[str]) -> list[str]:
    unsupported = mods & _UNSUPPORTED_MODIFIERS
    if unsupported:
        return [f"字段「{raw_field}」使用了暂不支持的修饰符：{', '.join(sorted(unsupported))}"]
    unknown = mods - _KNOWN_MODIFIERS
    if unknown:
        return [f"字段「{raw_field}」使用了未知修饰符：{', '.join(sorted(unknown))}"]
    if mods & _ENCODING_MODIFIERS:
        warnings.append(f"字段「{raw_field}」的编码修饰符已按明文匹配近似处理")
    return []


def _numeric_conditions(
    field_name: str, raw_field: str, values: list[Any], mods: set[str]
) -> tuple[list[RuleCondition], list[str]]:
    """数值比较修饰符（gt/gte/lt/lte）→ 条件列表；gte/lte 与 gt/lt 语义严格区分。"""
    conditions: list[RuleCondition] = []
    for item in values:
        try:
            num = float(item)
        except (TypeError, ValueError):
            return [], [f"字段「{raw_field}」的数值比较值非法：{item}"]
        if "gt" in mods:
            conditions.append(RuleCondition(field=field_name, gt=num))
        elif "gte" in mods:
            conditions.append(RuleCondition(field=field_name, gte=num))
        elif "lt" in mods:
            conditions.append(RuleCondition(field=field_name, lt=num))
        else:
            conditions.append(RuleCondition(field=field_name, lte=num))
    return conditions, []


def _equality_conditions(
    field_name: str, values: list[Any], negated: bool
) -> list[RuleCondition]:
    if negated:
        return [RuleCondition(field=field_name, not_in=list(values))]
    if len(values) == 1:
        return [RuleCondition(field=field_name, equals=values[0])]
    return [RuleCondition(field=field_name, **{"in": list(values)})]


def _is_bare_equality(mods: set[str]) -> bool:
    is_regex_kind = bool(mods & _REGEX_PATTERN_MODIFIERS)
    is_contains = "contains" in mods or "base64" in mods or "base64offset" in mods
    return not is_regex_kind and not is_contains and "windash" not in mods


def _classify_values(
    values: list[Any], mods: set[str], raw_field: str, warnings: list[str]
) -> tuple[list[str], list[str], list[str]]:
    regex_patterns: list[str] = []
    and_contains: list[str] = []
    plain_contains: list[str] = []
    all_required = "all" in mods

    for item in values:
        text_value = _stringify(item)
        if "re" in mods:
            regex_patterns.append(text_value)
        elif "startswith" in mods:
            regex_patterns.append("^" + re.escape(text_value))
        elif "endswith" in mods:
            regex_patterns.append(re.escape(text_value) + "$")
        elif "base64" in mods or "base64offset" in mods:
            regex_patterns.extend(re.escape(v) for v in _b64_variants(text_value))
            if "base64offset" not in mods:
                warnings.append(
                    f"字段「{raw_field}」的 base64 匹配已按 UTF-8/UTF-16LE 三偏移展开"
                )
        elif "windash" in mods:
            regex_patterns.append(_windash_pattern(text_value))
        elif all_required:
            and_contains.append(text_value)
        else:
            plain_contains.append(text_value)

    return regex_patterns, and_contains, plain_contains


_INLINE_FLAGS_RE = re.compile(r"^\(\?([aiLmsux]+)\)")


def _scoped_pattern(pattern: str) -> str:
    """把开头的内联 flag（如 ``(?i)``）改写成作用域形式 ``(?i:...)``，便于嵌入别的分组。"""
    match = _INLINE_FLAGS_RE.match(pattern)
    if match:
        return f"(?{match.group(1)}:{pattern[match.end():]})"
    return pattern


def _negated_regex_conditions(
    field_name: str, raw_field: str, regex_patterns: list[str], warnings: list[str]
) -> list[RuleCondition]:
    """否定正则/startswith/endswith：``NOT match(P)`` → 整体负向前瞻正则。

    不能简单转成 not_contains（会把“以 X 开头/结尾/匹配正则”的否定变成
    “子串不含 X”，导致漏报告警）。
    """
    negated: list[str] = []
    for pattern in regex_patterns:
        pattern = _scoped_pattern(pattern)
        if pattern.startswith("^"):
            negated.append(f"(?!(?:{pattern[1:]}))")
        else:
            negated.append(f"(?!.*(?:{pattern}))")
    return [RuleCondition(field=field_name, regex="(?is)^" + "".join(negated))] if negated else []


def _and_contains_conditions(
    field_name: str,
    raw_field: str,
    and_contains: list[str],
    negated: bool,
    warnings: list[str],
) -> list[RuleCondition]:
    conditions: list[RuleCondition] = []
    for text_value in and_contains:
        if negated:
            warnings.append(f"字段「{raw_field}」的否定 contains|all 已近似为排除第一个子串")
            conditions.append(RuleCondition(field=field_name, not_contains=text_value))
        else:
            conditions.append(RuleCondition(field=field_name, contains=text_value))
    return conditions


def _assemble_pattern_conditions(
    field_name: str,
    raw_field: str,
    negated: bool,
    regex_patterns: list[str],
    and_contains: list[str],
    plain_contains: list[str],
    warnings: list[str],
) -> list[RuleCondition]:
    result: list[RuleCondition] = []

    if len(plain_contains) == 1 and not regex_patterns:
        single_contains = plain_contains[0]
    else:
        single_contains = None
        if plain_contains:
            regex_patterns.extend(re.escape(text_value) for text_value in plain_contains)

    if single_contains is not None:
        result.append(
            RuleCondition(field=field_name, not_contains=single_contains)
            if negated
            else RuleCondition(field=field_name, contains=single_contains)
        )
    elif regex_patterns:
        if negated:
            result.extend(
                _negated_regex_conditions(field_name, raw_field, regex_patterns, warnings)
            )
        else:
            result.append(RuleCondition(field=field_name, regex=_join_regex(regex_patterns)))

    if negated and and_contains:
        # Sigma: not (a AND b) == 不存在「同时包含 a 与 b」的情形。
        # 不能逐个转成 not_contains（那是 NOT a AND NOT b，过严格）。
        look = "".join(f"(?=.*{re.escape(text)})" for text in and_contains)
        result.append(RuleCondition(field=field_name, regex=f"(?is)^(?!(?:{look}))"))
        return result

    result.extend(
        _and_contains_conditions(field_name, raw_field, and_contains, negated, warnings)
    )

    return result


def _convert_field(
    key: str,
    value: Any,
    negated: bool,
    warnings: list[str],
) -> tuple[list[RuleCondition], list[str]]:
    raw_field, mods = _parse_field_spec(key)
    field_name, warn = _map_field(raw_field)
    if warn:
        warnings.append(warn)

    errors = _validate_modifiers(raw_field, mods, warnings)
    if errors:
        return [], errors

    if value is None or (isinstance(value, list) and any(v is None for v in value)):
        # Sigma 的 null 表示“字段为空/不存在”，当前规则引擎没有对应的存在性条件，报错而非静默误匹配。
        return [], [f"字段「{raw_field}」使用了 null 值（字段存在性判断）暂不支持"]

    values = _as_list(value)

    if mods & _NUMERIC_MODIFIERS:
        if warn:
            # 未识别字段会被降级为 raw 全文匹配，数值比较对 raw 永远不成立，必须报错而非静默不命中。
            return [], [f"字段「{raw_field}」未识别，无法做数值比较（{','.join(sorted(mods & _NUMERIC_MODIFIERS))}）"]
        return _numeric_conditions(field_name, raw_field, values, mods)

    if _is_bare_equality(mods):
        return _equality_conditions(field_name, values, negated), []

    regex_patterns, and_contains, plain_contains = _classify_values(
        values, mods, raw_field, warnings
    )
    return (
        _assemble_pattern_conditions(
            field_name, raw_field, negated,
            regex_patterns, and_contains, plain_contains, warnings,
        ),
        [],
    )



def _convert_block(
    block: dict[str, Any],
    negated: bool,
    item_result: SigmaItemResult,
) -> tuple[list[RuleCondition], list[str]]:
    conditions: list[RuleCondition] = []
    errors: list[str] = []
    for key, value_raw in block.items():
        conds, key_errors = _convert_field(str(key), value_raw, negated, item_result.warnings)
        conditions.extend(conds)
        errors.extend(key_errors)
    if negated and conditions:
        item_result.warnings.append("含排除条件（not filter），已按字段逐项排除近似转换")
    return conditions, errors



@dataclass
class _Token:
    kind: str  # and/or/not/lparen/rparen/name
    value: str = ""


_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_SYNTH_SEP = "#"


def _tokenize_condition(condition: str) -> list[_Token]:
    tokens: list[_Token] = []
    for raw in _TOKEN_RE.findall(condition):
        low = raw.lower()
        if raw == "(":
            tokens.append(_Token("lparen"))
        elif raw == ")":
            tokens.append(_Token("rparen"))
        elif low == "and":
            tokens.append(_Token("and"))
        elif low == "or":
            tokens.append(_Token("or"))
        elif low == "not":
            tokens.append(_Token("not"))
        else:
            tokens.append(_Token("name", raw.lstrip("$")))
    return tokens


def _expand_ref(name: str, flat_blocks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    leaf: dict[str, Any] = {"op": "leaf", "name": name, "negated": False}
    if not name.startswith("__list"):
        return leaf
    members = sorted(k for k in flat_blocks if k.startswith(name + _SYNTH_SEP))
    node: dict[str, Any] = {"op": "leaf", "name": members[0], "negated": False}
    for extra in members[1:]:
        node = {"op": "or", "children": [node, {"op": "leaf", "name": extra, "negated": False}]}
    return node


class _ConditionParser:

    def __init__(self, tokens: list[_Token], block_names: set[str], flat_blocks: dict[str, dict[str, Any]]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.block_names = block_names
        self.flat_blocks = flat_blocks

    def _peek(self) -> _Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> _Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def parse(self) -> dict[str, Any]:
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"condition 存在无法解析的片段：{self._peek() and self._peek().value}")
        return node

    def _parse_or(self) -> dict[str, Any]:
        node = self._parse_and()
        while self._peek() and self._peek().kind == "or":
            self._next()
            node = {"op": "or", "children": [node, self._parse_and()]}
        return node

    def _parse_and(self) -> dict[str, Any]:
        node = self._parse_unary()
        while self._peek() and self._peek().kind == "and":
            self._next()
            node = {"op": "and", "children": [node, self._parse_unary()]}
        return node

    def _parse_unary(self) -> dict[str, Any]:
        if self._peek() and self._peek().kind == "not":
            self._next()
            return {"op": "not", "children": [self._parse_unary()]}
        return self._parse_primary()

    def _parse_primary(self) -> dict[str, Any]:
        token = self._peek()
        if token is None:
            raise ValueError("condition 不完整")
        if token.kind == "lparen":
            self._next()
            node = self._parse_or()
            if not self._next() or self.tokens[self.pos - 1].kind != "rparen":
                raise ValueError("condition 缺少右括号")
            return node
        if token.kind != "name":
            raise ValueError(f"condition 存在非法记号：{token.value}")
        self._next()

        if self._peek() and self._peek().kind == "name" and self._peek().value.lower() == "of":
            self._next()
            target = self._next().value
            return self._build_quantifier(token.value.lower(), target)

        name = token.value
        if name not in self.block_names:
            raise ValueError(f"condition 引用了不存在的 detection 块：{name}")
        return _expand_ref(self._flat_name(name), self.flat_blocks)

    def _flat_name(self, original: str) -> str:
        return original if original in self.flat_blocks else f"__list{original}"

    def _all_flat_refs(self, original_names: list[str]) -> list[str]:
        refs: list[str] = []
        for name in original_names:
            flat = self._flat_name(name)
            if flat in self.flat_blocks:
                refs.append(flat)
            else:
                refs.extend(sorted(k for k in self.flat_blocks if k.startswith(flat + _SYNTH_SEP)))
        return refs

    def _build_quantifier(self, wanted: str, target: str) -> dict[str, Any]:
        if target == "them":
            names = sorted(self.block_names)
        elif "*" in target or "?" in target:
            pattern = re.compile("^" + re.escape(target).replace(r"\*", ".*").replace(r"\?", ".") + "$")
            names = sorted(n for n in self.block_names if pattern.match(n))
        else:
            names = [target.lstrip("$")]
            while self._peek() and self._peek().kind == "name":
                names.append(self._next().value.lstrip("$"))
        refs = self._all_flat_refs(names)
        if not refs:
            raise ValueError(f"量化表达式没有匹配到任何 detection 块：{wanted} of {target}")
        if wanted == "all":
            node: dict[str, Any] = {"op": "leaf", "name": refs[0], "negated": False}
            for extra in refs[1:]:
                node = {"op": "and", "children": [node, {"op": "leaf", "name": extra, "negated": False}]}
            return node
        if wanted == "1":
            node = {"op": "leaf", "name": refs[0], "negated": False}
            for extra in refs[1:]:
                node = {"op": "or", "children": [node, {"op": "leaf", "name": extra, "negated": False}]}
            return node
        # Sigma 支持 “N of selection*”：N 个块同时满足（AND 组合，外层 OR）。
        if not wanted.isdigit():
            raise ValueError(f"无法解析的量化表达式：{wanted} of {target}")
        pick = int(wanted)
        if pick < 1 or pick > len(refs):
            raise ValueError(f"量化表达式“{wanted} of {target}”超出匹配的块数量 {len(refs)}")
        from itertools import combinations
        from math import comb

        total = comb(len(refs), pick)
        if total > MAX_DNF_TERMS:
            raise SigmaComplexityError(_too_complex_message(total))
        groups: list[dict[str, Any]] = []
        for combo in combinations(range(len(refs)), pick):
            term: dict[str, Any] = {"op": "leaf", "name": refs[combo[0]], "negated": False}
            for index in combo[1:]:
                term = {"op": "and", "children": [term, {"op": "leaf", "name": refs[index], "negated": False}]}
            groups.append(term)
        node = groups[0]
        for term in groups[1:]:
            node = {"op": "or", "children": [node, term]}
        return node


def _nnf(node: dict[str, Any], negated: bool = False) -> dict[str, Any]:
    op = node["op"]
    if op == "leaf":
        return {"op": "leaf", "name": node["name"], "negated": negated ^ node.get("negated", False)}
    if op == "not":
        return _nnf(node["children"][0], not negated)
    if negated:
        flipped = "and" if op == "or" else "or"
        return {"op": flipped, "children": [_nnf(child, True) for child in node["children"]]}
    return {"op": op, "children": [_nnf(child) for child in node["children"]]}


def _too_complex_message(count: int) -> str:
    return (
        f"条件组合展开后达 {count} 条规则，过于复杂（上限 {MAX_DNF_TERMS}），"
        "请拆分为多个 Sigma 规则"
    )


def _dnf(node: dict[str, Any], limit: int = MAX_DNF_TERMS) -> list[list[dict[str, Any]]]:
    """把 NNF 展开为析取范式；展开过程中受 limit 约束，超限立即抛 SigmaComplexityError，防止 2^N 分支耗尽内存。"""
    if node["op"] == "leaf":
        return [[node]]
    children_terms = [_dnf(child, limit) for child in node["children"]]
    if node["op"] == "or":
        merged = [term for group in children_terms for term in group]
        if len(merged) > limit:
            raise SigmaComplexityError(_too_complex_message(len(merged)))
        return merged
    result: list[list[dict[str, Any]]] = [[]]
    for group in children_terms:
        if len(result) * len(group) > limit:
            raise SigmaComplexityError(_too_complex_message(len(result) * len(group)))
        result = [base + term for base in result for term in group]
    return result



def _map_log_types(logsource: dict[str, Any] | None, warnings: list[str]) -> list[str]:
    if not isinstance(logsource, dict):
        return ["any"]
    product = str(logsource.get("product", "")).lower()
    service = str(logsource.get("service", "")).lower()
    category = str(logsource.get("category", "")).lower()
    if product == "windows":
        return ["windows"]
    if service in {"nginx", "apache"}:
        return [service]
    if product == "webserver" or category in {"webserver", "proxy"}:
        return ["nginx", "apache"]
    if service == "ssh" or category == "ssh":
        return ["ssh"]
    if product in {"linux", "unix"} or service in {"syslog", "auth", "kern"}:
        return ["linux", "syslog", "ssh"]
    if product == "firewall" or service == "firewall" or category in {"firewall", "network connection"}:
        return ["firewall"]
    if product in {"ids", "ips", "suricata", "snort"} or service in {"ids", "ips"} or category == "ids":
        return ["ids"]
    if product == "waf" or service == "waf":
        return ["waf"]
    if product == "vpn" or service == "vpn":
        return ["vpn"]
    warnings.append(
        f"logsource（product={product or '-'}, service={service or '-'}）无精确映射，规则将对全部日志类型生效"
    )
    return ["any"]



def _flatten_blocks(detection: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    flat: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for name, spec in detection.items():
        if name == "condition":
            continue
        groups = spec if isinstance(spec, list) else [spec]
        if isinstance(spec, list):
            for index, group in enumerate(groups):
                if isinstance(group, str):
                    # Sigma keywords：字符串列表表示「raw 包含任一关键字」（OR）。
                    flat[f"__list{name}{_SYNTH_SEP}{index}"] = {"raw|contains": group}
                    continue
                if not isinstance(group, dict):
                    errors.append(f"块 {name}[{index}] 不是键值表结构")
                    continue
                flat[f"__list{name}{_SYNTH_SEP}{index}"] = group
        elif isinstance(spec, dict):
            flat[name] = spec
        else:
            errors.append(f"块 {name} 既不是键值表也不是键值表列表")
    return flat, errors


def _convert_document(doc: dict[str, Any]) -> SigmaConvertResult:
    result = SigmaConvertResult()
    item = SigmaItemResult(title=str(doc.get("title") or "未命名 Sigma 规则"), sigma_id=str(doc.get("id") or ""))
    result.items.append(item)

    detection = doc.get("detection")
    if not isinstance(detection, dict):
        item.status = "error"
        item.error = "缺少 detection 定义"
        return result
    condition_text = detection.get("condition")
    if isinstance(condition_text, list):
        condition_text = condition_text[0]  # 多 condition（时间关联）取第一个
    if not isinstance(condition_text, str) or not condition_text.strip():
        item.status = "error"
        item.error = "缺少 condition 表达式"
        return result
    if "|" in condition_text or re.search(r"\bnear\b", condition_text, re.IGNORECASE):
        item.status = "error"
        item.error = "暂不支持聚合/近邻条件（count/near），可在规则管理页用“阈值统计”类型手动创建"
        return result

    block_names = {k for k in detection if k != "condition"}
    if not block_names:
        item.status = "error"
        item.error = "detection 中没有任何 selection/filter 块"
        return result

    flat_blocks, flat_errors = _flatten_blocks(detection)
    if flat_errors:
        item.status = "error"
        item.error = "；".join(flat_errors)
        return result

    try:
        tokens = _tokenize_condition(condition_text)
        ast = _ConditionParser(tokens, block_names, flat_blocks).parse()
        terms = _dnf(_nnf(ast))
    except SigmaComplexityError as exc:
        item.status = "error"
        item.error = str(exc)
        return result
    except ValueError as exc:
        item.status = "error"
        item.error = f"condition 解析失败：{exc}"
        return result

    if len(terms) > MAX_DNF_TERMS:
        item.status = "error"
        item.error = _too_complex_message(len(terms))
        return result

    log_types = _map_log_types(doc.get("logsource"), item.warnings)
    severity = SIGMA_LEVEL_MAP.get(str(doc.get("level", "medium")).lower(), "medium")
    item.severity = severity
    base_id = _slugify_id(item.sigma_id, item.title)
    tags = [str(tag) for tag in doc.get("tags", []) if isinstance(tag, str)]
    if "sigma" not in tags:
        tags.append("sigma")
    description = str(doc.get("description") or item.title)[:500]
    name = item.title[:100]
    multi = len(terms) > 1

    for index, leaves in enumerate(terms, start=1):
        conditions: list[RuleCondition] = []
        errors: list[str] = []
        for leaf in leaves:
            group = flat_blocks.get(leaf["name"])
            if group is None:
                continue
            conds, block_errors = _convert_block(group, leaf["negated"], item)
            conditions.extend(conds)
            errors.extend(block_errors)
        if errors:
            item.status = "error"
            item.error = "；".join(dict.fromkeys(errors))
            return result
        if not conditions:
            item.status = "error"
            item.error = "转换后没有任何有效匹配条件"
            return result
        rule_id = (base_id if not multi else f"{base_id}-{index}")[:64]
        rule = Rule(
            id=rule_id,
            name=name if not multi else f"{name}（{index}/{len(terms)}）",
            description=description,
            severity=severity,  # type: ignore[arg-type]
            type="match",
            enabled=True,
            log_types=log_types,
            tags=tags,
            all_of=conditions,
        )
        result.rules.append(rule)
        item.rule_ids.append(rule_id)

    if multi:
        item.warnings.append(f"condition 含 OR 组合，已拆分为 {len(terms)} 条等价规则")
    return result


def convert_sigma_content(content: str) -> SigmaConvertResult:
    result = SigmaConvertResult()
    try:
        documents = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        result.items.append(SigmaItemResult(title="（YAML 解析失败）", status="error", error=f"YAML 语法错误：{exc}"))
        return result

    for doc in documents:
        if doc is None:
            continue
        if not isinstance(doc, dict):
            result.items.append(
                SigmaItemResult(title="（非键值表文档）", status="error", error="每条 Sigma 规则必须是 YAML 键值表")
            )
            continue
        part = _convert_document(doc)
        result.rules.extend(part.rules)
        result.items.extend(part.items)
    return result
