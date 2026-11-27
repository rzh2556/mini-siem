/** 跨页面复用的枚举与选项常量。 */
import type { AssetStatus, AssetType, Severity } from './types';

/**
 * 严重等级中文文案。
 * 标签组件、筛选下拉、图表图例都从这里取：同一等级在告警列表与规则表单里
 * 显示成不同文字，用户会以为是两个不同的值。
 */
export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
};

/** 严重等级下拉选项，顺序按严重程度从高到低 */
export const SEVERITY_OPTIONS: { label: string; value: Severity }[] = (
  ['critical', 'high', 'medium', 'low'] as const
).map((value) => ({ label: SEVERITY_LABELS[value], value }));

/** 严重等级 Dropdown 菜单项：antd 菜单项要的是 key 而不是 value，这里一次性映射好 */
export const SEVERITY_MENU_ITEMS = SEVERITY_OPTIONS.map(({ label, value }) => ({ key: value, label }));

/** 相对时间范围选项（后端解析 1h/6h/24h/7d/30d，空字符串代表不限时间） */
export const TIME_RANGE_OPTIONS: { label: string; value: string }[] = [
  { label: '不限时间', value: '' },
  { label: '最近 1 小时', value: '1h' },
  { label: '最近 6 小时', value: '6h' },
  { label: '最近 24 小时', value: '24h' },
  { label: '最近 7 天', value: '7d' },
  { label: '最近 30 天', value: '30d' },
];

/** 统计时长（小时）-> 中文文案，Dashboard 与攻击地图共用一份，避免同一个小时数两种说法 */
const STATS_RANGE_LABELS: Record<number, string> = {
  1: '最近 1 小时',
  6: '最近 6 小时',
  24: '最近 24 小时',
  72: '最近 72 小时',
  168: '最近 7 天',
  720: '最近 30 天',
};

/** 按小时数生成 Segmented 选项：各页面只声明自己支持的粒度，文案不必重复写 */
export function statsRangeOptions(hours: number[]): { label: string; value: number }[] {
  return hours.map((value) => ({ label: STATS_RANGE_LABELS[value] ?? `最近 ${value} 小时`, value }));
}

/** 仪表盘支持的时间范围 */
export const DASHBOARD_RANGE_OPTIONS = statsRangeOptions([1, 6, 24, 168, 720]);

/** 攻击地图支持的时间范围（地图数据量大，不提供 1 小时这种过细的粒度） */
export const ATTACK_MAP_RANGE_OPTIONS = statsRangeOptions([24, 72, 168]);

/** 资产类型中文文案 */
export const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  server: '服务器',
  terminal: '终端',
  network: '网络设备',
  security: '安全设备',
  other: '其他',
  unknown: '未分类',
};

/** 资产类型下拉选项 */
export const ASSET_TYPE_OPTIONS: { label: string; value: AssetType }[] = (
  ['server', 'terminal', 'network', 'security', 'other', 'unknown'] as const
).map((value) => ({ label: ASSET_TYPE_LABELS[value], value }));

/** 资产状态中文文案 */
export const ASSET_STATUS_LABELS: Record<AssetStatus, string> = {
  online: '在线',
  offline: '离线',
  unknown: '未知',
};

/** 资产状态下拉选项 */
export const ASSET_STATUS_OPTIONS: { label: string; value: AssetStatus }[] = (
  ['online', 'offline', 'unknown'] as const
).map((value) => ({ label: ASSET_STATUS_LABELS[value], value }));

/** 资产来源中文文案 */
export const ASSET_SOURCE_LABELS: Record<string, string> = {
  manual: '手工录入',
  auto: '自动发现',
};

/** 资产来源下拉选项 */
export const ASSET_SOURCE_OPTIONS: { label: string; value: string }[] = [
  { label: ASSET_SOURCE_LABELS.manual, value: 'manual' },
  { label: ASSET_SOURCE_LABELS.auto, value: 'auto' },
];

/** 重要性 1~5 的下拉选项，数值越大越重要 */
export const IMPORTANCE_OPTIONS: { label: string; value: number }[] = [1, 2, 3, 4, 5].map(
  (value) => ({ label: `${value} 级`, value }),
);

/** 把重要性数值渲染成星级文本，便于在表格里一眼比较 */
export function importanceStars(value: number): string {
  const level = Math.max(1, Math.min(5, Number(value) || 1));
  return '★'.repeat(level) + '☆'.repeat(5 - level);
}

// ---------------- 工单 ----------------

/** 工单状态中文与颜色 */
export const TICKET_STATUS_LABELS: Record<string, string> = {
  open: '待处理',
  in_progress: '处理中',
  review: '待复核',
  closed: '已关闭',
};

/** 工单状态颜色 */
export const TICKET_STATUS_COLORS: Record<string, string> = {
  open: 'red',
  in_progress: 'blue',
  review: 'orange',
  closed: 'green',
};

/** 工单状态下拉选项 */
export const TICKET_STATUS_OPTIONS = Object.entries(TICKET_STATUS_LABELS).map(([value, label]) => ({
  value,
  label,
}));

/** 工单优先级中文 */
export const TICKET_PRIORITY_LABELS: Record<string, string> = {
  critical: '紧急',
  high: '高',
  medium: '中',
  low: '低',
};

/** 工单优先级颜色 */
export const TICKET_PRIORITY_COLORS: Record<string, string> = {
  critical: 'magenta',
  high: 'volcano',
  medium: 'gold',
  low: 'default',
};

/** 工单优先级选项 */
export const TICKET_PRIORITY_OPTIONS = Object.entries(TICKET_PRIORITY_LABELS).map(
  ([value, label]) => ({ value, label }),
);

// ---------------- 攻击阶段 ----------------

/** 攻击阶段中文名（与后端 correlation.ATTACK_STAGES 对应） */
export const STAGE_LABELS: Record<string, string> = {
  recon: '探测扫描',
  exploit: '漏洞利用',
  credential: '凭据攻击',
  execution: '命令执行',
  lateral: '横向移动',
  persistence: '持久化',
  impact: '影响破坏',
  other: '其他',
};

/** 攻击阶段颜色：越深代表越接近得手 */
export const STAGE_COLORS: Record<string, string> = {
  recon: 'default',
  exploit: 'gold',
  credential: 'orange',
  execution: 'volcano',
  lateral: 'red',
  persistence: 'magenta',
  impact: 'purple',
  other: 'default',
};

// ---------------- 威胁情报 ----------------

/** IOC 类型中文 */
export const IOC_TYPE_LABELS: Record<string, string> = {
  ip: 'IP 地址',
  domain: '域名',
  url: 'URL',
  hash: '文件哈希',
  user_agent: 'User-Agent',
};

/** IOC 类型选项 */
export const IOC_TYPE_OPTIONS = Object.entries(IOC_TYPE_LABELS).map(([value, label]) => ({
  value,
  label,
}));

/** 威胁类型中文 */
export const THREAT_LABELS: Record<string, string> = {
  malware: '恶意软件',
  botnet: '僵尸网络',
  scanner: '扫描器',
  bruteforce: '暴力破解',
  c2: 'C2 控制',
  phishing: '钓鱼',
  mining: '挖矿',
  unknown: '未知',
};

/** 威胁类型选项 */
export const THREAT_OPTIONS = Object.entries(THREAT_LABELS).map(([value, label]) => ({
  value,
  label,
}));

// ---------------- 漏洞 ----------------

/** 漏洞状态中文 */
export const VULN_STATUS_LABELS: Record<string, string> = {
  discovered: '已发现',
  assessing: '评估中',
  fixing: '修复中',
  fixed: '已修复',
  verified: '已复核',
  ignored: '已忽略',
};

/** 漏洞状态颜色 */
export const VULN_STATUS_COLORS: Record<string, string> = {
  discovered: 'red',
  assessing: 'orange',
  fixing: 'gold',
  fixed: 'blue',
  verified: 'green',
  ignored: 'default',
};

/** 漏洞状态选项 */
export const VULN_STATUS_OPTIONS = Object.entries(VULN_STATUS_LABELS).map(([value, label]) => ({
  value,
  label,
}));

/** 漏洞状态下允许的下一步（与后端 VULN_TRANSITIONS 保持一致） */
export const VULN_NEXT_STATUSES: Record<string, string[]> = {
  discovered: ['assessing', 'fixing', 'ignored'],
  assessing: ['fixing', 'ignored'],
  fixing: ['fixed', 'ignored'],
  fixed: ['verified', 'fixing'],
  verified: [],
  ignored: ['discovered'],
};

// ---------------- 合规 ----------------

/** 合规检查状态中文与颜色 */
export const COMPLIANCE_STATUS_LABELS: Record<string, string> = {
  pass: '通过',
  fail: '不通过',
  unknown: '无法判断',
};

/** 合规检查状态颜色 */
export const COMPLIANCE_STATUS_COLORS: Record<string, string> = {
  pass: 'green',
  fail: 'red',
  unknown: 'default',
};
