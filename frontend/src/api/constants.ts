/** 跨页面复用的枚举与选项常量。 */
import type { Severity } from './types';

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
