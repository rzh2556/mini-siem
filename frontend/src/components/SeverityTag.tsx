/** 严重等级展示：统一的颜色与中文文案映射，供标签与图表共用。 */
import { Tag } from 'antd';
import { SEVERITY_LABELS } from '../api/constants';
import type { Severity } from '../api/types';
import { useTheme } from '../theme';

/** 严重等级权重，用于比较高低（数值越大越严重） */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/** 判断字符串是否为合法的严重等级 */
export function isSeverity(value?: string | null): value is Severity {
  return value === 'critical' || value === 'high' || value === 'medium' || value === 'low';
}

/** 严重等级标签组件属性 */
interface SeverityTagProps {
  /** 后端返回的等级值 */
  severity?: Severity | string | null;
}

/** 渲染中文严重等级标签，未知等级按原值展示。 */
export default function SeverityTag({ severity }: SeverityTagProps) {
  // 等级色跟随当前配色（canvas 里的图表拿不到 CSS 变量，所以色值从主题里取）
  const { chart } = useTheme();

  if (severity && isSeverity(severity)) {
    const color = chart.severity[severity];
    return (
      <Tag
        className="severity-tag"
        style={{
          color,
          background: `color-mix(in srgb, ${color} 13%, transparent)`,
          borderColor: `color-mix(in srgb, ${color} 42%, transparent)`,
          marginInlineEnd: 0,
        }}
      >
        <span className="severity-tag__dot" style={{ background: color }} />
        {SEVERITY_LABELS[severity]}
      </Tag>
    );
  }
  return <Tag>{severity || '-'}</Tag>;
}
