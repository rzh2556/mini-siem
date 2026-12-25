import { Tag } from 'antd';
import { SEVERITY_LABELS } from '../api/constants';
import type { Severity } from '../api/types';
import { useTheme } from '../theme';

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export function isSeverity(value?: string | null): value is Severity {
  return value === 'critical' || value === 'high' || value === 'medium' || value === 'low';
}

interface SeverityTagProps {
  /** 未知等级按原值展示。 */
  severity?: Severity | string | null;
}

export default function SeverityTag({ severity }: SeverityTagProps) {
  // 图表的 canvas 拿不到 CSS 变量，等级色统一从主题取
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
