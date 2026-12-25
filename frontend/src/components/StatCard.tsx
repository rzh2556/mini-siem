import type { ReactNode } from 'react';
import { Card } from 'antd';
import { formatNumber } from '../utils/format';

interface StatCardProps {
  title: string;
  value: number;
  icon: ReactNode;
  color: string;
  hint?: string;
  /** 传入时跳过 value 的默认格式化，用于评分等需要自定义小数位的指标。 */
  valueText?: string;
}

export default function StatCard({ title, value, icon, color, hint, valueText }: StatCardProps) {
  return (
    <Card className="stat-card">
      <div className="stat-card__body">
        <div
          className="stat-card__icon"
          style={{
            color,
            background: `linear-gradient(135deg, ${color}2e 0%, ${color}0d 100%)`,
            border: `1px solid ${color}4d`,
            boxShadow: `inset 0 0 22px ${color}14`,
          }}
        >
          {icon}
        </div>
        <div className="stat-card__content">
          <div className="stat-card__title">{title}</div>
          <div className="stat-card__value">{valueText ?? formatNumber(value)}</div>
          {hint ? <div className="stat-card__hint">{hint}</div> : null}
        </div>
      </div>
    </Card>
  );
}
