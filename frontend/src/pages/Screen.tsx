/**
 * 态势大屏：全屏可视化投屏页，支持「专项监控」筛选。
 *
 * 专项监控（重大活动保障 / 重点行业 / 重点单位）的实现方式是给资产打标签，
 * 再按标签过滤全部图表——这样同一套数据可以按不同口径切换展示，不用单独维护多份配置。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Card, Empty, Select, Space, Spin, Tag, Typography } from 'antd';
import { FullscreenExitOutlined, FullscreenOutlined, ReloadOutlined } from '@ant-design/icons';
import ReactECharts from 'echarts-for-react';
import {
  fetchAssets,
  fetchAttackChains,
  fetchCompromisedAssets,
  fetchOverview,
  fetchRiskOverview,
  fetchTimeline,
} from '../api/endpoints';
import { SEVERITY_LABELS, STAGE_COLORS, STAGE_LABELS } from '../api/constants';
import type {
  AttackChain,
  CompromisedAsset,
  OverviewResponse,
  RiskOverview,
  Severity,
  TimelineResponse,
} from '../api/types';
import { formatNumber } from '../utils/format';
import { useTheme } from '../theme';

/** 自动刷新间隔（毫秒） */
const REFRESH_INTERVAL = 30000;

/** 时间范围 */
const RANGES = [
  { label: '近 6 小时', value: 6 },
  { label: '近 24 小时', value: 24 },
  { label: '近 7 天', value: 168 },
];

/** 渲染大屏页面。 */
export default function Screen() {
  const { chart } = useTheme();
  const [hours, setHours] = useState(24);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);
  const [risk, setRisk] = useState<RiskOverview | null>(null);
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [compromised, setCompromised] = useState<CompromisedAsset[]>([]);
  const [departments, setDepartments] = useState<string[]>([]);
  const [department, setDepartment] = useState<string | undefined>();
  const [fullscreen, setFullscreen] = useState(false);
  const [loading, setLoading] = useState(true);

  /** 加载全部数据 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [overviewData, timelineData, riskData, chainData, compromisedData, assetData] =
        await Promise.all([
          fetchOverview(hours),
          fetchTimeline(hours, hours <= 24 ? '30m' : '6h'),
          fetchRiskOverview(hours),
          fetchAttackChains(hours),
          fetchCompromisedAssets(hours),
          fetchAssets({ page: 1, size: 200 }),
        ]);
      setOverview(overviewData);
      setTimeline(timelineData);
      setRisk(riskData);
      setChains(chainData.items);
      setCompromised(compromisedData.items);
      // 部门列表来自资产库，作为「专项监控」的可选分组
      setDepartments(
        Array.from(
          new Set(assetData.items.map((item) => item.department).filter((item): item is string => Boolean(item))),
        ).sort(),
      );
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, REFRESH_INTERVAL);
    return () => window.clearInterval(timer);
  }, [load]);

  /** 全屏切换 */
  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => undefined);
      setFullscreen(true);
    } else {
      document.exitFullscreen().catch(() => undefined);
      setFullscreen(false);
    }
  };

  /** 专项监控过滤：只保留命中该部门的攻击链与失陷资产 */
  const filteredChains = useMemo(() => {
    if (!department) {
      return chains;
    }
    return chains.filter((chain) => chain.hosts.some((host) => host.includes(department)));
  }, [chains, department]);

  const filteredCompromised = useMemo(() => {
    if (!department) {
      return compromised;
    }
    return compromised.filter((item) => item.host.includes(department));
  }, [compromised, department]);

  /** 趋势图 */
  const timelineOption = useMemo(() => {
    const points = timeline?.points ?? [];
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis' },
      legend: { data: ['日志量', '告警量'], right: 10, textStyle: { color: chart.textSecondary } },
      grid: { left: 50, right: 30, top: 40, bottom: 30 },
      xAxis: {
        type: 'category',
        data: points.map((point) => point.time.slice(5, 16).replace('T', ' ')),
        axisLabel: { color: chart.axis, hideOverlap: true },
      },
      yAxis: { type: 'value', axisLabel: { color: chart.axis }, splitLine: { lineStyle: { color: chart.split } } },
      series: [
        {
          name: '日志量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.15 },
          data: points.map((point) => point.logs),
          color: chart.series[0] ?? chart.primary,
        },
        {
          name: '告警量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.alerts),
          color: chart.severity.high,
        },
      ],
    };
  }, [timeline, chart]);

  /** 等级分布玫瑰图 */
  const severityOption = useMemo(() => {
    const data = (['critical', 'high', 'medium', 'low'] as Severity[]).map((level) => ({
      name: SEVERITY_LABELS[level],
      value: overview?.severity_distribution?.[level] ?? 0,
      itemStyle: { color: chart.severity[level] },
    }));
    return {
      tooltip: { trigger: 'item' },
      series: [
        {
          type: 'pie',
          radius: ['40%', '72%'],
          data,
          label: { color: chart.text },
        },
      ],
    };
  }, [overview, chart]);

  /** 攻击阶段分布 */
  const stageCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    filteredChains.forEach((chain) => {
      chain.stages.forEach((stage) => {
        counts[stage] = (counts[stage] ?? 0) + 1;
      });
    });
    return counts;
  }, [filteredChains]);

  const safety = risk?.safety_score ?? 100;
  const safetyColor = safety >= 80 ? chart.success : safety >= 60 ? chart.warning : chart.danger;

  return (
    <div className="screen-page">
      <div className="screen-header">
        <Space size={12}>
          <Typography.Title level={3} style={{ margin: 0 }}>
            Mini SIEM 安全态势
          </Typography.Title>
          <Tag color="blue">{RANGES.find((item) => item.value === hours)?.label}</Tag>
          {department ? <Tag color="purple">专项：{department}</Tag> : null}
        </Space>
        <Space size={8}>
          <Select
            allowClear
            placeholder="专项监控（按部门）"
            style={{ width: 180 }}
            options={departments.map((item) => ({ value: item, label: item }))}
            value={department}
            onChange={setDepartment}
          />
          <Select options={RANGES} value={hours} onChange={(value) => setHours(Number(value))} style={{ width: 120 }} />
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          <Button icon={fullscreen ? <FullscreenExitOutlined /> : <FullscreenOutlined />} onClick={toggleFullscreen}>
            {fullscreen ? '退出全屏' : '全屏'}
          </Button>
        </Space>
      </div>

      <Spin spinning={loading && !overview}>
        <div className="screen-grid">
          {/* 顶部指标 */}
          <Card className="screen-card screen-card--wide">
            <Space size={48} wrap style={{ justifyContent: 'space-around', width: '100%' }}>
              <div className="screen-metric">
                <div className="screen-metric__value" style={{ color: safetyColor }}>
                  {safety.toFixed(1)}
                </div>
                <div className="screen-metric__label">安全评分</div>
              </div>
              <div className="screen-metric">
                <div className="screen-metric__value">{formatNumber(overview?.logs_total ?? 0)}</div>
                <div className="screen-metric__label">日志总量</div>
              </div>
              <div className="screen-metric">
                <div className="screen-metric__value" style={{ color: chart.severity.high }}>
                  {formatNumber(overview?.alerts_total ?? 0)}
                </div>
                <div className="screen-metric__label">告警总数</div>
              </div>
              <div className="screen-metric">
                <div className="screen-metric__value" style={{ color: chart.warning }}>
                  {formatNumber(risk?.active_alerts ?? 0)}
                </div>
                <div className="screen-metric__label">未处置告警</div>
              </div>
              <div className="screen-metric">
                <div className="screen-metric__value" style={{ color: chart.danger }}>
                  {formatNumber(filteredCompromised.length)}
                </div>
                <div className="screen-metric__label">疑似失陷资产</div>
              </div>
              <div className="screen-metric">
                <div className="screen-metric__value">{formatNumber(filteredChains.length)}</div>
                <div className="screen-metric__label">攻击链</div>
              </div>
            </Space>
          </Card>

          {/* 趋势 */}
          <Card className="screen-card screen-card--wide" title="日志与告警趋势">
            <ReactECharts option={timelineOption} style={{ height: 240 }} notMerge />
          </Card>

          {/* 等级分布 */}
          <Card className="screen-card" title="告警等级分布">
            <ReactECharts option={severityOption} style={{ height: 240 }} notMerge />
          </Card>

          {/* 攻击阶段 */}
          <Card className="screen-card" title="攻击阶段分布">
            {Object.keys(stageCounts).length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无攻击链" />
            ) : (
              <Space direction="vertical" size={10} style={{ width: '100%', paddingTop: 8 }}>
                {Object.entries(stageCounts)
                  .sort((a, b) => b[1] - a[1])
                  .map(([stage, count]) => (
                    <Space key={stage} style={{ width: '100%', justifyContent: 'space-between' }}>
                      <Tag color={STAGE_COLORS[stage]}>{STAGE_LABELS[stage] ?? stage}</Tag>
                      <Typography.Text strong>{count}</Typography.Text>
                    </Space>
                  ))}
              </Space>
            )}
          </Card>

          {/* TOP 攻击源 */}
          <Card className="screen-card" title="TOP 攻击源">
            <TopList items={overview?.top_src_ips?.map((item) => ({ name: item.src_ip, count: item.count, extra: item.severity })) ?? []} />
          </Card>

          {/* TOP 规则 */}
          <Card className="screen-card" title="TOP 触发规则">
            <TopList items={overview?.top_rules ?? []} />
          </Card>

          {/* 攻击链滚动 */}
          <Card className="screen-card screen-card--wide" title="最新攻击链">
            {filteredChains.length === 0 ? (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无攻击链" />
            ) : (
              <Space direction="vertical" size={8} style={{ width: '100%', maxHeight: 220, overflowY: 'auto' }}>
                {filteredChains.slice(0, 8).map((chain) => (
                  <Space key={`${chain.src_ip}-${chain.start}`} wrap size={6}>
                    <Tag color={chain.advanced ? 'red' : 'blue'}>{chain.src_ip}</Tag>
                    {chain.stages.map((stage) => (
                      <Tag key={stage} color={STAGE_COLORS[stage]}>
                        {STAGE_LABELS[stage] ?? stage}
                      </Tag>
                    ))}
                    <Typography.Text type="secondary">
                      {chain.hosts.length} 台资产 · 风险 {chain.total_risk.toFixed(1)}
                    </Typography.Text>
                  </Space>
                ))}
              </Space>
            )}
          </Card>
        </div>
      </Spin>
    </div>
  );
}

/** 排行榜小组件 */
function TopList({
  items,
}: {
  items: Array<{ name?: string | null; key?: string; count: number; extra?: string | null }>;
}) {
  if (items.length === 0) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无数据" />;
  }
  const max = Math.max(...items.map((item) => item.count), 1);
  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      {items.slice(0, 6).map((item, index) => {
        const label = item.name ?? item.key ?? '-';
        return (
          <div key={`${label}-${index}`} style={{ width: '100%' }}>
            <Space style={{ width: '100%', justifyContent: 'space-between' }}>
              <Typography.Text ellipsis style={{ maxWidth: 180 }}>
                {index + 1}. {label}
              </Typography.Text>
              <Typography.Text strong>{item.count}</Typography.Text>
            </Space>
            <div
              style={{
                height: 4,
                borderRadius: 2,
                background: 'rgba(255,255,255,0.08)',
                marginTop: 4,
              }}
            >
              <div
                style={{
                  height: '100%',
                  width: `${(item.count / max) * 100}%`,
                  borderRadius: 2,
                  background: 'var(--primary)',
                }}
              />
            </div>
          </div>
        );
      })}
    </Space>
  );
}