import { useCallback, useEffect, useMemo, useState } from 'react';
import { Card, Col, Empty, Row, Segmented, Table, Tag } from 'antd';
import { AlertOutlined, BugOutlined, FileTextOutlined, SafetyOutlined, ThunderboltOutlined } from '@ant-design/icons';
import ReactECharts from 'echarts-for-react';
import { graphic } from 'echarts';
import type { EChartsOption } from 'echarts';
import type { ColumnsType } from 'antd/es/table';
import dayjs from 'dayjs';
import { fetchForecast, fetchGeo, fetchOverview, fetchRiskOverview, fetchTimeline } from '../api/endpoints';
import type {
  ForecastResponse,
  GeoAttacker,
  NameCount,
  OverviewResponse,
  RiskOverview,
  Severity,
  TimelineResponse,
  TopSrcIp,
} from '../api/types';
import { DASHBOARD_RANGE_OPTIONS, SEVERITY_LABELS } from '../api/constants';
import AttackMap from '../components/AttackMap';
import SeverityTag from '../components/SeverityTag';
import StatCard from '../components/StatCard';
import { formatNumber } from '../utils/format';
import { useTheme } from '../theme';

/** 时间范围对应的趋势图分桶间隔（与后端允许的 interval 取值保持一致） */
const INTERVAL_BY_HOURS: Record<number, string> = {
  1: '10m',
  6: '30m',
  24: '1h',
  168: '6h',
  720: '1d',
};

const REFRESH_INTERVAL = 30000;

export default function Dashboard() {
  const [hours, setHours] = useState(24);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [timeline, setTimeline] = useState<TimelineResponse | null>(null);
  const [geo, setGeo] = useState<GeoAttacker[]>([]);
  const [risk, setRisk] = useState<RiskOverview | null>(null);
  const [forecast, setForecast] = useState<ForecastResponse | null>(null);
  const [loading, setLoading] = useState(true);
  // 图表配色来自当前主题（canvas 拿不到 CSS 变量，只能取真实色值）
  const { chart, palette } = useTheme();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [overviewData, timelineData, geoData, riskData] = await Promise.all([
        fetchOverview(hours),
        fetchTimeline(hours, INTERVAL_BY_HOURS[hours] ?? '1h'),
        fetchGeo(hours),
        fetchRiskOverview(hours),
      ]);
      setOverview(overviewData);
      setTimeline(timelineData);
      setGeo(geoData.attackers);
      setRisk(riskData);
      // 预测失败时单独降级，不影响其他图表
      fetchForecast(hours, INTERVAL_BY_HOURS[hours] ?? '1h')
        .then(setForecast)
        .catch(() => setForecast(null));
    } catch {
      // 请求失败时保留上一次数据，仅结束加载态
    } finally {
      setLoading(false);
    }
  }, [hours]);

  // 时间范围变化时立即刷新，并每 30 秒自动刷新一次；卸载时清除定时器
  useEffect(() => {
    load();
    const timer = window.setInterval(load, REFRESH_INTERVAL);
    return () => window.clearInterval(timer);
  }, [load]);

  const points = timeline?.points ?? [];
  const distribution = overview?.severity_distribution;
  const topRules = overview?.top_rules ?? [];
  const sourceTypes = overview?.source_types ?? [];
  const topSrcIps = overview?.top_src_ips ?? [];
  const hosts = overview?.hosts ?? [];

  const axisStyle = useMemo(
    () => ({
      axis: { color: chart.axis },
      split: { color: chart.split },
      tooltip: {
        backgroundColor: chart.tooltipBg,
        borderColor: chart.tooltipBorder,
        borderWidth: 1,
        padding: [8, 12],
        textStyle: { color: chart.text, fontSize: 12 },
        extraCssText: 'border-radius:10px;backdrop-filter:blur(6px);',
      },
    }),
    [chart],
  );

  const timelineOption: EChartsOption = useMemo(() => {
    const forecastAlerts = forecast?.available ? forecast.alerts.points : [];

    const historyLabels = points.map((point) => dayjs(point.time).format('MM-DD HH:mm'));
    const futureLabels = (forecast?.future_times ?? []).map((time) =>
      dayjs(time).format('MM-DD HH:mm'),
    );
    const categories = [...historyLabels, ...futureLabels];

    /** 在实际点前补 null，使预测线从历史末端开始连续 */
    const padForecast = (values: number[]) => [
      ...Array(Math.max(0, points.length - 1)).fill(null),
      points.length > 0 ? points[points.length - 1].alerts : null,
      ...values,
    ];

    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', ...axisStyle.tooltip },
      legend: {
        data: ['日志量', '告警量', ...(forecast?.available ? ['告警量预测'] : [])],
        textStyle: { color: axisStyle.axis.color },
        top: 0,
      },
      grid: { left: 60, right: 60, top: 42, bottom: 46 },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: categories,
        axisLine: { lineStyle: { color: axisStyle.split.color } },
        axisLabel: { color: axisStyle.axis.color, hideOverlap: true },
      },
      yAxis: [
        {
          type: 'value',
          name: '日志',
          nameTextStyle: { color: axisStyle.axis.color },
          axisLabel: { color: axisStyle.axis.color },
          splitLine: { lineStyle: { color: axisStyle.split.color } },
        },
        {
          type: 'value',
          name: '告警',
          nameTextStyle: { color: axisStyle.axis.color },
          axisLabel: { color: axisStyle.axis.color },
          splitLine: { show: false },
        },
      ],
      series: [
        {
          name: '日志量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.logs),
          itemStyle: { color: chart.primary },
          lineStyle: {
            width: 2.4,
            shadowBlur: 14,
            shadowColor: chart.areaTop,
            color: new graphic.LinearGradient(0, 0, 1, 0, [
              { offset: 0, color: chart.primary },
              { offset: 1, color: chart.accent },
            ]),
          },
          areaStyle: {
            color: new graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: chart.areaTop },
              { offset: 1, color: chart.areaBottom },
            ]),
          },
        },
        {
          name: '告警量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          yAxisIndex: 1,
          data: points.map((point) => point.alerts),
          itemStyle: { color: chart.severity.high },
          lineStyle: { width: 2, type: 'dashed' },
        },
        // 点线区分预测值与实测值
        ...(forecast?.available
          ? [
              {
                name: '告警量预测',
                type: 'line' as const,
                smooth: true,
                showSymbol: false,
                yAxisIndex: 1,
                data: padForecast(forecastAlerts),
                itemStyle: { color: chart.severity.medium },
                lineStyle: { width: 2, type: 'dotted' as const, opacity: 0.9 },
              },
            ]
          : []),
      ],
    };
  }, [points, axisStyle, chart, forecast]);

  const severityOption: EChartsOption = useMemo(() => {
    const severities: Severity[] = ['critical', 'high', 'medium', 'low'];
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'item', ...axisStyle.tooltip },
      legend: { bottom: 0, textStyle: { color: axisStyle.axis.color } },
      series: [
        {
          type: 'pie',
          radius: ['46%', '70%'],
          center: ['50%', '45%'],
          itemStyle: { borderColor: chart.cardBg, borderWidth: 2 },
          label: { color: chart.textSecondary, formatter: '{b}: {c}' },
          data: severities.map((level) => ({
            name: SEVERITY_LABELS[level],
            value: distribution ? distribution[level] : 0,
            itemStyle: { color: chart.severity[level] },
          })),
        },
      ],
    };
  }, [distribution, axisStyle, chart]);

  /** 倒序使第一名显示在横向柱状图顶部。 */
  const ruleOption: EChartsOption = useMemo(() => {
    const ordered = [...topRules].reverse();
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, ...axisStyle.tooltip },
      grid: { left: 8, right: 40, top: 16, bottom: 16, containLabel: true },
      xAxis: {
        type: 'value',
        axisLabel: { color: axisStyle.axis.color },
        splitLine: { lineStyle: { color: axisStyle.split.color } },
      },
      yAxis: {
        type: 'category',
        data: ordered.map((rule) => rule.name),
        axisLabel: { color: axisStyle.axis.color },
        axisLine: { lineStyle: { color: axisStyle.split.color } },
      },
      series: [
        {
          type: 'bar',
          barWidth: 14,
          data: ordered.map((rule) => rule.count),
          itemStyle: {
            borderRadius: [0, 6, 6, 0],
            color: new graphic.LinearGradient(1, 0, 0, 0, [
              { offset: 0, color: chart.accent },
              { offset: 1, color: chart.primary },
            ]),
          },
          label: { show: true, position: 'right', color: axisStyle.axis.color },
        },
      ],
    };
  }, [topRules, axisStyle, chart]);

  const sourceOption: EChartsOption = useMemo(
    () => ({
      backgroundColor: 'transparent',
      color: chart.series,
      tooltip: { trigger: 'item', ...axisStyle.tooltip },
      legend: { bottom: 0, textStyle: { color: axisStyle.axis.color } },
      series: [
        {
          type: 'pie',
          radius: '68%',
          center: ['50%', '44%'],
          itemStyle: { borderColor: chart.cardBg, borderWidth: 2 },
          label: { color: chart.textSecondary, formatter: '{b}: {c}' },
          data: sourceTypes.map((item) => ({ name: item.name, value: item.count })),
        },
      ],
    }),
    [sourceTypes, axisStyle, chart],
  );

  const ipColumns: ColumnsType<TopSrcIp> = [
    {
      title: '排名',
      key: 'rank',
      width: 64,
      render: (_value, _record, index) => index + 1,
    },
    {
      title: '源 IP',
      dataIndex: 'src_ip',
      key: 'src_ip',
    },
    {
      title: '告警次数',
      dataIndex: 'count',
      key: 'count',
      width: 96,
      sorter: (a, b) => a.count - b.count,
    },
    {
      title: '国家/地区',
      dataIndex: 'country_code',
      key: 'country_code',
      width: 110,
      render: (code?: string | null) => (code ? <Tag color="blue">{code}</Tag> : '-'),
    },
    {
      title: '最高等级',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (severity: TopSrcIp['severity']) => <SeverityTag severity={severity} />,
    },
  ];

  const hostColumns: ColumnsType<NameCount> = [
    {
      title: '排名',
      key: 'rank',
      width: 64,
      render: (_value, _record, index) => index + 1,
    },
    { title: '主机名', dataIndex: 'name', key: 'name' },
    { title: '日志量', dataIndex: 'count', key: 'count', width: 110 },
  ];

  const severityDistribution = distribution ?? { critical: 0, high: 0, medium: 0, low: 0 };
  const seriousAlerts = severityDistribution.critical + severityDistribution.high;
  const hasSeverityData = Object.values(severityDistribution).some((value) => value > 0);
  const alertsTotal = overview?.alerts_total ?? 0;
  const openAlerts = overview?.open_alerts ?? 0;
  const rangeLabel = DASHBOARD_RANGE_OPTIONS.find((item) => item.value === hours)?.label ?? '';

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">安全态势总览</h2>
          <div className="page-subtitle">统计范围：{rangeLabel} · 每 30 秒自动刷新</div>
        </div>
        <div className="page-toolbar">
          <Segmented
            value={hours}
            options={DASHBOARD_RANGE_OPTIONS}
            onChange={(value) => setHours(Number(value))}
          />
        </div>
      </div>

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} xl={5}>
          <StatCard
            title="安全评分"
            value={risk?.safety_score ?? 100}
            valueText={risk ? risk.safety_score.toFixed(1) : '—'}
            icon={<SafetyOutlined />}
            color={
              !risk || risk.safety_score >= 80
                ? palette.success
                : risk.safety_score >= 60
                  ? palette.warning
                  : palette.danger
            }
            hint={
              risk
                ? `风险总量 ${formatNumber(Math.round(risk.total_risk))} · 未处置 ${formatNumber(
                    risk.active_alerts,
                  )} 条`
                : '暂无风险数据'
            }
          />
        </Col>
        <Col xs={24} sm={12} xl={5}>
          <StatCard
            title="日志总量"
            value={overview?.logs_total ?? 0}
            icon={<FileTextOutlined />}
            color={palette.primary}
            hint={`统计范围：${rangeLabel}`}
          />
        </Col>
        <Col xs={24} sm={12} xl={5}>
          <StatCard
            title="告警总量"
            value={alertsTotal}
            icon={<AlertOutlined />}
            color={palette.accent}
            hint={`未处理 ${formatNumber(openAlerts)} 条`}
          />
        </Col>
        <Col xs={24} sm={12} xl={5}>
          <StatCard
            title="未处理告警"
            value={openAlerts}
            icon={<BugOutlined />}
            color={palette.warning}
            hint={
              alertsTotal > 0
                ? `占全部告警 ${((openAlerts / alertsTotal) * 100).toFixed(1)}%`
                : '暂无告警'
            }
          />
        </Col>
        <Col xs={24} sm={12} xl={4}>
          <StatCard
            title="严重告警数"
            value={seriousAlerts}
            icon={<ThunderboltOutlined />}
            color={palette.danger}
            hint={`严重 ${severityDistribution.critical} · 高危 ${severityDistribution.high}`}
          />
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24} xl={16}>
          <Card
            className="card-lift"
            title={<span className="card-title">日志与告警时间趋势</span>}
            loading={loading && !overview}
          >
            <ReactECharts
              className="chart-block"
              style={{ height: 320 }}
              option={timelineOption}
              notMerge
            />
          </Card>
        </Col>
        <Col xs={24} xl={8}>
          <Card
            className="card-lift"
            title={<span className="card-title">告警等级分布</span>}
            loading={loading && !overview}
          >
            {hasSeverityData ? (
              <ReactECharts
                className="chart-block"
                style={{ height: 320 }}
                option={severityOption}
                notMerge
              />
            ) : (
              <div style={{ height: 320, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Empty
                  image={Empty.PRESENTED_IMAGE_SIMPLE}
                  description={`${rangeLabel}内暂无告警，可切换到更大的统计范围`}
                />
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24} xl={12}>
          <Card className="card-lift" title={<span className="card-title">TOP 攻击源 IP</span>}>
            <Table
              rowKey="src_ip"
              size="small"
              loading={loading && !overview}
              columns={ipColumns}
              dataSource={topSrcIps}
              pagination={false}
              scroll={{ y: 300 }}
            />
          </Card>
        </Col>
        <Col xs={24} xl={12}>
          <Card className="card-lift" title={<span className="card-title">TOP 触发规则</span>}>
            <ReactECharts
              className="chart-block"
              style={{ height: 340 }}
              option={ruleOption}
              notMerge
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col xs={24} xl={12}>
          <Card className="card-lift" title={<span className="card-title">日志来源类型分布</span>}>
            <ReactECharts
              className="chart-block"
              style={{ height: 320 }}
              option={sourceOption}
              notMerge
            />
          </Card>
        </Col>
        <Col xs={24} xl={12}>
          <Card className="card-lift" title={<span className="card-title">主机 TOP 排行</span>}>
            <Table
              rowKey="name"
              size="small"
              loading={loading && !overview}
              columns={hostColumns}
              dataSource={hosts}
              pagination={false}
              scroll={{ y: 260 }}
            />
          </Card>
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col span={24}>
          <Card className="card-lift" title={<span className="card-title">攻击地图</span>}>
            <AttackMap attackers={geo} height={380} />
          </Card>
        </Col>
      </Row>
    </div>
  );
}
