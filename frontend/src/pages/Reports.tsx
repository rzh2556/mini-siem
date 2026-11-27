/**
 * 安全报表：生成日报 / 周报 / 月报，用于总结汇报与合规证明。
 *
 * 报表数据实时从告警、资产、工单、漏洞汇总，保证与各页面口径一致。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Col,
  Descriptions,
  Empty,
  Row,
  Segmented,
  Space,
  Statistic,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { DownloadOutlined, ReloadOutlined } from '@ant-design/icons';
import ReactECharts from 'echarts-for-react';
import { exportReport, fetchReport } from '../api/endpoints';
import { SEVERITY_LABELS } from '../api/constants';
import type { SecurityReport, Severity } from '../api/types';
import { formatNumber, formatTime } from '../utils/format';
import { useTheme } from '../theme';

/** 报表周期 */
const PERIODS = [
  { label: '日报', value: 'daily' },
  { label: '周报', value: 'weekly' },
  { label: '月报', value: 'monthly' },
];

/** 渲染报表页面。 */
export default function Reports() {
  const { chart } = useTheme();
  const [period, setPeriod] = useState('weekly');
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);

  /** 生成报表 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      setReport(await fetchReport(period));
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [period]);

  useEffect(() => {
    load();
  }, [load]);

  /** 导出 CSV */
  const handleExport = () => {
    setExporting(true);
    exportReport(period)
      .then((blob) => {
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `siem-report-${period}-${new Date().toISOString().slice(0, 10)}.csv`;
        link.click();
        window.URL.revokeObjectURL(url);
        message.success('报表已导出');
      })
      .catch(() => undefined)
      .finally(() => setExporting(false));
  };

  /** 等级分布饼图 */
  const severityOption = useMemo(() => {
    const data = Object.entries(report?.severity ?? {}).map(([key, value]) => ({
      name: SEVERITY_LABELS[key as Severity] ?? key,
      value,
      itemStyle: { color: chart.severity[key as Severity] ?? chart.primary },
    }));
    return {
      tooltip: { trigger: 'item' },
      legend: { bottom: 0, textStyle: { color: chart.textSecondary } },
      series: [
        {
          type: 'pie',
          radius: ['45%', '70%'],
          center: ['50%', '45%'],
          data,
          label: { color: chart.text, formatter: '{b} {c}' },
        },
      ],
    };
  }, [report, chart]);

  /** TOP 排行表格列 */
  const rankColumns = (title: string) => [
    { title, dataIndex: 'key', key: 'key', ellipsis: true, render: (v: string) => v || '-' },
    { title: '次数', dataIndex: 'count', key: 'count', width: 80, align: 'right' as const },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">安全报表</h2>
          <div className="page-subtitle">
            {report
              ? `${report.period_label} · ${formatTime(report.start)} ~ ${formatTime(report.end)}`
              : '生成阶段性安全报表'}
          </div>
        </div>
        <div className="page-toolbar">
          <Segmented options={PERIODS} value={period} onChange={(value) => setPeriod(String(value))} />
          <Button icon={<ReloadOutlined />} onClick={load}>
            重新生成
          </Button>
          <Button type="primary" icon={<DownloadOutlined />} loading={exporting} onClick={handleExport}>
            导出 CSV
          </Button>
        </div>
      </div>

      {!report ? (
        <Card loading={loading}>
          <Empty description="正在生成报表" />
        </Card>
      ) : (
        <>
          <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
            <Col xs={24} sm={12} lg={6}>
              <Card className="stat-card" size="small">
                <Statistic title="日志总量" value={report.summary.logs_total} />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="stat-card" size="small">
                <Statistic title="告警总数" value={report.summary.alerts_total} />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="stat-card" size="small">
                <Statistic
                  title="处置关闭率"
                  value={report.summary.close_rate}
                  suffix="%"
                  valueStyle={{ color: report.summary.close_rate >= 80 ? '#52c41a' : '#faad14' }}
                />
              </Card>
            </Col>
            <Col xs={24} sm={12} lg={6}>
              <Card className="stat-card" size="small">
                <Statistic
                  title="安全评分"
                  value={report.summary.safety_score ?? '-'}
                  valueStyle={{
                    color:
                      (report.summary.safety_score ?? 100) >= 80
                        ? '#52c41a'
                        : (report.summary.safety_score ?? 100) >= 60
                          ? '#faad14'
                          : '#ff4d4f',
                  }}
                />
              </Card>
            </Col>
          </Row>

          <Card style={{ marginBottom: 16 }} title={<span className="card-title">概览</span>}>
            <Descriptions column={{ xs: 1, sm: 2, lg: 4 }} size="small" bordered>
              <Descriptions.Item label="报表周期">{report.period_label}</Descriptions.Item>
              <Descriptions.Item label="生成时间">{formatTime(report.generated_at)}</Descriptions.Item>
              <Descriptions.Item label="告警事件数">{formatNumber(report.summary.alert_events)}</Descriptions.Item>
              <Descriptions.Item label="已关闭告警">{formatNumber(report.summary.closed_alerts)}</Descriptions.Item>
              <Descriptions.Item label="风险总量">{report.summary.total_risk.toFixed(1)}</Descriptions.Item>
              <Descriptions.Item label="工单总数">{report.tickets?.total ?? '-'}</Descriptions.Item>
              <Descriptions.Item label="漏洞总数">{report.vulnerabilities?.total ?? '-'}</Descriptions.Item>
              <Descriptions.Item label="超期工单">{report.tickets?.overdue ?? '-'}</Descriptions.Item>
            </Descriptions>
          </Card>

          <Row gutter={[16, 16]}>
            <Col xs={24} lg={8}>
              <Card className="card-lift" title={<span className="card-title">告警等级分布</span>}>
                <ReactECharts option={severityOption} style={{ height: 260 }} notMerge />
              </Card>
            </Col>
            <Col xs={24} lg={16}>
              <Card className="card-lift" title={<span className="card-title">TOP 触发规则</span>}>
                <Table
                  rowKey="key"
                  size="small"
                  pagination={false}
                  dataSource={report.top_rules}
                  columns={rankColumns('规则')}
                  locale={{ emptyText: '本期无告警' }}
                />
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
            <Col xs={24} lg={8}>
              <Card className="card-lift" title={<span className="card-title">TOP 受影响主机</span>}>
                <Table
                  rowKey="key"
                  size="small"
                  pagination={false}
                  dataSource={report.top_hosts}
                  columns={rankColumns('主机')}
                  locale={{ emptyText: '本期无告警' }}
                />
              </Card>
            </Col>
            <Col xs={24} lg={8}>
              <Card className="card-lift" title={<span className="card-title">TOP 攻击源</span>}>
                <Table
                  rowKey="key"
                  size="small"
                  pagination={false}
                  dataSource={report.top_sources}
                  columns={rankColumns('源 IP')}
                  locale={{ emptyText: '本期无告警' }}
                />
              </Card>
            </Col>
            <Col xs={24} lg={8}>
              <Card className="card-lift" title={<span className="card-title">风险等级分布</span>}>
                <Space direction="vertical" size={6} style={{ width: '100%' }}>
                  {Object.entries(report.risk_levels ?? {}).map(([level, count]) => (
                    <Space key={level} style={{ width: '100%', justifyContent: 'space-between' }}>
                      <Tag color={chart.severity[level as Severity]}>
                        {SEVERITY_LABELS[level as Severity] ?? level}
                      </Tag>
                      <Typography.Text>{formatNumber(count)}</Typography.Text>
                    </Space>
                  ))}
                  {Object.keys(report.risk_levels ?? {}).length === 0 ? (
                    <Typography.Text type="secondary">本期无告警</Typography.Text>
                  ) : null}
                </Space>
              </Card>
            </Col>
          </Row>
        </>
      )}
    </div>
  );
}