/**
 * 配置合规检查：基于已采集日志推断主机是否符合安全基线。
 *
 * 明确区分三种结果：通过 / 不通过 / 无法判断。没有对应日志时显示「无法判断」而不是
 * 假装通过——这决定了这份合规报告能不能当证据用。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Row,
  Segmented,
  Space,
  Statistic,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import { PlayCircleOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  fetchComplianceBaselines,
  fetchComplianceResults,
  fetchComplianceStats,
  runComplianceCheck,
} from '../api/endpoints';
import { COMPLIANCE_STATUS_COLORS, COMPLIANCE_STATUS_LABELS } from '../api/constants';
import type { ComplianceBaseline, ComplianceResult, ComplianceStats } from '../api/types';
import { formatNumber } from '../utils/format';
import { usePermissions } from '../components/RequireAuth';

/** 检查时间范围选项 */
const HOURS_OPTIONS = [
  { label: '最近 7 天', value: 168 },
  { label: '最近 30 天', value: 720 },
  { label: '最近 90 天', value: 2160 },
];

/** 渲染配置合规页面。 */
export default function Compliance() {
  const { isAdmin } = usePermissions();
  const [baselines, setBaselines] = useState<ComplianceBaseline[]>([]);
  const [results, setResults] = useState<ComplianceResult[]>([]);
  const [stats, setStats] = useState<ComplianceStats | null>(null);
  const [hours, setHours] = useState(168);
  const [baselineKey, setBaselineKey] = useState<string | undefined>();
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(false);

  /** 加载基线定义、历史结果与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [baselineData, resultData, statData] = await Promise.all([
        fetchComplianceBaselines(),
        fetchComplianceResults(),
        fetchComplianceStats(),
      ]);
      setBaselines(baselineData.items);
      setResults(resultData.items);
      setStats(statData);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  /** 执行检查 */
  const handleRun = () => {
    setRunning(true);
    runComplianceCheck({ baseline: baselineKey, hours })
      .then((result) => {
        if (result.checked === 0) {
          message.warning(result.message ?? '没有可检查的数据');
        } else {
          message.success(`检查完成：${result.hosts} 台主机，${result.checked} 项结论`);
        }
        load();
      })
      .catch(() => undefined)
      .finally(() => setRunning(false));
  };

  /** 结果表格列 */
  const columns: ColumnsType<ComplianceResult> = [
    {
      title: '主机',
      dataIndex: 'hostname',
      key: 'hostname',
      width: 160,
      render: (value?: string | null) => value || '-',
    },
    {
      title: '基线项',
      dataIndex: 'title',
      key: 'title',
      width: 200,
    },
    {
      title: '结论',
      dataIndex: 'status',
      key: 'status',
      width: 110,
      filters: [
        { text: '通过', value: 'pass' },
        { text: '不通过', value: 'fail' },
        { text: '无法判断', value: 'unknown' },
      ],
      onFilter: (value, record) => record.status === value,
      render: (value: string) => (
        <Tag color={COMPLIANCE_STATUS_COLORS[value]}>
          {COMPLIANCE_STATUS_LABELS[value] ?? value}
        </Tag>
      ),
    },
    {
      title: '判定依据',
      dataIndex: 'detail',
      key: 'detail',
      ellipsis: true,
      render: (value?: string | null) => value || '-',
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">配置合规</h2>
          <div className="page-subtitle">
            基于已采集日志推断主机配置是否符合安全基线；没有对应日志的项目标为「无法判断」
          </div>
        </div>
        <div className="page-toolbar">
          <Segmented
            options={HOURS_OPTIONS}
            value={hours}
            onChange={(value) => setHours(Number(value))}
          />
          {isAdmin ? (
            <Button
              type="primary"
              icon={<PlayCircleOutlined />}
              loading={running}
              onClick={handleRun}
            >
              执行检查
            </Button>
          ) : null}
        </div>
      </div>

      {stats && stats.total > 0 ? (
        <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
          <Col xs={24} sm={6}>
            <Card className="stat-card" size="small">
              <Statistic
                title="合规通过率"
                value={stats.pass_rate}
                suffix="%"
                valueStyle={{
                  color:
                    stats.pass_rate >= 80 ? '#52c41a' : stats.pass_rate >= 60 ? '#faad14' : '#ff4d4f',
                }}
              />
            </Card>
          </Col>
          <Col xs={24} sm={6}>
            <Card className="stat-card" size="small">
              <Statistic title="通过" value={stats.passed} valueStyle={{ color: '#52c41a' }} />
            </Card>
          </Col>
          <Col xs={24} sm={6}>
            <Card className="stat-card" size="small">
              <Statistic title="不通过" value={stats.failed} valueStyle={{ color: '#ff4d4f' }} />
            </Card>
          </Col>
          <Col xs={24} sm={6}>
            <Card className="stat-card" size="small">
              <Statistic title="无法判断" value={stats.unknown} valueStyle={{ color: '#8c8c8c' }} />
            </Card>
          </Col>
        </Row>
      ) : null}

      <Card style={{ marginBottom: 16 }} title={<span className="card-title">内置基线</span>}>
        <Space wrap size={8}>
          <Tag
            color={baselineKey ? undefined : 'blue'}
            style={{ cursor: 'pointer' }}
            onClick={() => setBaselineKey(undefined)}
          >
            全部基线
          </Tag>
          {baselines.map((baseline) => (
            <Tooltip
              key={baseline.key}
              title={baseline.items.map((item) => item.title).join(' / ')}
            >
              <Tag
                color={baselineKey === baseline.key ? 'blue' : undefined}
                style={{ cursor: 'pointer' }}
                onClick={() => setBaselineKey(baseline.key)}
              >
                {baseline.name}（{baseline.items.length} 项）
              </Tag>
            </Tooltip>
          ))}
        </Space>
      </Card>

      {stats && stats.by_item && stats.by_item.length > 0 ? (
        <Card style={{ marginBottom: 16 }} title={<span className="card-title">基线项通过情况</span>}>
          <Table
            rowKey="item_id"
            size="small"
            pagination={false}
            dataSource={stats.by_item}
            columns={[
              { title: '基线项', dataIndex: 'title', key: 'title' },
              {
                title: '通过',
                dataIndex: 'pass',
                key: 'pass',
                width: 90,
                align: 'right',
                render: (value: number) => <Tag color="green">{value}</Tag>,
              },
              {
                title: '不通过',
                dataIndex: 'fail',
                key: 'fail',
                width: 90,
                align: 'right',
                render: (value: number) =>
                  value > 0 ? <Tag color="red">{value}</Tag> : <span>0</span>,
              },
              {
                title: '无法判断',
                dataIndex: 'unknown',
                key: 'unknown',
                width: 100,
                align: 'right',
                render: (value: number) => <Typography.Text type="secondary">{value}</Typography.Text>,
              },
            ]}
          />
        </Card>
      ) : null}

      <Card title={<span className="card-title">检查结果</span>}>
        {results.length === 0 ? (
          <Empty description="还没有检查结果，点右上角「执行检查」开始" />
        ) : (
          <>
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 12 }}
              message={`共 ${formatNumber(results.length)} 条结论，来自最近一次检查`}
              description="结论基于告警数据推断：标为「无法判断」说明该主机缺少对应类型的日志，需要补充采集或人工确认。"
            />
            <Table
              rowKey={(record) => `${record.baseline}-${record.item_id}-${record.hostname}`}
              size="small"
              loading={loading}
              columns={columns}
              dataSource={results}
              scroll={{ x: 800 }}
              pagination={{ pageSize: 20, hideOnSinglePage: true }}
            />
          </>
        )}
      </Card>
    </div>
  );
}