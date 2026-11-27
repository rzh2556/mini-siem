/**
 * 关联分析与溯源：攻击链、攻击路径、失陷资产与影响范围。
 *
 * 把孤立告警串成攻击链，回答三个问题：
 *   1. 谁在攻击、打到哪一步了（攻击链 + 阶段推进）
 *   2. 攻击路径是怎样的、先打谁后打谁（时间轴）
 *   3. 波及了哪些资产、哪些可能已经失陷（影响范围 + 失陷判定）
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Card,
  Col,
  Empty,
  List,
  Row,
  Segmented,
  Space,
  Table,
  Tag,
  Timeline,
  Tooltip,
  Typography,
} from 'antd';
import { AimOutlined, WarningOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { fetchAttackChains, fetchChainDetail, fetchCompromisedAssets } from '../api/endpoints';
import { STAGE_COLORS, STAGE_LABELS } from '../api/constants';
import type { AttackChain, CompromisedAsset } from '../api/types';
import SeverityTag from '../components/SeverityTag';
import { formatNumber, formatTime } from '../utils/format';

/** 时间范围选项 */
const RANGE_OPTIONS = [
  { label: '最近 24 小时', value: 24 },
  { label: '最近 3 天', value: 72 },
  { label: '最近 7 天', value: 168 },
];

/** 渲染关联与溯源页面。 */
export default function Trace() {
  const [hours, setHours] = useState(72);
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [loading, setLoading] = useState(false);
  const [compromised, setCompromised] = useState<CompromisedAsset[]>([]);
  const [selected, setSelected] = useState<AttackChain | null>(null);
  const [detail, setDetail] = useState<AttackChain | null>(null);

  /** 加载攻击链与失陷资产 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [chainData, compromisedData] = await Promise.all([
        fetchAttackChains(hours),
        fetchCompromisedAssets(hours),
      ]);
      setChains(chainData.items);
      setCompromised(compromisedData.items);
      setSelected(chainData.items[0] ?? null);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    load();
  }, [load]);

  // 选中攻击链时拉取完整路径
  useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    setDetail(selected);
    fetchChainDetail(selected.src_ip, hours)
      .then((data) => {
        const chain = data.chains?.[0];
        if (!chain) {
          return;
        }
        setDetail({
          ...chain,
          compromised: data.compromised,
          impact: data.impact ?? undefined,
        });
      })
      .catch(() => undefined);
  }, [selected, hours]);

  /** 攻击链表格列 */
  const columns: ColumnsType<AttackChain> = useMemo(
    () => [
      {
        title: '攻击源',
        dataIndex: 'src_ip',
        key: 'src_ip',
        width: 150,
        render: (value: string, record) => (
          <Space size={4}>
            <Typography.Link onClick={() => setSelected(record)}>{value}</Typography.Link>
            {record.advanced ? (
              <Tooltip title="攻击已推进到执行/横向/持久化阶段">
                <Tag color="red">已深入</Tag>
              </Tooltip>
            ) : null}
          </Space>
        ),
      },
      {
        title: '攻击阶段',
        dataIndex: 'stage_labels',
        key: 'stage_labels',
        width: 280,
        render: (labels: string[], record) => (
          <Space size={2} wrap>
            {record.stages.map((stage, index) => (
              <Tag key={stage} color={STAGE_COLORS[stage]}>
                {index + 1}. {STAGE_LABELS[stage] ?? labels[index] ?? stage}
              </Tag>
            ))}
          </Space>
        ),
      },
      {
        title: '波及资产',
        dataIndex: 'hosts',
        key: 'hosts',
        width: 160,
        render: (hosts: string[]) =>
          hosts.length > 0 ? (
            <Tooltip title={hosts.join(', ')}>
              <Tag>{hosts.length} 台</Tag>
            </Tooltip>
          ) : (
            '-'
          ),
      },
      { title: '规则数', dataIndex: 'rule_count', key: 'rule_count', width: 80, align: 'right' },
      {
        title: '风险总量',
        dataIndex: 'total_risk',
        key: 'total_risk',
        width: 100,
        align: 'right',
        render: (value: number) => value.toFixed(1),
      },
      {
        title: '持续时长',
        dataIndex: 'duration_minutes',
        key: 'duration_minutes',
        width: 100,
        align: 'right',
        render: (value: number) => `${value} 分钟`,
      },
      {
        title: '最近活动',
        dataIndex: 'end',
        key: 'end',
        width: 170,
        render: (value: string) => formatTime(value),
      },
    ],
    [],
  );

  /** 路径步骤列 */
  const stepColumns: ColumnsType<NonNullable<AttackChain['steps']>[number]> = [
    { title: '#', dataIndex: 'step', width: 50 },
    {
      title: '时间',
      dataIndex: 'time',
      width: 165,
      render: (value?: string | null) => formatTime(value),
    },
    {
      title: '阶段',
      dataIndex: 'stage',
      width: 110,
      render: (value: string) => <Tag color={STAGE_COLORS[value]}>{STAGE_LABELS[value] ?? value}</Tag>,
    },
    { title: '受影响主机', dataIndex: 'host', width: 140, render: (value?: string) => value || '-' },
    { title: '命中规则', dataIndex: 'rule_name', ellipsis: true },
    {
      title: '等级',
      dataIndex: 'severity',
      width: 90,
      render: (value) => <SeverityTag severity={value} />,
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">关联分析与溯源</h2>
          <div className="page-subtitle">
            把同一攻击源的多次规则命中按时间窗串成攻击链，还原攻击路径并定位疑似失陷资产
          </div>
        </div>
        <div className="page-toolbar">
          <Segmented
            value={hours}
            options={RANGE_OPTIONS}
            onChange={(value) => setHours(Number(value))}
          />
        </div>
      </div>

      {compromised.length > 0 ? (
        <Alert
          type="error"
          showIcon
          icon={<WarningOutlined />}
          style={{ marginBottom: 16 }}
          message={`检测到 ${compromised.length} 台疑似失陷资产`}
          description={
            <Space wrap size={4}>
              {compromised.slice(0, 10).map((item) => (
                <Tooltip key={item.host} title={item.reasons.join('；')}>
                  <Tag color="red">{item.host}</Tag>
                </Tooltip>
              ))}
              {compromised.length > 10 ? <Tag>等 {compromised.length} 台</Tag> : null}
            </Space>
          }
        />
      ) : null}

      <Row gutter={[16, 16]}>
        <Col xs={24} xl={13}>
          <Card
            className="card-lift"
            title={<span className="card-title">攻击链</span>}
            loading={loading && chains.length === 0}
          >
            <Table<AttackChain>
              rowKey={(record) => `${record.src_ip}-${record.start}`}
              size="small"
              columns={columns}
              dataSource={chains}
              pagination={{ pageSize: 10, hideOnSinglePage: true }}
              onRow={(record) => ({
                onClick: () => setSelected(record),
                style: { cursor: 'pointer' },
              })}
              rowClassName={(record) =>
                selected?.src_ip === record.src_ip && selected?.start === record.start
                  ? 'ant-table-row-selected'
                  : ''
              }
              locale={{
                emptyText: (
                  <Empty
                    image={Empty.PRESENTED_IMAGE_SIMPLE}
                    description="该时间范围内没有形成攻击链（需要同一攻击源命中 2 条以上规则）"
                  />
                ),
              }}
            />
          </Card>
        </Col>

        <Col xs={24} xl={11}>
          <Card
            className="card-lift"
            title={
              <span className="card-title">
                {detail ? `攻击路径 · ${detail.src_ip}` : '攻击路径'}
              </span>
            }
          >
            {!detail ? (
              <Empty description="选择左侧任一攻击链查看路径" />
            ) : (
              <>
                <Space wrap style={{ marginBottom: 12 }}>
                  <Tag icon={<AimOutlined />} color="blue">
                    {detail.rule_count} 条规则
                  </Tag>
                  <Tag>{detail.hosts?.length ?? 0} 台资产</Tag>
                  <Tag color={detail.advanced ? 'red' : 'default'}>
                    {detail.advanced ? '已推进至执行阶段' : '仍在探测阶段'}
                  </Tag>
                  <Tag>风险总量 {detail.total_risk?.toFixed(1) ?? '-'}</Tag>
                </Space>

                {detail.impact && detail.impact.affected_hosts.length > 0 ? (
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginBottom: 12 }}
                    message={`影响范围：${detail.impact.affected_count} 台资产`}
                    description={
                      <Space wrap size={4}>
                        {detail.impact.affected_hosts.map((host) => (
                          <Tag key={host}>{host}</Tag>
                        ))}
                      </Space>
                    }
                  />
                ) : null}

                <Timeline
                  items={(detail.steps ?? []).slice(0, 30).map((step) => ({
                    color: step.stage === 'impact' || step.stage === 'lateral' ? 'red' : 'blue',
                    children: (
                      <div>
                        <Space size={4} wrap>
                          <Tag color={STAGE_COLORS[step.stage]}>
                            {STAGE_LABELS[step.stage] ?? step.stage}
                          </Tag>
                          <Typography.Text strong>{step.host || '-'}</Typography.Text>
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            {formatTime(step.time)}
                          </Typography.Text>
                        </Space>
                        <div style={{ fontSize: 13 }}>{step.rule_name}</div>
                      </div>
                    ),
                  }))}
                />

                {(detail.steps?.length ?? 0) > 30 ? (
                  <Typography.Text type="secondary">
                    仅展示前 30 步，共 {formatNumber(detail.steps?.length ?? 0)} 步
                  </Typography.Text>
                ) : null}

                {detail.compromised && detail.compromised.length > 0 ? (
                  <>
                    <div className="section-label">疑似失陷资产</div>
                    <List
                      size="small"
                      dataSource={detail.compromised}
                      renderItem={(item) => (
                        <List.Item>
                          <Space direction="vertical" size={0} style={{ width: '100%' }}>
                            <Space size={6}>
                              <Tag color="red">{item.host}</Tag>
                              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                风险 {item.risk.toFixed(1)}
                              </Typography.Text>
                            </Space>
                            <Typography.Text style={{ fontSize: 12 }}>
                              {item.reasons.join('；')}
                            </Typography.Text>
                          </Space>
                        </List.Item>
                      )}
                    />
                  </>
                ) : null}
              </>
            )}
          </Card>
        </Col>
      </Row>

      {detail?.steps && detail.steps.length > 0 ? (
        <Card
          className="card-lift"
          style={{ marginTop: 16 }}
          title={<span className="card-title">攻击步骤明细</span>}
        >
          <Table
            rowKey="step"
            size="small"
            columns={stepColumns}
            dataSource={detail.steps}
            pagination={{ pageSize: 15, hideOnSinglePage: true }}
            scroll={{ x: 900 }}
          />
        </Card>
      ) : null}
    </div>
  );
}