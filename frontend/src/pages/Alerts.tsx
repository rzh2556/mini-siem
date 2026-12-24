/** 告警中心页面：按条件筛选告警，支持详情查看、状态流转与批量关闭。 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert as AntdAlert,
  Button,
  Card,
  Col,
  Form,
  Input,
  Modal,
  Popconfirm,
  Row,
  Segmented,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { TableProps } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import type { Key } from 'react';
import { CheckCircleOutlined, CloseSquareOutlined, EyeOutlined, StopOutlined } from '@ant-design/icons';
import { SEVERITY_LABELS, SEVERITY_OPTIONS, TIME_RANGE_OPTIONS } from '../api/constants';
import { bulkUpdateAlerts, fetchAlertDetail, fetchAlerts, silenceFromAlert, updateAlert } from '../api/endpoints';
import type { Alert, AlertQuery, AlertSortField, Severity } from '../api/types';
import AlertDetailDrawer, { STATUS_COLORS, STATUS_LABELS } from '../components/AlertDetailDrawer';
import SeverityTag from '../components/SeverityTag';
import { usePermissions } from '../components/RequireAuth';
import { useTheme } from '../theme';
import { formatTime } from '../utils/format';

/** 状态下拉选项 */
const STATUS_OPTIONS = [
  { label: '未处理', value: 'open' },
  { label: '已处理', value: 'acknowledged' },
  { label: '已关闭', value: 'closed' },
];

/** 排序字段的展示名（用于表格上方的排序提示） */
const SORT_LABELS: Record<AlertSortField, string> = {
  last_seen: '最近发现',
  first_seen: '首次发现',
  count: '关联次数',
  risk_score: '风险分',
};

/** 渲染告警中心页面。 */
export default function Alerts() {
  const navigate = useNavigate();
  const { chart } = useTheme();
  const { readOnly } = usePermissions();
  const [form] = Form.useForm<AlertQuery>();
  const [query, setQuery] = useState<AlertQuery>({
    page: 1,
    size: 20,
    sort: 'last_seen',
    order: 'desc',
    // 默认只看正常告警；切到静默栏时改为 true
    silenced: false,
  });
  const [items, setItems] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<Key[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [detail, setDetail] = useState<Alert | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  // 详情请求序号：先点 A 再点 B 时，A 的迟到响应不允许覆盖 B 的内容
  const detailRequestSeq = useRef(0);
  // 静默对话框：记录待静默的告警与用户填写的理由
  const [silenceTarget, setSilenceTarget] = useState<Alert | null>(null);
  const [silenceForm] = Form.useForm<{ reason?: string; duration?: string; user?: string }>();

  /** 按当前条件加载告警列表 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAlerts(query);
      setItems(data.items);
      setTotal(data.total);
    } catch {
      // 错误提示已由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    load();
  }, [load]);

  /** 提交筛选条件，重置到第一页（保留当前排序方式） */
  const handleSearch = (values: AlertQuery) => {
    setQuery((prev) => ({
      ...values,
      page: 1,
      size: prev.size ?? 20,
      sort: prev.sort ?? 'last_seen',
      order: prev.order ?? 'desc',
    }));
  };

  /** 重置筛选条件（排序也回到默认的「最近发现」倒序） */
  const handleReset = () => {
    form.resetFields();
    // 保留当前的静默栏视图：重置筛选不应把用户踢回正常列表
    setQuery((prev) => ({
      page: 1,
      size: 20,
      sort: 'last_seen',
      order: 'desc',
      silenced: prev.silenced ?? false,
    }));
  };

  /** 切换「正常告警 / 静默栏」视图 */
  const switchView = (silenced: boolean) => {
    setQuery((prev) => ({ ...prev, page: 1, silenced }));
    setSelectedKeys([]);
  };

  /** 打开静默对话框（默认按「规则 + 来源 IP」静默） */
  const openSilence = (record: Alert) => {
    setSilenceTarget(record);
    silenceForm.setFieldsValue({ reason: '', duration: '7d', user: undefined });
  };

  /** 提交静默：之后的同类告警只进静默栏 */
  const submitSilence = async () => {
    if (!silenceTarget?.id) {
      return;
    }
    const values = await silenceForm.validateFields();
    try {
      await silenceFromAlert({
        alert_id: silenceTarget.id,
        reason: values.reason,
        duration: values.duration,
        user: values.user || undefined,
      });
      message.success('已加入静默栏，之后的同类告警不再提醒');
      setSilenceTarget(null);
      load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    }
  };

  /**
   * 表头排序：交给后端执行，保证跨页有序。
   * 前端排序只能排当前这一页，翻页后顺序就乱了。
   */
  const handleTableChange: TableProps<Alert>['onChange'] = (_pagination, _filters, sorter, extra) => {
    if (extra.action !== 'sort' || Array.isArray(sorter)) {
      return;
    }
    const field = sorter.columnKey as AlertSortField | undefined;
    if (!sorter.order || !field) {
      // 第三次点击取消排序，回到默认
      setQuery((prev) => ({ ...prev, page: 1, sort: 'last_seen', order: 'desc' }));
      return;
    }
    setQuery((prev) => ({
      ...prev,
      page: 1,
      sort: field,
      order: sorter.order === 'ascend' ? 'asc' : 'desc',
    }));
  };

  /** 某一列当前的排序态（受控，保证图标与后端顺序一致） */
  const sortOrderOf = (field: AlertSortField) => {
    if (query.sort !== field) {
      return null;
    }
    return query.order === 'asc' ? ('ascend' as const) : ('descend' as const);
  };

  /** 打开告警详情抽屉，并拉取最新详情数据 */
  const openDetail = (record: Alert) => {
    setDetail(record);
    setDrawerOpen(true);
    // 先自增序号作废在途请求：即使这次不发新请求，旧响应也不能再写 state
    const seq = detailRequestSeq.current + 1;
    detailRequestSeq.current = seq;
    // 列表数据里可能已带 detail，但详情接口会补齐分析字段，所以仍要请求
    if (!record.id) {
      setDetailLoading(false);
      return;
    }
    setDetailLoading(true);
    fetchAlertDetail(record.id)
      .then((data) => {
        // 只有最新一次请求的响应才允许写 state，否则会串数据
        if (detailRequestSeq.current === seq) {
          setDetail(data);
        }
      })
      .catch(() => undefined)
      .finally(() => {
        if (detailRequestSeq.current === seq) {
          setDetailLoading(false);
        }
      });
  };

  /** 关闭详情抽屉；同时作废在途请求，避免已关闭的抽屉再被异步结果写回 */
  const closeDetail = () => {
    detailRequestSeq.current += 1;
    setDrawerOpen(false);
    setDetailLoading(false);
  };

  /** 单条告警状态变更 */
  const changeStatus = (record: Alert, status: 'acknowledged' | 'closed') => {
    if (!record.id) {
      return;
    }
    const comment = status === 'acknowledged' ? '已确认' : '已关闭';
    updateAlert(record.id, { status, comment })
      .then(() => {
        message.success(`告警已标记为${STATUS_LABELS[status]}`);
        load();
      })
      .catch(() => undefined);
  };

  /** 批量关闭选中的告警 */
  const handleBulkClose = () => {
    if (selectedKeys.length === 0) {
      message.warning('请先选择需要关闭的告警');
      return;
    }
    bulkUpdateAlerts(selectedKeys.map((key) => String(key)), 'closed')
      .then((result) => {
        message.success(`已关闭 ${result.updated} 条告警`);
        setSelectedKeys([]);
        load();
      })
      .catch(() => undefined);
  };

  /** 跳转到日志检索页并带上源 IP 条件 */
  const gotoLogs = (srcIp: string) => {
    navigate(`/logs?src_ip=${encodeURIComponent(srcIp)}`);
  };

  /** 表格列定义 */
  const columns: ColumnsType<Alert> = [
    {
      title: '等级',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (severity: Alert['severity']) => <SeverityTag severity={severity} />,
    },
    {
      // 风险分综合了资产重要性、时间新近度与命中次数，比单纯的规则等级更能反映优先级
      title: '风险分',
      dataIndex: 'risk_score',
      key: 'risk_score',
      width: 100,
      align: 'right',
      sorter: true,
      sortOrder: sortOrderOf('risk_score'),
      render: (score?: number | null, record?: Alert) => {
        const value = score ?? 0;
        if (value <= 0) {
          return <Typography.Text type="secondary">-</Typography.Text>;
        }
        const color = chart.severity[(record?.risk_level ?? 'low') as Severity];
        return (
          <Tooltip
            title={
              record?.asset_importance
                ? `资产重要性 ${record.asset_importance} 级 · 风险等级 ${SEVERITY_LABELS[
                    (record.risk_level ?? 'low') as Severity
                  ]}`
                : `该主机未登记为资产，按中性权重计算 · 风险等级 ${SEVERITY_LABELS[
                    (record?.risk_level ?? 'low') as Severity
                  ]}`
            }
          >
            <span style={{ color, fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>
              {value.toFixed(1)}
            </span>
          </Tooltip>
        );
      },
    },
    {
      title: '告警名称',
      dataIndex: 'rule_name',
      key: 'rule_name',
      width: 200,
      ellipsis: true,
      render: (name: string, record: Alert) =>
        record.intel_hits && record.intel_hits.length > 0 ? (
          <Space size={6}>
            <span>{name}</span>
            <Tooltip
              title={`命中威胁情报：${record.intel_hits
                .map((hit) => `${hit.value}（${hit.threat}）`)
                .join('、')}`}
            >
              <Tag color="volcano" style={{ marginInlineEnd: 0 }}>
                情报
              </Tag>
            </Tooltip>
          </Space>
        ) : (
          name
        ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      width: 260,
      render: (text?: string | null) =>
        text ? (
          <Typography.Text type="secondary" ellipsis={{ tooltip: text }} style={{ maxWidth: 240 }}>
            {text}
          </Typography.Text>
        ) : (
          '-'
        ),
    },
    {
      title: '源 IP',
      dataIndex: 'src_ip',
      key: 'src_ip',
      width: 170,
      render: (_value, record) =>
        record.src_ip ? (
          <Space size={4}>
            <Button
              type="link"
              size="small"
              style={{ padding: 0 }}
              onClick={(event) => {
                event.stopPropagation();
                gotoLogs(record.src_ip as string);
              }}
            >
              {record.src_ip}
            </Button>
            {record.geo?.country_code ? <Tag color="blue">{record.geo.country_code}</Tag> : null}
          </Space>
        ) : (
          '-'
        ),
    },
    {
      title: '主机',
      dataIndex: 'host',
      key: 'host',
      width: 130,
      render: (host?: string | null) => host || '-',
    },
    {
      title: '关联次数',
      dataIndex: 'count',
      key: 'count',
      width: 110,
      align: 'right',
      // 服务端排序：跨页也保持有序
      sorter: true,
      sortOrder: sortOrderOf('count'),
    },
    {
      title: '首次发现',
      dataIndex: 'first_seen',
      key: 'first_seen',
      width: 175,
      sorter: true,
      sortOrder: sortOrderOf('first_seen'),
      render: (value: string) => formatTime(value),
    },
    {
      title: '最近发现',
      dataIndex: 'last_seen',
      key: 'last_seen',
      width: 175,
      sorter: true,
      sortOrder: sortOrderOf('last_seen'),
      render: (value: string) => formatTime(value),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status: Alert['status']) => (
        <Tag color={STATUS_COLORS[status]}>{STATUS_LABELS[status]}</Tag>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 160,
      fixed: 'right',
      // 操作区不再用文字按钮：三个字挤在固定列里，一旦有浮层就会挡住点击
      render: (_value, record) => (
        <div className="row-actions">
          <Tooltip title="查看详情" placement="top">
            <Button
              type="text"
              size="small"
              aria-label="查看详情"
              icon={<EyeOutlined />}
              onClick={(event) => {
                event.stopPropagation();
                openDetail(record);
              }}
            />
          </Tooltip>
          {!readOnly && !query.silenced ? (
            <Tooltip title="静默此类告警（之后不再提醒，可在静默栏查看）" placement="top">
              <Button
                type="text"
                size="small"
                aria-label="静默此类告警"
                icon={<StopOutlined />}
                onClick={(event) => {
                  event.stopPropagation();
                  openSilence(record);
                }}
              />
            </Tooltip>
          ) : null}
          {!readOnly ? (
            <Tooltip title="标记为已处理" placement="top">
              <Button
                type="text"
                size="small"
                aria-label="标记为已处理"
                icon={<CheckCircleOutlined />}
                disabled={record.status !== 'open'}
                onClick={(event) => {
                  event.stopPropagation();
                  changeStatus(record, 'acknowledged');
                }}
              />
            </Tooltip>
          ) : null}
          {!readOnly ? (
            <Popconfirm
              title="确认关闭该告警？"
              okText="关闭"
              cancelText="取消"
              onConfirm={() => changeStatus(record, 'closed')}
            >
              <Tooltip title="关闭告警" placement="top">
                <Button
                  type="text"
                  size="small"
                  aria-label="关闭告警"
                  icon={<CloseSquareOutlined />}
                  disabled={record.status === 'closed'}
                  onClick={(event) => event.stopPropagation()}
                />
              </Tooltip>
            </Popconfirm>
          ) : null}
        </div>
      ),
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">告警中心</h2>
          <div className="page-subtitle">按规则、来源、时间等维度筛选并处理安全告警</div>
        </div>
        <div className="page-toolbar">
          <Segmented
            value={query.silenced ? 'silenced' : 'normal'}
            onChange={(value) => switchView(value === 'silenced')}
            options={[
              { label: '正常告警', value: 'normal' },
              { label: '静默栏', value: 'silenced' },
            ]}
          />
          <Button onClick={load}>刷新</Button>
          {readOnly ? null : (
            <Button type="primary" danger onClick={handleBulkClose}>
              批量关闭{selectedKeys.length > 0 ? `（${selectedKeys.length}）` : ''}
            </Button>
          )}
        </div>
      </div>

      {query.silenced ? (
        <AntdAlert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message="静默栏：这里是被静默规则过滤掉的告警"
          description="它们仍然完整入库、可查可追溯，只是不再提醒。到「安全管理 → 告警静默」可以解除规则，解除后同类告警会恢复正常提醒。"
        />
      ) : null}

      <Card className="filter-bar">
        <Form<AlertQuery> form={form} layout="vertical" onFinish={handleSearch}>
          <Row gutter={12}>
            <Col xs={12} md={4}>
              <Form.Item name="status" label="状态">
                <Select allowClear placeholder="全部状态" options={STATUS_OPTIONS} />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="severity" label="严重等级">
                <Select allowClear placeholder="全部等级" options={SEVERITY_OPTIONS} />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="rule_id" label="规则 ID">
                <Input allowClear placeholder="如 ssh_brute_force" />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="src_ip" label="源 IP">
                <Input allowClear placeholder="如 1.2.3.4" />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="host" label="主机">
                <Input allowClear placeholder="主机名" />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="from" label="时间范围">
                <Select options={TIME_RANGE_OPTIONS} placeholder="不限时间" />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="keyword" label="关键词">
                <Input allowClear placeholder="按告警名称或描述模糊搜索" />
              </Form.Item>
            </Col>
            <Col xs={24} md={16}>
              <Form.Item label=" ">
                <Space>
                  <Button type="primary" htmlType="submit">
                    查询
                  </Button>
                  <Button onClick={handleReset}>重置</Button>
                </Space>
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Card>

      <Card>
        <div className="table-toolbar">
          <span className="sort-bar">
            <span className="sort-bar__label">排序</span>
            <Typography.Text type="secondary">
              {SORT_LABELS[(query.sort as AlertSortField) ?? 'last_seen']}
              {query.order === 'asc' ? ' 正序' : ' 倒序'}
            </Typography.Text>
          </span>
          <span className="table-toolbar__hint">点击表头可切换排序，再次点击恢复默认</span>
        </div>

        <Table<Alert>
          rowKey={(record) => record.id ?? `${record.rule_id}-${record.group_key}-${record.last_seen}`}
          size="small"
          loading={loading}
          columns={columns}
          dataSource={items}
          scroll={{ x: 1520 }}
          locale={{ emptyText: '暂无符合条件的告警' }}
          onChange={handleTableChange}
          // 整行可点开详情；勾选框、链接、操作按钮上的点击已在各自的 handler 里拦掉
          onRow={(record) => ({
            className: 'alert-row',
            onClick: (event) => {
              const target = event.target as HTMLElement;
              if (target.closest('button, a, input, label, .ant-checkbox-wrapper, .ant-popover')) {
                return;
              }
              openDetail(record);
            },
          })}
          rowSelection={{
            selectedRowKeys: selectedKeys,
            onChange: (keys) => setSelectedKeys(keys),
          }}
          pagination={{
            current: query.page ?? 1,
            pageSize: query.size ?? 20,
            total,
            showSizeChanger: true,
            showTotal: (count) => `共 ${count} 条告警`,
            onChange: (page, size) => setQuery((prev) => ({ ...prev, page, size })),
          }}
        />
      </Card>

      <AlertDetailDrawer
        open={drawerOpen}
        alert={detail}
        loading={detailLoading}
        onClose={closeDetail}
        onUpdated={load}
      />

      <Modal
        open={Boolean(silenceTarget)}
        title="静默此类告警"
        okText="确认静默"
        cancelText="取消"
        onOk={submitSilence}
        onCancel={() => setSilenceTarget(null)}
        destroyOnClose
      >
        {silenceTarget ? (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <AntdAlert
              type="info"
              showIcon
              message="只静默这个来源的该类告警"
              description={
                <span>
                  规则「<strong>{silenceTarget.rule_name}</strong>」+ 来源{' '}
                  <strong>{silenceTarget.src_ip || '（无 IP）'}</strong>
                  {silenceTarget.host ? `，主机 ${silenceTarget.host}` : ''}
                  。<br />
                  同一条规则从**其它 IP** 发起的告警仍会正常提醒；被静默的告警会完整保存在静默栏，不会丢失。
                </span>
              }
            />
            <Form form={silenceForm} layout="vertical">
              <Form.Item name="reason" label="静默原因">
                <Input.TextArea
                  rows={2}
                  maxLength={500}
                  placeholder="例如：2.2.2.2 是运维跳板机，root 登录属正常操作"
                />
              </Form.Item>
              <Row gutter={12}>
                <Col span={12}>
                  <Form.Item name="duration" label="有效期">
                    <Select
                      options={[
                        { value: '1h', label: '1 小时' },
                        { value: '1d', label: '1 天' },
                        { value: '7d', label: '7 天' },
                        { value: '30d', label: '30 天' },
                        { value: '', label: '永久' },
                      ]}
                    />
                  </Form.Item>
                </Col>
                <Col span={12}>
                  <Form.Item
                    name="user"
                    label="仅限该账号（可选）"
                    tooltip="填写后只静默该账号，同 IP 的其它账号登录仍会告警"
                  >
                    <Input placeholder={silenceTarget.user || '不限定账号'} />
                  </Form.Item>
                </Col>
              </Row>
            </Form>
          </Space>
        ) : null}
      </Modal>
    </div>
  );
}
