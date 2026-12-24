/**
 * 告警静默管理：查看与解除静默规则。
 *
 * 静默的目的不是「消灭告警」而是「降低噪音」——被静默的告警仍然完整入库，
 * 因此本页面要能把「哪些告警正被忽略、忽略了多少次」讲清楚，
 * 避免静默规则越堆越多变成监控盲区。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Form,
  Input,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, PlusOutlined, ReloadOutlined, UndoOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  createSilenceRule,
  deleteSilenceRule,
  fetchSilenceRules,
  fetchSilenceStats,
  releaseSilenceRule,
} from '../api/endpoints';
import type { SilenceRule } from '../api/types';
import { formatTime } from '../utils/format';
import { usePermissions } from '../components/RequireAuth';

/** 有效期选项 */
const DURATION_OPTIONS = [
  { value: '1h', label: '1 小时' },
  { value: '1d', label: '1 天' },
  { value: '7d', label: '7 天' },
  { value: '30d', label: '30 天' },
  { value: '', label: '永久' },
];

/** 渲染告警静默管理页面。 */
export default function Silence() {
  const { isAdmin, readOnly } = usePermissions();
  const [items, setItems] = useState<SilenceRule[]>([]);
  const [stats, setStats] = useState<{ total: number; active: number; expired: number; hits: number } | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const [includeExpired, setIncludeExpired] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [form] = Form.useForm<{
    rule_id: string;
    src_ip?: string;
    host?: string;
    user?: string;
    reason?: string;
    duration?: string;
  }>();

  /** 加载规则与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [rules, stat] = await Promise.all([
        fetchSilenceRules(includeExpired),
        fetchSilenceStats(),
      ]);
      setItems(rules.items);
      setStats(stat);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [includeExpired]);

  useEffect(() => {
    load();
  }, [load]);

  /** 新建规则 */
  const handleCreate = async () => {
    const values = await form.validateFields();
    try {
      await createSilenceRule(values);
      message.success('静默规则已创建');
      setCreateOpen(false);
      form.resetFields();
      load();
    } catch {
      // 错误已由拦截器提示（含「至少指定一个匹配维度」这类校验信息）
    }
  };

  /** 仅解除规则：历史告警的静默标记保留 */
  const handleDelete = (record: SilenceRule) => {
    deleteSilenceRule(record.id)
      .then(() => {
        message.success('已解除静默，之后的同类告警会正常提醒');
        load();
      })
      .catch(() => undefined);
  };

  /** 解除规则并把历史告警恢复正常 */
  const handleRelease = (record: SilenceRule) => {
    releaseSilenceRule(record.id)
      .then((result) => {
        message.success(`已解除静默，并恢复 ${result.restored} 条历史告警`);
        load();
      })
      .catch(() => undefined);
  };

  /** 规则表格列 */
  const columns: ColumnsType<SilenceRule> = [
    {
      title: '规则',
      dataIndex: 'rule_id',
      key: 'rule_id',
      width: 200,
      ellipsis: true,
      render: (value: string) =>
        value === '*' ? <Tag color="purple">全部规则</Tag> : <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: '匹配条件',
      key: 'conditions',
      render: (_value, record) => {
        const parts: string[] = [];
        if (record.src_ip) parts.push(`来源 IP = ${record.src_ip}`);
        if (record.host) parts.push(`主机 = ${record.host}`);
        if (record.user) parts.push(`账号 = ${record.user}`);
        return (
          <Space size={4} wrap>
            {parts.length > 0 ? parts.map((part) => <Tag key={part}>{part}</Tag>) : <Tag>—</Tag>}
          </Space>
        );
      },
    },
    {
      title: '静默原因',
      dataIndex: 'reason',
      key: 'reason',
      ellipsis: true,
      render: (value: string) =>
        value ? (
          <Typography.Text ellipsis={{ tooltip: value }} style={{ maxWidth: 260 }}>
            {value}
          </Typography.Text>
        ) : (
          <Typography.Text type="secondary">未填写</Typography.Text>
        ),
    },
    {
      title: '已过滤',
      dataIndex: 'hit_count',
      key: 'hit_count',
      width: 90,
      render: (value: number) =>
        value > 0 ? <Tag color="orange">{value} 次</Tag> : <Tag>0</Tag>,
    },
    {
      title: '有效期',
      key: 'expires',
      width: 170,
      render: (_value, record) => {
        if (!record.expires_at) {
          return <Tag color="blue">永久</Tag>;
        }
        const expired = new Date(record.expires_at).getTime() <= Date.now();
        return expired ? (
          <Tag color="default">已过期 {formatTime(record.expires_at)}</Tag>
        ) : (
          <Tag>至 {formatTime(record.expires_at)}</Tag>
        );
      },
    },
    {
      title: '创建',
      key: 'created',
      width: 160,
      render: (_value, record) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatTime(record.created_at)}
          {record.created_by ? ` · ${record.created_by}` : ''}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      fixed: 'right',
      render: (_value, record) => {
        // 只读账号不能解除；非管理员不能解除全局（无主机）规则
        if (readOnly) {
          return <Typography.Text type="secondary">只读</Typography.Text>;
        }
        if (!isAdmin && !record.host) {
          return <Typography.Text type="secondary">全局规则由管理员解除</Typography.Text>;
        }
        return (
          <Space size={4}>
            <Popconfirm
              title="解除静默并恢复历史告警？"
              description="此后同类告警会重新提醒，此前被静默的告警也会回到正常列表。"
              okText="解除并恢复"
              cancelText="取消"
              onConfirm={() => handleRelease(record)}
            >
              <Tooltip title="解除并把历史告警恢复正常">
                <Button size="small" type="primary" icon={<UndoOutlined />}>
                  恢复
                </Button>
              </Tooltip>
            </Popconfirm>
            <Popconfirm
              title="解除静默？"
              description="之后的同类告警会重新提醒；已静默的历史告警仍留在静默栏。"
              okText="解除"
              cancelText="取消"
              onConfirm={() => handleDelete(record)}
            >
              <Tooltip title="仅解除规则">
                <Button size="small" danger icon={<DeleteOutlined />} />
              </Tooltip>
            </Popconfirm>
          </Space>
        );
      },
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">告警静默</h2>
          <div className="page-subtitle">
            把已确认无害的重复告警移入静默栏：仍然完整记录、可查可追溯，只是不再提醒
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
              新增规则
            </Button>
          ) : null}
        </div>
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="规则总数" value={stats?.total ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="生效中" value={stats?.active ?? 0} valueStyle={{ color: '#52c41a' }} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="已过期" value={stats?.expired ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="累计过滤" value={stats?.hits ?? 0} suffix="条" />
          </Card>
        </Col>
      </Row>

      <Card>
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          message="静默是按「规则 + 来源」精确匹配的，不会误伤其它来源"
          description={
            <ul style={{ margin: '4px 0 0', paddingInlineStart: 20, lineHeight: 1.9 }}>
              <li>
                静默「root 远程登录 + 2.2.2.2」后，<strong>3.3.3.3 的同类登录仍然会告警</strong>；
              </li>
              <li>被静默的告警完整保存在「告警中心 → 静默栏」，可随时查看，不会丢失；</li>
              <li>建议设置有效期（如 7 天）而不是永久，避免临时放行变成永久监控盲区。</li>
            </ul>
          }
        />

        <Space style={{ marginBottom: 12 }}>
          <Button size="small" onClick={() => setIncludeExpired((prev) => !prev)}>
            {includeExpired ? '隐藏已过期' : '显示已过期'}
          </Button>
        </Space>

        <Table<SilenceRule>
          rowKey="id"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={items}
          scroll={{ x: 1200 }}
          pagination={{ pageSize: 20, hideOnSinglePage: true }}
          locale={{ emptyText: '还没有静默规则。可在「告警中心」对具体告警点「静默」按钮快速创建。' }}
        />
      </Card>

      <Modal
        open={createOpen}
        title="新增静默规则"
        okText="创建"
        cancelText="取消"
        onOk={handleCreate}
        onCancel={() => {
          setCreateOpen(false);
          form.resetFields();
        }}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Form.Item
            name="rule_id"
            label="规则 ID"
            rules={[{ required: true, message: '请填写规则 ID' }]}
            extra="填 * 表示对全部规则生效；规则 ID 可在「规则管理」或告警详情中查看"
          >
            <Input placeholder="如 ssh-root-login-success" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="src_ip" label="来源 IP">
                <Input placeholder="如 2.2.2.2" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="host" label="主机">
                <Input placeholder="如 web-01" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item
            name="user"
            label="账号（可选）"
            extra="同 IP 可能有多个账号，填写后只静默该账号"
          >
            <Input placeholder="如 root" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="duration" label="有效期" initialValue="7d">
                <Select options={DURATION_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="reason" label="静默原因">
                <Input placeholder="如 运维跳板机" maxLength={500} />
              </Form.Item>
            </Col>
          </Row>
          <Alert
            type="info"
            showIcon
            message="来源 IP、主机、账号至少填一个"
            description="不填任何匹配维度等于静默整条规则的告警，这种情况应直接停用规则，而不是建静默规则。"
          />
        </Form>
      </Modal>
    </div>
  );
}