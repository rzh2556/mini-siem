/**
 * 威胁情报管理：维护 IOC 库并查看命中情况。
 *
 * IOC 会参与日志匹配：命中的事件带 ``threat_intel`` 标签，并按威胁类型给告警风险分加权。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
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
import { DeleteOutlined, ImportOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  bulkImportIocs,
  createIoc,
  deleteIoc,
  fetchIntelStats,
  fetchIocs,
} from '../api/endpoints';
import { IOC_TYPE_LABELS, IOC_TYPE_OPTIONS, THREAT_LABELS, THREAT_OPTIONS } from '../api/constants';
import type { IntelStats, Ioc } from '../api/types';
import SeverityTag from '../components/SeverityTag';
import { usePermissions } from '../components/RequireAuth';
import { formatNumber, formatTime } from '../utils/format';

/** 渲染威胁情报页面。 */
export default function Intel() {
  const { isAdmin } = usePermissions();
  const [items, setItems] = useState<Ioc[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<IntelStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [typeFilter, setTypeFilter] = useState<string | undefined>();
  const [threatFilter, setThreatFilter] = useState<string | undefined>();
  const [keyword, setKeyword] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [form] = Form.useForm();

  /** 加载列表与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, stat] = await Promise.all([
        fetchIocs({
          page,
          size,
          ioc_type: typeFilter,
          threat: threatFilter,
          keyword: keyword || undefined,
        }),
        fetchIntelStats(),
      ]);
      setItems(list.items);
      setTotal(list.total);
      setStats(stat);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [page, size, typeFilter, threatFilter, keyword]);

  useEffect(() => {
    load();
  }, [load]);

  /** 新增单条 IOC */
  const handleCreate = async () => {
    const values = await form.validateFields();
    createIoc(values)
      .then(() => {
        message.success('IOC 已添加，60 秒内生效');
        setCreateOpen(false);
        form.resetFields();
        load();
      })
      .catch(() => undefined);
  };

  /** 批量导入：每行一条，格式为「类型,值,威胁类型」，也支持只有值（默认按 IP 处理） */
  const handleImport = () => {
    const lines = importText
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#'));
    if (lines.length === 0) {
      message.warning('请粘贴要导入的 IOC，每行一条');
      return;
    }
    const parsed = lines.map((line) => {
      const parts = line.split(/[,\t]/).map((part) => part.trim());
      if (parts.length >= 2) {
        return { ioc_type: parts[0], value: parts[1], threat: parts[2] || 'unknown' };
      }
      // 单列时按内容猜类型：含 http 视为 URL，含点且没有斜杠视为域名/IP
      const value = parts[0];
      const ioc_type = value.startsWith('http') ? 'url' : value.includes('/') ? 'url' : 'ip';
      return { ioc_type, value, threat: 'unknown' };
    });
    bulkImportIocs({ items: parsed, source: '批量导入' })
      .then((result) => {
        message.success(
          `导入完成：新增 ${result.imported} 条，更新 ${result.updated} 条，跳过 ${result.skipped} 条`,
        );
        setImportOpen(false);
        setImportText('');
        load();
      })
      .catch(() => undefined);
  };

  /** 表格列 */
  const columns: ColumnsType<Ioc> = useMemo(
    () => [
      {
        title: '类型',
        dataIndex: 'ioc_type',
        key: 'ioc_type',
        width: 110,
        render: (value: string) => <Tag>{IOC_TYPE_LABELS[value] ?? value}</Tag>,
      },
      {
        title: 'IOC 值',
        dataIndex: 'value',
        key: 'value',
        ellipsis: true,
        render: (value: string) => <Typography.Text copyable>{value}</Typography.Text>,
      },
      {
        title: '威胁类型',
        dataIndex: 'threat',
        key: 'threat',
        width: 110,
        render: (value: string) => <Tag color="volcano">{THREAT_LABELS[value] ?? value}</Tag>,
      },
      {
        title: '严重性',
        dataIndex: 'severity',
        key: 'severity',
        width: 90,
        render: (value) => <SeverityTag severity={value} />,
      },
      {
        title: '命中次数',
        dataIndex: 'hits',
        key: 'hits',
        width: 100,
        align: 'right',
        sorter: (a, b) => a.hits - b.hits,
        render: (value: number) => (value > 0 ? <Tag color="red">{value}</Tag> : '-'),
      },
      {
        title: '最近命中',
        dataIndex: 'last_hit',
        key: 'last_hit',
        width: 170,
        render: (value?: string | null) => formatTime(value),
      },
      {
        title: '有效期至',
        dataIndex: 'expires_at',
        key: 'expires_at',
        width: 170,
        render: (value?: string | null) =>
          value ? formatTime(value) : <Typography.Text type="secondary">永久</Typography.Text>,
      },
      {
        title: '操作',
        key: 'actions',
        width: 80,
        fixed: 'right',
        render: (_value, record) =>
          isAdmin ? (
            <Popconfirm
              title="删除这条 IOC？"
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => {
                deleteIoc(record.id)
                  .then(() => {
                    message.success('已删除');
                    load();
                  })
                  .catch(() => undefined);
              }}
            >
              <Tooltip title="删除">
                <Button size="small" danger icon={<DeleteOutlined />} />
              </Tooltip>
            </Popconfirm>
          ) : (
            <Typography.Text type="secondary">只读</Typography.Text>
          ),
      },
    ],
    [load, isAdmin],
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">威胁情报</h2>
          <div className="page-subtitle">
            共 {formatNumber(stats?.total ?? 0)} 条 IOC，其中 {formatNumber(stats?.active ?? 0)} 条生效中；
            命中情报的告警会自动提升风险分
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <>
              <Button icon={<ImportOutlined />} onClick={() => setImportOpen(true)}>
                批量导入
              </Button>
              <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
                添加 IOC
              </Button>
            </>
          ) : null}
        </div>
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} sm={8}>
          <Card className="stat-card" size="small">
            <Statistic title="IOC 总数" value={stats?.total ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={8}>
          <Card className="stat-card" size="small">
            <Statistic title="生效中" value={stats?.active ?? 0} valueStyle={{ color: '#52c41a' }} />
          </Card>
        </Col>
        <Col xs={24} sm={8}>
          <Card className="stat-card" size="small">
            <Statistic
              title="已过期"
              value={stats?.expired ?? 0}
              valueStyle={{ color: '#8c8c8c' }}
            />
          </Card>
        </Col>
      </Row>

      {stats && Object.keys(stats.by_threat ?? {}).length > 0 ? (
        <Card style={{ marginBottom: 16 }} size="small">
          <Space wrap size={4}>
            <Typography.Text type="secondary">威胁类型分布：</Typography.Text>
            {Object.entries(stats.by_threat).map(([threat, count]) => (
              <Tag key={threat} color="volcano">
                {THREAT_LABELS[threat] ?? threat} {count}
              </Tag>
            ))}
          </Space>
        </Card>
      ) : null}

      {stats && stats.top_hits && stats.top_hits.length > 0 ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="命中最多的情报"
          description={
            <Space wrap size={4}>
              {stats.top_hits.map((item) => (
                <Tooltip key={item.value} title={formatTime(item.last_hit)}>
                  <Tag color="red">
                    {item.value} × {item.hits}
                  </Tag>
                </Tooltip>
              ))}
            </Space>
          }
        />
      ) : null}

      <Card>
        <Space wrap style={{ marginBottom: 12 }}>
          <Input.Search
            allowClear
            placeholder="IOC 值"
            style={{ width: 260 }}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            onSearch={() => setPage(1)}
          />
          <Select
            allowClear
            placeholder="全部类型"
            style={{ width: 140 }}
            options={IOC_TYPE_OPTIONS}
            value={typeFilter}
            onChange={(value) => {
              setTypeFilter(value);
              setPage(1);
            }}
          />
          <Select
            allowClear
            placeholder="全部威胁类型"
            style={{ width: 150 }}
            options={THREAT_OPTIONS}
            value={threatFilter}
            onChange={(value) => {
              setThreatFilter(value);
              setPage(1);
            }}
          />
        </Space>

        <Table<Ioc>
          rowKey="id"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={items}
          scroll={{ x: 1100 }}
          pagination={{
            current: page,
            pageSize: size,
            total,
            showSizeChanger: true,
            showTotal: (value) => `共 ${formatNumber(value)} 条`,
            onChange: (nextPage, nextSize) => {
              setPage(nextPage);
              setSize(nextSize);
            },
          }}
        />
      </Card>

      <Modal
        open={createOpen}
        title="添加 IOC"
        okText="添加"
        cancelText="取消"
        onOk={handleCreate}
        onCancel={() => setCreateOpen(false)}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false} initialValues={{ threat: 'unknown', severity: 'medium' }}>
          <Form.Item name="ioc_type" label="类型" rules={[{ required: true, message: '请选择类型' }]}>
            <Select options={IOC_TYPE_OPTIONS} />
          </Form.Item>
          <Form.Item name="value" label="IOC 值" rules={[{ required: true, message: '请填写 IOC 值' }]}>
            <Input placeholder="如 203.0.113.9 或 evil.example.com" maxLength={1024} />
          </Form.Item>
          <Form.Item name="threat" label="威胁类型">
            <Select options={THREAT_OPTIONS} />
          </Form.Item>
          <Form.Item name="severity" label="严重性">
            <Select
              options={[
                { value: 'critical', label: '严重' },
                { value: 'high', label: '高危' },
                { value: 'medium', label: '中危' },
                { value: 'low', label: '低危' },
              ]}
            />
          </Form.Item>
          <Form.Item name="ttl_days" label="有效期（天）" extra="留空表示永久有效">
            <InputNumber min={1} max={3650} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="note" label="备注">
            <Input placeholder="情报来源、研判依据等" maxLength={1000} />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        open={importOpen}
        title="批量导入 IOC"
        okText="导入"
        cancelText="取消"
        onOk={handleImport}
        onCancel={() => setImportOpen(false)}
        width={620}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 12 }}
          message="每行一条，支持「类型,值,威胁类型」或只写值"
          description="示例：ip,203.0.113.9,botnet / domain,evil.example.com,malware / 8.8.8.8"
        />
        <Input.TextArea
          rows={10}
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          placeholder={'ip,203.0.113.9,botnet\ndomain,evil.example.com,malware'}
        />
      </Modal>
    </div>
  );
}