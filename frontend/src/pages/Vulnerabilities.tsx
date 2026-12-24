/**
 * 漏洞生命周期管理：发现 → 评估 → 修复中 → 已修复 → 已复核。
 *
 * 漏洞都挂在资产上：主机名与资产库的 hostname 一致，点击可跳转到资产管理页核对。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Col,
  Dropdown,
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
import { DeleteOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { createVuln, deleteVuln, fetchVulns, fetchVulnStats, updateVuln } from '../api/endpoints';
import {
  VULN_NEXT_STATUSES,
  VULN_STATUS_COLORS,
  VULN_STATUS_LABELS,
  VULN_STATUS_OPTIONS,
} from '../api/constants';
import type { Severity, Vulnerability, VulnStats } from '../api/types';
import SeverityTag from '../components/SeverityTag';
import { usePermissions } from '../components/RequireAuth';
import { formatNumber, formatTime } from '../utils/format';

/** 渲染漏洞管理页面。 */
export default function Vulnerabilities() {
  const { isAdmin, readOnly } = usePermissions();
  const [items, setItems] = useState<Vulnerability[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<VulnStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [statusFilter, setStatusFilter] = useState<string | undefined>();
  const [severityFilter, setSeverityFilter] = useState<string | undefined>();
  const [keyword, setKeyword] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [form] = Form.useForm();

  /** 加载列表与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, stat] = await Promise.all([
        fetchVulns({
          page,
          size,
          status: statusFilter,
          severity: severityFilter,
          keyword: keyword || undefined,
        }),
        fetchVulnStats(),
      ]);
      setItems(list.items);
      setTotal(list.total);
      setStats(stat);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [page, size, statusFilter, severityFilter, keyword]);

  useEffect(() => {
    load();
  }, [load]);

  /** 状态流转：只允许后端状态机认可的下一步 */
  const handleTransition = (vuln: Vulnerability, status: string) => {
    updateVuln(vuln.id, { status })
      .then(() => {
        message.success(`漏洞状态已更新为「${VULN_STATUS_LABELS[status]}」`);
        load();
      })
      .catch(() => undefined);
  };

  /** 新建漏洞 */
  const handleCreate = async () => {
    const values = await form.validateFields();
    createVuln(values)
      .then(() => {
        message.success('漏洞已登记');
        setCreateOpen(false);
        form.resetFields();
        load();
      })
      .catch(() => undefined);
  };

  /** 表格列 */
  const columns: ColumnsType<Vulnerability> = useMemo(
    () => [
      {
        title: '漏洞',
        dataIndex: 'title',
        key: 'title',
        ellipsis: true,
        render: (value: string, record) => (
          <Space size={6}>
            <Typography.Text>{value}</Typography.Text>
            {record.cve_id ? <Tag color="blue">{record.cve_id}</Tag> : null}
          </Space>
        ),
      },
      {
        title: '影响资产',
        dataIndex: 'hostname',
        key: 'hostname',
        width: 150,
        render: (value?: string | null) => value || '-',
      },
      {
        title: '严重性',
        dataIndex: 'severity',
        key: 'severity',
        width: 90,
        render: (value: Severity) => <SeverityTag severity={value} />,
      },
      {
        title: 'CVSS',
        dataIndex: 'cvss',
        key: 'cvss',
        width: 80,
        align: 'right',
        sorter: (a, b) => a.cvss - b.cvss,
        render: (value: number) => (value > 0 ? value.toFixed(1) : '-'),
      },
      {
        title: '状态',
        dataIndex: 'status',
        key: 'status',
        width: 110,
        render: (value: string) => (
          <Tag color={VULN_STATUS_COLORS[value]}>{VULN_STATUS_LABELS[value] ?? value}</Tag>
        ),
      },
      {
        title: '发现时间',
        dataIndex: 'discovered_at',
        key: 'discovered_at',
        width: 170,
        render: (value: string) => formatTime(value),
      },
      {
        title: '操作',
        key: 'actions',
        width: 150,
        fixed: 'right',
        render: (_value, record) => {
          if (readOnly) {
            return <Typography.Text type="secondary">只读</Typography.Text>;
          }
          const next = VULN_NEXT_STATUSES[record.status] ?? [];
          return (
            <Space size={4}>
              {next.length > 0 ? (
                <Dropdown
                  menu={{
                    items: next.map((status) => ({
                      key: status,
                      label: `转为${VULN_STATUS_LABELS[status] ?? status}`,
                    })),
                    onClick: ({ key }) => handleTransition(record, key),
                  }}
                >
                  <Button size="small">流转</Button>
                </Dropdown>
              ) : (
                <Tooltip title="该状态已是终态">
                  <Tag>已完成</Tag>
                </Tooltip>
              )}
              {isAdmin ? (
                <Popconfirm
                  title="删除这条漏洞记录？"
                  okText="删除"
                  okButtonProps={{ danger: true }}
                  cancelText="取消"
                  onConfirm={() => {
                    deleteVuln(record.id)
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
              ) : null}
            </Space>
          );
        },
      },
    ],
    // handleTransition 依赖 load，items 刷新即可
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [readOnly, isAdmin],
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">漏洞管理</h2>
          <div className="page-subtitle">
            共 {formatNumber(stats?.total ?? 0)} 个漏洞
            {stats && stats.overdue > 0
              ? `，其中 ${stats.overdue} 个高危漏洞超过 ${stats.overdue_days} 天未修复`
              : ''}
            ；覆盖发现、评估、修复到复核的完整生命周期
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
              登记漏洞
            </Button>
          ) : null}
        </div>
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        {(['critical', 'high', 'medium', 'low'] as Severity[]).map((severity) => (
          <Col xs={24} sm={12} lg={6} key={severity}>
            <Card className="stat-card" size="small">
              <Statistic
                title={`${severity === 'critical' ? '严重' : severity === 'high' ? '高危' : severity === 'medium' ? '中危' : '低危'}漏洞`}
                value={stats?.by_severity?.[severity] ?? 0}
                valueStyle={
                  severity === 'critical'
                    ? { color: '#ff4d4f' }
                    : severity === 'high'
                      ? { color: '#fa8c16' }
                      : undefined
                }
              />
            </Card>
          </Col>
        ))}
      </Row>

      {stats && stats.overdue > 0 ? (
        <Card size="small" style={{ marginBottom: 16 }}>
          <Typography.Text type="danger">
            有 {stats.overdue} 个高危及以上漏洞超过 {stats.overdue_days} 天仍未修复，建议优先处置
          </Typography.Text>
        </Card>
      ) : null}

      <Card>
        <Space wrap style={{ marginBottom: 12 }}>
          <Input.Search
            allowClear
            placeholder="漏洞标题 / CVE / 主机名"
            style={{ width: 260 }}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            onSearch={() => setPage(1)}
          />
          <Select
            allowClear
            placeholder="全部状态"
            style={{ width: 130 }}
            options={VULN_STATUS_OPTIONS}
            value={statusFilter}
            onChange={(value) => {
              setStatusFilter(value);
              setPage(1);
            }}
          />
          <Select
            allowClear
            placeholder="全部等级"
            style={{ width: 120 }}
            options={[
              { value: 'critical', label: '严重' },
              { value: 'high', label: '高危' },
              { value: 'medium', label: '中危' },
              { value: 'low', label: '低危' },
            ]}
            value={severityFilter}
            onChange={(value) => {
              setSeverityFilter(value);
              setPage(1);
            }}
          />
        </Space>

        <Table<Vulnerability>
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
            showTotal: (value) => `共 ${formatNumber(value)} 个`,
            onChange: (nextPage, nextSize) => {
              setPage(nextPage);
              setSize(nextSize);
            },
          }}
        />
      </Card>

      <Modal
        open={createOpen}
        title="登记漏洞"
        okText="登记"
        cancelText="取消"
        onOk={handleCreate}
        onCancel={() => setCreateOpen(false)}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Form.Item name="title" label="漏洞标题" rules={[{ required: true, message: '请填写标题' }]}>
            <Input placeholder="如 OpenSSL 远程代码执行" maxLength={255} />
          </Form.Item>
          <Form.Item name="hostname" label="影响资产" extra="填写资产库中的主机名，便于关联风险">
            <Input placeholder="如 web-01" maxLength={255} />
          </Form.Item>
          <Form.Item name="cve_id" label="CVE 编号">
            <Input placeholder="如 CVE-2024-12345" maxLength={64} />
          </Form.Item>
          <Form.Item name="cvss" label="CVSS 分值" extra="留空或填 7.5 会自动推断严重性">
            <InputNumber min={0} max={10} step={0.1} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="severity" label="严重性（留空按 CVSS 推断）">
            <Select
              allowClear
              options={[
                { value: 'critical', label: '严重' },
                { value: 'high', label: '高危' },
                { value: 'medium', label: '中危' },
                { value: 'low', label: '低危' },
              ]}
            />
          </Form.Item>
          <Form.Item name="solution" label="修复建议">
            <Input.TextArea rows={2} maxLength={2000} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}