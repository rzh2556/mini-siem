/**
 * 操作审计：记录平台上的写操作，满足合规追溯需求。
 *
 * 审计由后端中间件统一采集（业务代码无需埋点），这里只做查询与展示。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Input,
  InputNumber,
  Popconfirm,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, ReloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { fetchAuditLogs, purgeAuditLogs } from '../api/endpoints';
import type { AuditLog } from '../api/types';
import { formatNumber, formatTime } from '../utils/format';

/** 可筛选的业务域 */
const DOMAIN_OPTIONS = [
  '会话', '采集', '日志', '告警', '规则', '资产', '工单', '漏洞',
  '情报', '合规', '报表', '知识库', '通知', '溯源', '关联', '系统设置', '其他',
].map((value) => ({ value, label: value }));

/** HTTP 方法对应颜色 */
const METHOD_COLORS: Record<string, string> = {
  POST: 'blue',
  PUT: 'orange',
  PATCH: 'gold',
  DELETE: 'red',
};

/** 渲染操作审计卡片。 */
export default function AuditLogCard() {
  const [items, setItems] = useState<AuditLog[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(50);
  const [days, setDays] = useState(7);
  const [domain, setDomain] = useState<string | undefined>();
  const [method, setMethod] = useState<string | undefined>();
  const [keyword, setKeyword] = useState('');
  const [purgeDays, setPurgeDays] = useState(180);

  /** 加载审计记录 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAuditLogs({
        page,
        size,
        days,
        domain,
        method,
        keyword: keyword || undefined,
      });
      setItems(data.items);
      setTotal(data.total);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [page, size, days, domain, method, keyword]);

  useEffect(() => {
    load();
  }, [load]);

  /** 表格列 */
  const columns: ColumnsType<AuditLog> = [
    {
      title: '时间',
      dataIndex: 'ts',
      key: 'ts',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '操作人',
      dataIndex: 'username',
      key: 'username',
      width: 110,
      render: (value?: string | null) => value || <Typography.Text type="secondary">匿名</Typography.Text>,
    },
    {
      title: '动作',
      dataIndex: 'action',
      key: 'action',
      width: 170,
      render: (value: string, record) => (
        <Space size={4}>
          <Tag color={METHOD_COLORS[record.method] ?? 'default'}>{record.method}</Tag>
          <span>{value}</span>
        </Space>
      ),
    },
    {
      title: '结果',
      dataIndex: 'status',
      key: 'status',
      width: 80,
      align: 'right',
      render: (value: number) => (
        <Tag color={value < 400 ? 'green' : value < 500 ? 'orange' : 'red'}>{value}</Tag>
      ),
    },
    {
      title: '业务域',
      dataIndex: 'domain',
      key: 'domain',
      width: 100,
      render: (value?: string | null) => value || '-',
    },
    {
      title: '接口路径',
      dataIndex: 'path',
      key: 'path',
      width: 240,
      ellipsis: true,
      render: (value: string) => <Typography.Text copyable>{value}</Typography.Text>,
    },
    {
      title: '请求详情',
      dataIndex: 'detail',
      key: 'detail',
      ellipsis: true,
      render: (value?: string | null) =>
        value ? (
          <Tooltip title={<pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{value}</pre>}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }} ellipsis>
              {value}
            </Typography.Text>
          </Tooltip>
        ) : (
          '-'
        ),
    },
    {
      title: '来源 IP',
      dataIndex: 'ip',
      key: 'ip',
      width: 130,
      render: (value?: string | null) => value || '-',
    },
  ];

  return (
    <Card
      title="操作审计"
      extra={
        <Button icon={<ReloadOutlined />} onClick={load}>
          刷新
        </Button>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message="自动记录所有写操作（新增 / 修改 / 删除），密码与令牌已脱敏"
        description="Agent 采集接口为高频机机调用，不计入审计；审计记录默认保留 180 天，超期由后台任务自动清理。"
      />

      <Space wrap style={{ marginBottom: 12 }}>
        <Input.Search
          allowClear
          placeholder="路径 / 详情 / 动作"
          style={{ width: 240 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
          onSearch={() => setPage(1)}
        />
        <Select
          allowClear
          placeholder="全部业务域"
          style={{ width: 140 }}
          options={DOMAIN_OPTIONS}
          value={domain}
          onChange={(value) => {
            setDomain(value);
            setPage(1);
          }}
        />
        <Select
          allowClear
          placeholder="全部方法"
          style={{ width: 110 }}
          options={['POST', 'PUT', 'PATCH', 'DELETE'].map((value) => ({ value, label: value }))}
          value={method}
          onChange={(value) => {
            setMethod(value);
            setPage(1);
          }}
        />
        <Select
          style={{ width: 130 }}
          value={days}
          options={[
            { value: 1, label: '最近 1 天' },
            { value: 7, label: '最近 7 天' },
            { value: 30, label: '最近 30 天' },
            { value: 365, label: '最近 1 年' },
          ]}
          onChange={(value) => {
            setDays(value);
            setPage(1);
          }}
        />
        <Space size={4}>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            清理保留
          </Typography.Text>
          <InputNumber min={0} max={3650} style={{ width: 80 }} value={purgeDays} onChange={(v) => setPurgeDays(Number(v ?? 0))} />
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            天
          </Typography.Text>
          <Popconfirm
            title={`清理 ${purgeDays} 天前的审计记录？`}
            description="该操作不可撤销，清理动作本身也会被记录。"
            okText="清理"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => {
              purgeAuditLogs(purgeDays)
                .then((result) => {
                  message.success(`已清理 ${result.deleted} 条审计记录`);
                  load();
                })
                .catch(() => undefined);
            }}
          >
            <Button size="small" danger icon={<DeleteOutlined />}>
              清理
            </Button>
          </Popconfirm>
        </Space>
      </Space>

      <Table<AuditLog>
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={items}
        scroll={{ x: 1300 }}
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
  );
}