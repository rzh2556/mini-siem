/**
 * Agent 管理：展示当前注册的 Agent（在线/离线）、主机、IP、版本、平台、权限、能力、
 * 防火墙实现、最后心跳以及心跳上报的资产（IP/MAC/OS/内核/运行时长/监听端口）。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Input,
  Row,
  Select,
  Space,
  Statistic,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { CloudServerOutlined, ReloadOutlined } from '@ant-design/icons';
import { fetchAgents } from '../api/endpoints';
import type { AgentInfo } from '../api/types';
import { formatTime } from '../utils/format';

const STATUS_OPTIONS = [
  { value: 'all', label: '全部 Agent' },
  { value: 'online', label: '仅在线' },
  { value: 'offline', label: '仅离线' },
];

const CAP_LABELS: Record<string, string> = {
  fetch_logs: '日志采集',
  firewall_ban: '防火墙封禁',
  firewall_unban: '防火墙解封',
  local_cache: '断网缓存',
  asset_report: '资产上报',
  remote_config: '远程配置',
  self_upgrade: '自升级',
};

function formatUptime(seconds?: number): string {
  if (!seconds || seconds <= 0) return '-';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days} 天 ${hours} 小时`;
  if (hours > 0) return `${hours} 小时 ${mins} 分`;
  return `${mins} 分钟`;
}

/** 渲染 Agent 管理页面。 */
export default function AgentManagement() {
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [statusFilter, setStatusFilter] = useState('all');
  const [keyword, setKeyword] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAgents();
      setAgents(data.items);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 15000);
    return () => window.clearInterval(timer);
  }, [load]);

  const total = agents.length;
  const onlineCount = agents.filter((a) => a.online).length;
  const firewallReady = agents.filter((a) => a.online && a.firewalls?.length && a.privileged).length;

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return agents.filter((a) => {
      if (statusFilter === 'online' && !a.online) return false;
      if (statusFilter === 'offline' && a.online) return false;
      if (!kw) return true;
      return [a.hostname, a.agent_id, a.ip, a.platform, a.assets?.os]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(kw));
    });
  }, [agents, statusFilter, keyword]);

  const columns: ColumnsType<AgentInfo> = [
    {
      title: '状态',
      dataIndex: 'online',
      width: 80,
      render: (value: boolean) => (
        <Tag color={value ? 'green' : 'default'}>{value ? '在线' : '离线'}</Tag>
      ),
    },
    {
      title: '主机名',
      dataIndex: 'hostname',
      width: 240,
      render: (value: string, record) => (
        <Space direction="vertical" size={0}>
          <Typography.Text strong>{value}</Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }} copyable={{ text: record.agent_id }}>
            {record.agent_id}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '来源 IP',
      dataIndex: 'ip',
      width: 130,
      render: (value?: string) => (value ? <Typography.Text copyable>{value}</Typography.Text> : '-'),
    },
    {
      title: '版本',
      dataIndex: 'version',
      width: 80,
      render: (value: string) => value || '-',
    },
    {
      title: '平台 / 系统',
      dataIndex: 'platform',
      ellipsis: true,
      render: (value: string, record) => (
        <Tooltip title={record.assets?.os || value}>
          <span>{record.assets?.os || value || '-'}</span>
        </Tooltip>
      ),
    },
    {
      title: '权限',
      dataIndex: 'privileged',
      width: 90,
      render: (value: boolean) =>
        value ? <Tag color="green">root/管理员</Tag> : <Tag color="orange">无权限</Tag>,
    },
    {
      title: '防火墙',
      dataIndex: 'firewalls',
      width: 220,
      render: (value: string[], record) => (
        <Space size={4} wrap>
          {value && value.length
            ? value.map((v) => <Tag key={v}>{v}</Tag>)
            : <Tag>未探测到</Tag>}
          {record.host_provider && record.host_provider !== 'auto' ? (
            <Tag color="blue">使用：{record.host_provider}</Tag>
          ) : null}
        </Space>
      ),
    },
    {
      title: '端口数',
      key: 'ports',
      width: 80,
      align: 'right',
      render: (_: unknown, record) => record.assets?.ports?.length ?? 0,
    },
    {
      title: '最后心跳',
      dataIndex: 'last_seen',
      width: 170,
      render: (value: string) => (value ? formatTime(value) : '-'),
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">
            <CloudServerOutlined style={{ marginRight: 8 }} />
            Agent 管理
          </h2>
          <div className="page-subtitle">
            当前已注册的 Agent 及其在线状态、主机信息、权限、防火墙能力与资产端口（每 15 秒自动刷新；90 秒内有心跳视为在线）
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>
            刷新
          </Button>
        </div>
      </div>

      <Alert
        type={onlineCount === 0 ? 'warning' : 'info'}
        showIcon
        style={{ marginBottom: 16 }}
        message={
          onlineCount === 0
            ? '当前没有在线 Agent：请确认目标主机已安装并运行 Agent，且能访问服务端地址。'
            : `当前在线 Agent ${onlineCount} 台（共注册 ${total} 台）。`
        }
      />

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic title="注册总数" value={total} />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic title="当前在线" value={onlineCount} valueStyle={{ color: '#3f8600' }} />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic
              title="离线"
              value={total - onlineCount}
              valueStyle={{ color: total - onlineCount ? '#cf1322' : undefined }}
            />
          </Card>
        </Col>
        <Col xs={12} md={6}>
          <Card size="small">
            <Statistic title="可执行防火墙" value={firewallReady} />
          </Card>
        </Col>
      </Row>

      <Card>
        <Space wrap style={{ marginBottom: 12 }}>
          <Input.Search
            allowClear
            placeholder="搜索主机名 / Agent ID / IP / 平台 / 系统"
            style={{ width: 320 }}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
          />
          <Select
            style={{ width: 140 }}
            value={statusFilter}
            options={STATUS_OPTIONS}
            onChange={setStatusFilter}
          />
          <Typography.Text type="secondary">
            显示 {filtered.length} / {total} 台
          </Typography.Text>
        </Space>
        <Table<AgentInfo>
          rowKey="agent_id"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={filtered}
          scroll={{ x: 1400 }}
          pagination={{ pageSize: 20, showSizeChanger: true, showTotal: (n) => `共 ${n} 台` }}
          expandable={{
            expandedRowRender: (record) => {
              const assets = record.assets || {};
              const ips = assets.ips || [];
              const ports = assets.ports || [];
              return (
                <div>
                  <Row gutter={[16, 8]}>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">资产主机名：</Typography.Text>
                      {assets.hostname || record.hostname}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">资产 IP：</Typography.Text>
                      {ips.length ? ips.join('、') : '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">MAC：</Typography.Text>
                      {assets.mac || '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">OS：</Typography.Text>
                      {assets.os || '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">内核 / 架构：</Typography.Text>
                      {[assets.kernel, assets.machine].filter(Boolean).join(' / ') || '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">运行时长：</Typography.Text>
                      {formatUptime(assets.uptime_seconds)}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">首次注册：</Typography.Text>
                      {record.registered_at ? formatTime(record.registered_at) : '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">资产采集时间：</Typography.Text>
                      {assets.collected_at ? formatTime(assets.collected_at) : '-'}
                    </Col>
                    <Col xs={24} md={8}>
                      <Typography.Text type="secondary">远程配置版本：</Typography.Text>
                      {record.config_version ?? 0}
                    </Col>
                    <Col xs={24}>
                      <Typography.Text type="secondary">监听端口（{ports.length}）：</Typography.Text>
                      {ports.length
                        ? ports.map((p) => <Tag key={p}>{p}</Tag>)
                        : <Typography.Text type="secondary">暂无端口数据</Typography.Text>}
                    </Col>
                    <Col xs={24}>
                      <Typography.Text type="secondary">能力：</Typography.Text>
                      {record.capabilities?.length
                        ? record.capabilities.map((c) => (
                            <Tag key={c}>{CAP_LABELS[c] || c}</Tag>
                          ))
                        : <Typography.Text type="secondary">未上报</Typography.Text>}
                    </Col>
                  </Row>
                </div>
              );
            },
          }}
          locale={{ emptyText: '没有符合条件的 Agent' }}
        />
      </Card>
    </div>
  );
}
