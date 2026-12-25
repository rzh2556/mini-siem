/**
 * 主机防火墙（负责人 / 只读账号视角）：只看我负责主机的 Agent 与封禁记录。
 *
 * - 管理员：看到全部主机（接口返回全部）；
 * - 负责人（operator）：可对本人的负责主机下发封禁/解封（实际由该主机 Agent 执行）；
 * - 只读观察者（viewer）：仅查看，不显示操作按钮。
 * 策略配置（开关/等级/时长/实现）在「系统设置 → 防火墙封禁」由管理员维护。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Input,
  Popconfirm,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ReloadOutlined, SafetyCertificateOutlined, ThunderboltOutlined } from '@ant-design/icons';
import {
  fetchMyFirewall,
  myFirewallBan,
  myFirewallUnban,
  setMyFirewallProvider,
  type MyFirewallStatus,
} from '../api/endpoints';
import type { FirewallBanRow } from '../api/types';
import { usePermissions } from '../components/RequireAuth';

const BAN_SECONDS_PRESETS = [
  { value: 600, label: '10 分钟' },
  { value: 1800, label: '30 分钟' },
  { value: 3600, label: '1 小时' },
  { value: 21600, label: '6 小时' },
  { value: 86400, label: '1 天' },
  { value: 604800, label: '7 天' },
];

/** 渲染主机防火墙页面。 */
export default function HostFirewall() {
  const { readOnly, canOperate } = usePermissions();
  const [status, setStatus] = useState<MyFirewallStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [manualHost, setManualHost] = useState<string | undefined>();
  const [manualIp, setManualIp] = useState('');
  const [manualSeconds, setManualSeconds] = useState<number>(3600);
  const [manualReason, setManualReason] = useState('手动封禁');
  const [banning, setBanning] = useState(false);
  const [unbanning, setUnbanning] = useState<string | null>(null);
  const [savingProvider, setSavingProvider] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchMyFirewall();
      setStatus(data);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const agents = status?.agents ?? [];
  const readyAgents = agents.filter((item) => item.online && item.firewalls?.length);
  const hostOptions = readyAgents.map((item) => ({
    value: item.hostname,
    label: `${item.hostname}（${item.firewalls.join('/')}${item.privileged ? '' : '，无权限'}）`,
  }));
  const selectedAgent = manualHost ? agents.find((item) => item.hostname === manualHost) : undefined;
  /** 该主机负责人自己保存的选择（auto 表示未单独指定） */
  const selectedHostProvider = selectedAgent?.host_provider || 'auto';
  /** 实际下发给该主机 Agent 的实现：负责人选择 → 管理员全局默认 */
  const selectedEffectiveProvider = selectedHostProvider !== 'auto'
    ? selectedHostProvider
    : String(status?.config?.provider || 'auto');

  const handleBan = async () => {
    if (!manualHost) {
      message.warning('请先选择执行封禁的主机（你负责的、在线的 Agent 主机）');
      return;
    }
    const ip = manualIp.trim();
    if (!ip) {
      message.warning('请填写要封禁的 IP');
      return;
    }
    setBanning(true);
    try {
      const result = await myFirewallBan({
        ip,
        hostname: manualHost,
        seconds: manualSeconds,
        reason: manualReason.trim() || '手动封禁',
      });
      message.success(result.message);
      setManualIp('');
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setBanning(false);
    }
  };

  const handleUnban = async (record: FirewallBanRow) => {
    if (!record.hostname) {
      message.warning('该封禁记录没有归属主机（旧版本遗留），无法下发解封');
      return;
    }
    setUnbanning(record.ip);
    try {
      const result = await myFirewallUnban(record.ip, record.hostname);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setUnbanning(null);
    }
  };

  /** 负责人为指定主机选择防火墙实现 */
  const handleProviderChange = async (hostname: string, provider: string) => {
    setSavingProvider(hostname);
    try {
      const result = await setMyFirewallProvider(hostname, provider);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSavingProvider(null);
    }
  };

  const providerLabel = (value: string) =>
    value === 'auto' ? '自动（Agent 自选）' : value;

  const agentColumns: ColumnsType<MyFirewallStatus['agents'][number]> = [
    {
      title: '主机',
      dataIndex: 'hostname',
      render: (value: string) => <Typography.Text strong>{value}</Typography.Text>,
    },
    {
      title: '在线',
      dataIndex: 'online',
      width: 80,
      render: (value: boolean) => <Tag color={value ? 'green' : 'default'}>{value ? '在线' : '离线'}</Tag>,
    },
    {
      title: '可用防火墙',
      dataIndex: 'firewalls',
      render: (value: string[]) =>
        value && value.length ? value.map((v) => <Tag key={v}>{v}</Tag>) : <Tag>未探测到</Tag>,
    },
    {
      title: '使用的防火墙实现',
      key: 'host_provider',
      width: 230,
      render: (_: unknown, record) => {
        const current = record.host_provider || 'auto';
        const options = [
          { value: 'auto', label: '自动（Agent 自选第一个可用）' },
          ...(record.firewalls || []).map((v) => ({ value: v, label: v })),
        ];
        if (!canOperate || readOnly) {
          return <Tag color="blue">{providerLabel(current)}</Tag>;
        }
        return (
          <Select
            size="small"
            style={{ width: 200 }}
            value={current}
            options={options}
            loading={savingProvider === record.hostname}
            onChange={(value) => handleProviderChange(record.hostname, value)}
          />
        );
      },
    },
    {
      title: '权限',
      dataIndex: 'privileged',
      width: 90,
      render: (value: boolean) =>
        value ? <Tag color="green">root/管理员</Tag> : <Tag color="orange">无权限</Tag>,
    },
  ];

  const banColumns: ColumnsType<FirewallBanRow> = [
    {
      title: '主机',
      dataIndex: 'hostname',
      width: 140,
      render: (v?: string) => v || <Tag>旧本机</Tag>,
    },
    {
      title: 'IP',
      dataIndex: 'ip',
      width: 150,
      render: (value: string) => <Typography.Text copyable>{value}</Typography.Text>,
    },
    {
      title: '原因',
      dataIndex: 'reason',
      ellipsis: true,
    },
    {
      title: '到期',
      dataIndex: 'expires_at_text',
      width: 170,
      render: (value: string | undefined, record) =>
        record.dry_run ? <Tag>演练</Tag> : <span>{value || '永久'}</span>,
    },
    ...(canOperate
      ? [
          {
            title: '操作',
            key: 'action',
            width: 90,
            render: (_: unknown, record: FirewallBanRow) => (
              <Popconfirm
                title={`确认解封 ${record.ip}${record.hostname ? `（主机 ${record.hostname}）` : ''}？`}
                onConfirm={() => handleUnban(record)}
                okText="解封"
                cancelText="取消"
                disabled={!record.hostname || readOnly}
              >
                <Button
                  type="link"
                  size="small"
                  danger
                  disabled={!record.hostname || readOnly}
                  loading={unbanning === record.ip}
                >
                  解封
                </Button>
              </Popconfirm>
            ),
          },
        ]
      : []),
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">主机防火墙</h2>
          <div className="page-subtitle">
            查看我负责主机上的防火墙 Agent 与封禁记录；封禁/解封由该主机上的 Agent 在本机执行
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>
            刷新
          </Button>
        </div>
      </div>

      {readOnly ? (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="只读账号：只能查看，不能封禁或解封"
        />
      ) : null}

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} md={8}>
          <Card size="small">
            <Typography.Text type="secondary">管理员全局默认实现（未单独设置的主机使用）</Typography.Text>
            <div style={{ marginTop: 4 }}>
              <Tag color="blue">{providerLabel(String(status?.config?.provider || 'auto'))}</Tag>
              {status?.enabled ? (
                <Tag color={status.dry_run ? 'gold' : 'red'}>{status.dry_run ? '演练中' : '自动封禁已启用'}</Tag>
              ) : (
                <Tag>自动封禁关闭</Tag>
              )}
            </div>
            <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 8, marginBottom: 0 }}>
              你可以在下方 Agent 表格里为每台自己负责的主机单独选择防火墙实现。
            </Typography.Paragraph>
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card size="small">
            <Typography.Text type="secondary">我负责的主机</Typography.Text>
            <div style={{ marginTop: 4 }}>
              {status?.managed_hosts === null
                ? <Typography.Text>管理员：全部主机</Typography.Text>
                : status?.managed_hosts?.length
                  ? status.managed_hosts.map((h) => <Tag key={h}>{h}</Tag>)
                  : <Typography.Text type="secondary">未分配负责主机</Typography.Text>}
            </div>
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card size="small">
            <Typography.Text type="secondary">生效封禁</Typography.Text>
            <div style={{ marginTop: 4 }}>
              <Typography.Text strong>{status?.bans?.length ?? 0}</Typography.Text> 条
            </div>
          </Card>
        </Col>
      </Row>

      <Card
        type="inner"
        title={`我负责主机的 Agent（${agents.length}）`}
        size="small"
        style={{ marginBottom: 16 }}
      >
        <Table
          rowKey="agent_id"
          size="small"
          loading={loading && !status}
          columns={agentColumns}
          dataSource={agents}
          pagination={false}
          locale={{ emptyText: <Empty description="没有我负责主机的 Agent（或未分配负责主机）" /> }}
          scroll={{ x: 700 }}
        />
      </Card>

      {canOperate && !readOnly ? (
        <Card
          type="inner"
          title={`手动封禁（仅限我负责的主机；当前生效防火墙实现：${
            manualHost ? providerLabel(selectedEffectiveProvider) : '请先选择主机'
          }）`}
          size="small"
          style={{ marginBottom: 16 }}
        >
          <Space wrap>
            <Select
              placeholder="选择我负责的主机（在线 Agent）"
              value={manualHost}
              onChange={setManualHost}
              options={hostOptions}
              style={{ width: 300 }}
              showSearch
              optionFilterProp="label"
              notFoundContent="没有我负责的在线 Agent"
            />
            {manualHost ? (
              <Select
                size="small"
                style={{ width: 160 }}
                value={selectedHostProvider}
                options={[
                  { value: 'auto', label: '自动（Agent 自选）' },
                  ...(selectedAgent?.firewalls || []).map((v) => ({ value: v, label: v })),
                ]}
                loading={savingProvider === manualHost}
                onChange={(value) => handleProviderChange(manualHost, value)}
              />
            ) : null}
            <Input
              placeholder="要封禁的 IP，例如 45.33.32.156"
              value={manualIp}
              onChange={(event) => setManualIp(event.target.value)}
              style={{ width: 220 }}
              allowClear
            />
            <Select
              value={manualSeconds}
              onChange={setManualSeconds}
              options={BAN_SECONDS_PRESETS}
              style={{ width: 120 }}
            />
            <Input
              placeholder="封禁原因"
              value={manualReason}
              onChange={(event) => setManualReason(event.target.value)}
              style={{ width: 180 }}
              allowClear
            />
            <Button
              type="primary"
              danger
              icon={<ThunderboltOutlined />}
              loading={banning}
              disabled={!hostOptions.length}
              onClick={handleBan}
            >
              下发封禁
            </Button>
          </Space>
        </Card>
      ) : null}

      <Card
        type="inner"
        title={
          <Space>
            <SafetyCertificateOutlined />
            我负责主机的生效封禁（{status?.bans?.length ?? 0}）
          </Space>
        }
        size="small"
        style={{ marginBottom: 16 }}
      >
        <Table<FirewallBanRow>
          rowKey={(record) => `${record.id ?? ''}-${record.hostname ?? ''}-${record.ip}`}
          size="small"
          loading={loading && !status}
          columns={banColumns}
          dataSource={status?.bans ?? []}
          pagination={false}
          locale={{ emptyText: <Empty description="暂无生效中的封禁" /> }}
          scroll={{ x: 800 }}
        />
      </Card>
    </div>
  );
}
