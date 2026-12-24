/**
 * 防火墙联动设置卡片（C/S 拆分后）。
 *
 * 服务端不再执行任何本机防火墙命令：被封禁 IP 的真正执行者是**目标主机上的 Agent**（在
 * 被监控主机本机运行 nftables / iptables / firewalld / ufw / Windows 防火墙）。
 * 因此这里展示：
 * - 已注册 Agent（在线状态、版本、本机可用防火墙、是否具备 root/管理员权限）；
 * - 自动封禁策略（触发等级、时长、规则范围、上限、忽略 IP）；
 * - 手动封禁：必须先选择执行封禁的主机（该主机需有在线 Agent）；
 * - 生效中的封禁记录（按主机归属，解包也要指定主机）。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ApiOutlined, SafetyCertificateOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { SEVERITY_OPTIONS } from '../api/constants';
import {
  banIp,
  fetchAgentCommands,
  fetchFirewall,
  fetchRules,
  saveFirewall,
  unbanIp,
} from '../api/endpoints';
import type {
  AgentCommandInfo,
  AgentInfo,
  FirewallBanRow,
  FirewallConfig,
  FirewallResponse,
  Rule,
  Severity,
} from '../api/types';

const BAN_SECONDS_PRESETS = [
  { value: 600, label: '10 分钟' },
  { value: 1800, label: '30 分钟' },
  { value: 3600, label: '1 小时' },
  { value: 21600, label: '6 小时' },
  { value: 86400, label: '1 天' },
  { value: 604800, label: '7 天' },
];

interface FirewallFormValues {
  enabled: boolean;
  dry_run: boolean;
  /** 防火墙实现：auto 由 Agent 自选；也可指定 nftables/iptables/firewalld/ufw/windows */
  provider: string;
  min_severity: Severity;
  ban_seconds: number;
  max_active_bans: number;
  max_bans_per_hour: number;
  trigger_rules: string[];
  ignore_ips: string;
}

const PROVIDER_OPTIONS = [
  { value: 'auto', label: '自动（由各主机 Agent 自选第一个可用实现）' },
  { value: 'nftables', label: 'nftables' },
  { value: 'iptables', label: 'iptables' },
  { value: 'firewalld', label: 'firewalld' },
  { value: 'ufw', label: 'ufw' },
  { value: 'windows', label: 'Windows 防火墙（netsh）' },
];

/** 渲染防火墙联动设置卡片。 */
export default function FirewallSettingsCard() {
  const [form] = Form.useForm<FirewallFormValues>();
  const [status, setStatus] = useState<FirewallResponse | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [commands, setCommands] = useState<AgentCommandInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [manualHost, setManualHost] = useState<string | undefined>();
  const [manualIp, setManualIp] = useState('');
  const [manualSeconds, setManualSeconds] = useState<number>(3600);
  const [manualReason, setManualReason] = useState('手动封禁');
  const [banning, setBanning] = useState(false);
  const [unbanning, setUnbanning] = useState<string | null>(null);

  const enabled = Form.useWatch('enabled', form) ?? false;
  const dryRun = Form.useWatch('dry_run', form) ?? true;

  /** 拉取防火墙状态（Agent 列表、封禁记录）与指令记录 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchFirewall();
      setStatus(data);
      const config: FirewallConfig = data.config;
      form.setFieldsValue({
        enabled: config.enabled,
        dry_run: config.dry_run,
        provider: config.provider || 'auto',
        min_severity: config.min_severity,
        ban_seconds: config.ban_seconds,
        max_active_bans: config.max_active_bans,
        max_bans_per_hour: config.max_bans_per_hour,
        trigger_rules: config.trigger_rules,
        ignore_ips: config.ignore_ips,
      });
      const cmds = await fetchAgentCommands(undefined, 20);
      setCommands(cmds.items);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    load();
  }, [load]);

  /** 规则下拉数据：只列启用的规则 */
  useEffect(() => {
    let cancelled = false;
    fetchRules()
      .then((data) => {
        if (!cancelled) {
          setRules(data.items.filter((item) => item.enabled));
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  /** 保存封禁策略 */
  const handleSave = async () => {
    let values: FirewallFormValues;
    try {
      values = await form.validateFields();
    } catch {
      message.warning('请检查表单中标记为红字的必填项');
      return;
    }
    setSaving(true);
    try {
      const result = await saveFirewall({
        enabled: values.enabled,
        dry_run: values.dry_run,
        provider: values.provider || 'auto',
        min_severity: values.min_severity,
        ban_seconds: values.ban_seconds,
        max_active_bans: values.max_active_bans,
        max_bans_per_hour: values.max_bans_per_hour,
        trigger_rules: values.trigger_rules ?? [],
        ignore_ips: values.ignore_ips ?? '',
      });
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  /** 手动封禁：必须指定执行主机（该主机需有在线 Agent） */
  const handleBan = async () => {
    const ip = manualIp.trim();
    if (!manualHost) {
      message.warning('请先选择执行封禁的主机（Agent 所在主机）');
      return;
    }
    if (!ip) {
      message.warning('请填写要封禁的 IP');
      return;
    }
    setBanning(true);
    try {
      const result = await banIp({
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

  /** 解封：按主机维度下发解封指令 */
  const handleUnban = async (record: FirewallBanRow) => {
    if (!record.hostname) {
      message.warning('该封禁记录没有归属主机（旧版本遗留），无法下发解封');
      return;
    }
    setUnbanning(record.ip);
    try {
      const result = await unbanIp(record.ip, record.hostname);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setUnbanning(null);
    }
  };

  const agents: AgentInfo[] = status?.agents ?? [];
  const activeBans = status?.bans ?? [];
  const readyAgents = agents.filter((item) => item.online && item.firewalls?.length);
  const hostOptions = readyAgents.map((item) => ({
    value: item.hostname,
    label: `${item.hostname}（${item.firewalls.join('/')}${item.privileged ? '' : '，无权限'}）`,
  }));

  const agentColumns: ColumnsType<AgentInfo> = [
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
      title: '权限',
      dataIndex: 'privileged',
      width: 90,
      render: (value: boolean) =>
        value ? <Tag color="green">root/管理员</Tag> : <Tag color="orange">无权限</Tag>,
    },
    { title: '版本', dataIndex: 'version', width: 90, render: (v: string) => v || '-' },
    {
      title: '最后心跳',
      dataIndex: 'last_seen',
      width: 180,
      render: (v: string) => (v ? v.replace('T', ' ').slice(0, 19) : '-'),
    },
  ];

  const columns: ColumnsType<FirewallBanRow> = [
    {
      title: '主机',
      dataIndex: 'hostname',
      width: 130,
      render: (value?: string) => value || <Tag>旧本机</Tag>,
    },
    {
      title: 'IP',
      dataIndex: 'ip',
      width: 140,
      render: (value: string) => <Typography.Text copyable>{value}</Typography.Text>,
    },
    {
      title: '来源',
      dataIndex: 'operator',
      width: 90,
      render: (value?: string) =>
        value === 'auto' ? <Tag color="volcano">自动</Tag> : <Tag color="blue">手动</Tag>,
    },
    { title: '原因', dataIndex: 'reason', ellipsis: true },
    {
      title: '到期',
      dataIndex: 'expires_at_text',
      width: 170,
      render: (value: string | undefined, record) =>
        record.dry_run ? <Tag>演练</Tag> : <span>{value || '永久'}</span>,
    },
    {
      title: '操作',
      key: 'action',
      width: 90,
      render: (_: unknown, record) => (
        <Popconfirm
          title={`确认解封 ${record.ip}${record.hostname ? `（主机 ${record.hostname}）` : ''}？`}
          onConfirm={() => handleUnban(record)}
          okText="解封"
          cancelText="取消"
          disabled={!record.hostname}
        >
          <Button
            type="link"
            size="small"
            danger
            disabled={!record.hostname}
            loading={unbanning === record.ip}
          >
            解封
          </Button>
        </Popconfirm>
      ),
    },
  ];

  const commandColumns: ColumnsType<AgentCommandInfo> = [
    { title: '主机', dataIndex: 'hostname', width: 140 },
    {
      title: '动作',
      dataIndex: 'action',
      width: 130,
      render: (v: string) =>
        v === 'firewall_ban' ? <Tag color="red">封禁</Tag> : <Tag color="green">解封</Tag>,
    },
    {
      title: 'IP',
      dataIndex: 'params',
      width: 140,
      render: (params: Record<string, unknown>) => String(params?.ip ?? '-'),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (v: string) => {
        const map: Record<string, { color: string; text: string }> = {
          pending: { color: 'default', text: '待领取' },
          delivered: { color: 'processing', text: '已下发' },
          done: { color: 'green', text: '成功' },
          failed: { color: 'red', text: '失败' },
        };
        const item = map[v] ?? { color: 'default', text: v };
        return <Tag color={item.color}>{item.text}</Tag>;
      },
    },
    {
      title: '结果',
      dataIndex: 'result',
      ellipsis: true,
      render: (result?: Record<string, unknown> | null) => {
        if (!result) return '-';
        const text = result.ok
          ? `${result.provider ?? ''} 执行成功`.trim()
          : String(result.error ?? '执行失败');
        return <Typography.Text type={result.ok ? undefined : 'danger'}>{text}</Typography.Text>;
      },
    },
    {
      title: '签发时间',
      dataIndex: 'issued_at',
      width: 170,
      render: (v: string) => (v ? v.replace('T', ' ').slice(0, 19) : '-'),
    },
  ];

  return (
    <Card
      className="settings-card"
      title={
        <Space>
          <SafetyCertificateOutlined />
          防火墙封禁（由主机 Agent 执行）
          {status ? (
            <Tag color={enabled ? (dryRun ? 'gold' : 'red') : 'default'}>
              {enabled ? (dryRun ? '演练中' : '已启用') : '已关闭'}
            </Tag>
          ) : null}
        </Space>
      }
      extra={
        <Button icon={<ApiOutlined />} onClick={load} size="small" loading={loading}>
          刷新
        </Button>
      }
      loading={loading && !status}
    >
      <Alert
        type="info"
        showIcon
        message="封禁在主机本机执行，服务端只下发指令"
        description="跨主机封禁由目标主机上的 Agent（跑在该主机的 nftables / iptables / firewalld / ufw / Windows 防火墙）执行；服务端不再执行本机防火墙，也不会再出现“只能封服务器自己”的局限。只对实时采集产生的新告警触发自动封禁。"
        style={{ marginBottom: 16 }}
      />

      <Card
        type="inner"
        title={`已注册的 Agent（${agents.length}）`}
        size="small"
        style={{ marginBottom: 16 }}
      >
        <Table<AgentInfo>
          rowKey="agent_id"
          size="small"
          loading={loading && !status}
          columns={agentColumns}
          dataSource={agents}
          pagination={false}
          locale={{ emptyText: <Empty description="还没有 Agent 注册：请在被监控主机启动新版 Agent" /> }}
          scroll={{ x: 800 }}
        />
        <div style={{ marginTop: 8, fontSize: 12 }}>
          <Typography.Text type="secondary">
            在线且有防火墙能力的 Agent：{readyAgents.length} 台。Agent 以 root / 管理员运行时才能执行封禁；
            没有权限或未探测到防火墙时，封禁指令会回报失败。
          </Typography.Text>
        </div>
      </Card>

      <Form form={form} layout="vertical" initialValues={{ dry_run: true, min_severity: 'high' }}>
        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item name="enabled" label="自动封禁" valuePropName="checked" extra="关闭时不会封禁任何 IP">
              <Switch checkedChildren="开" unCheckedChildren="关" />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="dry_run"
              label="演练模式"
              valuePropName="checked"
              extra="只记录不向 Agent 下发指令"
            >
              <Switch checkedChildren="演练" unCheckedChildren="真实下发" />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="provider"
              label="防火墙实现"
              extra="下发指令时告诉目标主机 Agent 用哪种实现执行；auto 由 Agent 自选第一个可用的"
            >
              <Select options={PROVIDER_OPTIONS} />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item name="min_severity" label="触发的最低告警等级" extra="等级低于该值的告警不封禁">
              <Select options={SEVERITY_OPTIONS} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="ban_seconds" label="封禁时长">
              <Select options={BAN_SECONDS_PRESETS} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="trigger_rules" label="仅对这些规则生效" extra="留空表示全部规则">
              <Select
                mode="multiple"
                allowClear
                maxTagCount="responsive"
                placeholder="全部规则"
                optionFilterProp="label"
                options={rules.map((item) => ({
                  value: item.id,
                  label: `${item.name}（${item.id}）`,
                }))}
              />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="ignore_ips" label="不封禁的 IP" extra="逗号分隔；内网与回环地址始终不封禁">
              <Input placeholder="例如 1.2.3.4,5.6.7.8" allowClear />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item name="max_active_bans" label="生效封禁上限（每台主机）">
              <InputNumber min={1} max={10000} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="max_bans_per_hour" label="每小时封禁上限（每台主机）">
              <InputNumber min={1} max={6000} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
        </Row>

        <Form.Item>
          <Button type="primary" loading={saving} onClick={handleSave}>
            保存封禁策略
          </Button>
        </Form.Item>
      </Form>

      <Card type="inner" title="手动封禁（选择执行主机）" size="small" style={{ marginBottom: 16 }}>
        <Space wrap>
          <Select
            placeholder="选择执行封禁的主机（Agent）"
            value={manualHost}
            onChange={setManualHost}
            options={hostOptions}
            style={{ width: 280 }}
            showSearch
            optionFilterProp="label"
            notFoundContent="没有在线且具备防火墙能力的 Agent"
          />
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

      <Card
        type="inner"
        title={`当前生效的封禁（${activeBans.length}）`}
        size="small"
        style={{ marginBottom: 16 }}
      >
        <Table<FirewallBanRow>
          rowKey={(record) => `${record.id ?? ''}-${record.hostname ?? ''}-${record.ip}`}
          size="small"
          columns={columns}
          dataSource={activeBans}
          pagination={false}
          locale={{ emptyText: <Empty description="暂无生效中的封禁" /> }}
          scroll={{ x: 900 }}
        />
      </Card>

      <Card type="inner" title="最近的 Agent 指令" size="small">
        <Table<AgentCommandInfo>
          rowKey="id"
          size="small"
          loading={loading && !status}
          columns={commandColumns}
          dataSource={commands}
          pagination={false}
          locale={{ emptyText: <Empty description="还没有下发给 Agent 的指令" /> }}
          scroll={{ x: 900 }}
        />
      </Card>
    </Card>
  );
}
