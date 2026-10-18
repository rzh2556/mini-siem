/**
 * 防火墙联动设置卡片：本机防火墙探测、封禁策略与封禁记录管理。
 *
 * 作用范围仅限「实时采集（Agent 上报）」产生的新告警；
 * 网页/API 上传的历史日志只入库与告警，不会触发封禁。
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
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ApiOutlined,
  SafetyCertificateOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import {
  banIp,
  detectFirewall,
  fetchFirewall,
  fetchRules,
  saveFirewall,
  unbanIp,
} from '../api/endpoints';
import type {
  FirewallBanRow,
  FirewallConfig,
  FirewallProviderInfo,
  FirewallResponse,
  Rule,
  Severity,
} from '../api/types';

const SEVERITY_OPTIONS: { value: Severity; label: string }[] = [
  { value: 'critical', label: '严重（critical）' },
  { value: 'high', label: '高危（high）' },
  { value: 'medium', label: '中危（medium）' },
  { value: 'low', label: '低危（low）' },
];

const PROVIDER_OPTIONS = [
  { value: 'auto', label: '自动选择（推荐）' },
  { value: 'firewalld', label: 'firewalld' },
  { value: 'ufw', label: 'ufw' },
  { value: 'nft', label: 'nftables' },
  { value: 'iptables', label: 'iptables' },
  { value: 'windows', label: 'Windows 防火墙' },
];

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
  provider: string;
  min_severity: Severity;
  ban_seconds: number;
  max_active_bans: number;
  max_bans_per_hour: number;
  trigger_rules: string[];
  ignore_ips: string;
}

/** 渲染防火墙联动设置卡片。 */
export default function FirewallSettingsCard() {
  const [form] = Form.useForm<FirewallFormValues>();
  const [status, setStatus] = useState<FirewallResponse | null>(null);
  const [providers, setProviders] = useState<FirewallProviderInfo[]>([]);
  const [rules, setRules] = useState<Rule[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [manualIp, setManualIp] = useState('');
  const [manualSeconds, setManualSeconds] = useState<number>(3600);
  const [manualReason, setManualReason] = useState('手动封禁');
  const [banning, setBanning] = useState(false);
  const [unbanning, setUnbanning] = useState<string | null>(null);

  const enabled = Form.useWatch('enabled', form) ?? false;
  const dryRun = Form.useWatch('dry_run', form) ?? true;

  /** 拉取防火墙状态、探测结果与封禁记录 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchFirewall();
      setStatus(data);
      setProviders(data.providers);
      const config: FirewallConfig = data.config;
      form.setFieldsValue({
        enabled: config.enabled,
        dry_run: config.dry_run,
        provider: config.provider,
        min_severity: config.min_severity,
        ban_seconds: config.ban_seconds,
        max_active_bans: config.max_active_bans,
        max_bans_per_hour: config.max_bans_per_hour,
        trigger_rules: config.trigger_rules,
        ignore_ips: config.ignore_ips,
      });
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
    const values = await form.validateFields();
    setSaving(true);
    try {
      const result = await saveFirewall({
        enabled: values.enabled,
        dry_run: values.dry_run,
        provider: values.provider,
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

  /** 重新探测本机防火墙 */
  const handleDetect = async () => {
    setDetecting(true);
    try {
      const result = await detectFirewall();
      setProviders(result.providers);
      message.info(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setDetecting(false);
    }
  };

  /** 手动封禁 */
  const handleBan = async () => {
    const ip = manualIp.trim();
    if (!ip) {
      message.warning('请填写要封禁的 IP');
      return;
    }
    setBanning(true);
    try {
      const result = await banIp({
        ip,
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

  /** 解封 */
  const handleUnban = async (ip: string) => {
    setUnbanning(ip);
    try {
      const result = await unbanIp(ip);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setUnbanning(null);
    }
  };

  const availableProviders = providers.filter((item) => item.available);
  const activeBans = status?.bans ?? [];

  const columns: ColumnsType<FirewallBanRow> = [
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
      render: (value: string) =>
        value === 'auto' ? <Tag color="volcano">自动</Tag> : <Tag color="blue">手动</Tag>,
    },
    { title: '规则', dataIndex: 'rule_id', width: 170, render: (v: string | null) => v || '-' },
    { title: '原因', dataIndex: 'reason', ellipsis: true },
    {
      title: '到期',
      dataIndex: 'expires_at_text',
      width: 170,
      render: (value: string, record) =>
        record.dry_run ? <Tag>演练</Tag> : <span>{value || '永久'}</span>,
    },
    {
      title: '操作',
      key: 'action',
      width: 90,
      render: (_: unknown, record) => (
        <Popconfirm
          title={`确认解封 ${record.ip}？`}
          onConfirm={() => handleUnban(record.ip)}
          okText="解封"
          cancelText="取消"
        >
          <Button type="link" size="small" danger loading={unbanning === record.ip}>
            解封
          </Button>
        </Popconfirm>
      ),
    },
  ];

  return (
    <Card
      className="settings-card"
      title={
        <Space>
          <SafetyCertificateOutlined />
          防火墙封禁
          {status ? (
            <Tag color={enabled ? (dryRun ? 'gold' : 'red') : 'default'}>
              {enabled ? (dryRun ? '演练中' : '已启用') : '已关闭'}
            </Tag>
          ) : null}
        </Space>
      }
      extra={
        <Button icon={<ApiOutlined />} loading={detecting} onClick={handleDetect} size="small">
          重新探测
        </Button>
      }
      loading={loading && !status}
    >
      <Alert
        type="info"
        showIcon
        message="只对实时采集生效"
        description="仅 Agent 实时上报产生的新告警会触发封禁；网页或 API 上传的历史日志只入库与告警，不会封禁任何 IP。默认关闭且为演练模式，确认策略无误后再关闭演练。"
        style={{ marginBottom: 16 }}
      />

      <Alert
        type={availableProviders.length > 0 ? 'success' : 'warning'}
        showIcon
        style={{ marginBottom: 16 }}
        message={
          availableProviders.length > 0
            ? `已探测到本机防火墙：${availableProviders.map((item) => item.label).join('、')}`
            : '未探测到可用的防火墙'
        }
        description={
          <div>
            <div>
              {availableProviders.length > 0
                ? `当前生效实现：${status?.provider_label || '自动'}；生效中的封禁 ${status?.active_count ?? 0} 条，累计自动封禁 ${status?.auto_bans_total ?? 0} 次。`
                : '探测方式是用后端进程的身份执行一条只读命令；下表是每个实现的具体检查结果。'}
            </div>
            <div style={{ marginTop: 6, fontSize: 12 }}>
              运行身份：
              <Typography.Text code>{status?.process_user ?? '-'}</Typography.Text>
              {status
                ? status.is_root
                  ? '（root / 管理员，可直接操作防火墙）'
                  : '（非 root：nftables / iptables 需要 CAP_NET_ADMIN，firewalld / ufw 需要 root）'
                : null}
              {status?.platform ? (
                <Typography.Text type="secondary"> · {status.platform}</Typography.Text>
              ) : null}
            </div>
            {status?.blocked_supported ? (
              <div style={{ marginTop: 6, fontSize: 12 }}>
                封禁规则累计丢弃{' '}
                <Typography.Text strong>{status.blocked_packets}</Typography.Text> 个数据包
                （{(status.blocked_bytes / 1024).toFixed(1)} KB）。数字不涨说明没有命中任何封禁
                IP——先确认要封的 IP 和实际访问来源一致。
              </div>
            ) : null}
            <div style={{ marginTop: 8 }}>
              {providers.map((item) => (
                <div key={item.name} style={{ fontSize: 12, lineHeight: '22px' }}>
                  <Tag
                    color={item.available ? 'green' : item.installed ? 'orange' : 'default'}
                    style={{ marginInlineEnd: 6 }}
                  >
                    {item.available ? '可用' : item.installed ? '装了但没权限' : '未安装'}
                  </Tag>
                  <Typography.Text strong>{item.label}</Typography.Text>
                  <Typography.Text type="secondary">：{item.note}</Typography.Text>
                  {item.probe ? (
                    <Typography.Text type="secondary">
                      {' '}
                      （自检命令 <Typography.Text code>{item.probe}</Typography.Text>）
                    </Typography.Text>
                  ) : null}
                </div>
              ))}
            </div>
          </div>
        }
      />

      {status?.last_error ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          message="最近一次封禁失败"
          description={status.last_error}
        />
      ) : null}

      <Form form={form} layout="vertical" initialValues={{ dry_run: true, min_severity: 'high' }}>
        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item
              name="enabled"
              label="自动封禁"
              valuePropName="checked"
              extra="关闭时不会封禁任何 IP"
            >
              <Switch checkedChildren="开" unCheckedChildren="关" />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="dry_run"
              label="演练模式"
              valuePropName="checked"
              extra="只记录不真正下发命令"
            >
              <Switch checkedChildren="演练" unCheckedChildren="真实下发" />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="provider" label="防火墙实现">
              <Select options={PROVIDER_OPTIONS} />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item
              name="min_severity"
              label="触发的最低告警等级"
              extra="等级低于该值的告警不封禁"
            >
              <Select options={SEVERITY_OPTIONS} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="ban_seconds" label="封禁时长">
              <Select options={BAN_SECONDS_PRESETS} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="trigger_rules"
              label="仅对这些规则生效"
              extra="留空表示全部规则"
            >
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
        </Row>

        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item name="max_active_bans" label="生效封禁上限">
              <InputNumber min={1} max={10000} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item name="max_bans_per_hour" label="每小时封禁上限">
              <InputNumber min={1} max={6000} style={{ width: '100%' }} />
            </Form.Item>
          </Col>
          <Col xs={24} md={8}>
            <Form.Item
              name="ignore_ips"
              label="不封禁的 IP"
              extra="逗号分隔；内网与回环地址始终不封禁"
            >
              <Input placeholder="例如 1.2.3.4,5.6.7.8" allowClear />
            </Form.Item>
          </Col>
        </Row>

        <Form.Item>
          <Button type="primary" loading={saving} onClick={handleSave}>
            保存封禁策略
          </Button>
        </Form.Item>
      </Form>

      <Card type="inner" title="手动封禁" size="small" style={{ marginBottom: 16 }}>
        <Space wrap>
          <Input
            placeholder="要封禁的 IP，例如 45.33.32.156"
            value={manualIp}
            onChange={(event) => setManualIp(event.target.value)}
            style={{ width: 240 }}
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
            style={{ width: 200 }}
            allowClear
          />
          <Tooltip title="手动封禁不受演练模式限制，会立即真实下发">
            <Button
              type="primary"
              danger
              icon={<ThunderboltOutlined />}
              loading={banning}
              onClick={handleBan}
            >
              立即封禁
            </Button>
          </Tooltip>
        </Space>
      </Card>

      <Card type="inner" title={`当前生效的封禁（${activeBans.length}）`} size="small">
        <Table<FirewallBanRow>
          rowKey="id"
          size="small"
          columns={columns}
          dataSource={activeBans}
          pagination={false}
          locale={{ emptyText: <Empty description="暂无生效中的封禁" /> }}
          scroll={{ x: 900 }}
        />
      </Card>
    </Card>
  );
}
