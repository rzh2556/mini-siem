/**
 * 预警通知设置：配置 Webhook / 邮件 / 钉钉 / 企业微信渠道。
 *
 * 通知按风险等级与风险分触发；同一规则同一主机在静默期内只推一次，避免攻击持续时刷屏。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Divider,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { PlusOutlined, SendOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { fetchNotifyConfig, saveNotifyConfig, testNotifyChannel } from '../api/endpoints';
import type { NotifyChannel, NotifyResponse } from '../api/types';
import { formatTime } from '../utils/format';

/** 各渠道需要填写的字段 */
const CHANNEL_FIELDS: Record<string, Array<'url' | 'smtp' | 'mail'>> = {
  webhook: ['url'],
  generic: ['url'],
  dingtalk: ['url'],
  wecom: ['url'],
  email: ['smtp', 'mail'],
};

/** 渲染预警通知设置卡片。 */
export default function NotifySettingsCard() {
  const [data, setData] = useState<NotifyResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [editing, setEditing] = useState<NotifyChannel | null>(null);
  const [testing, setTesting] = useState<string | null>(null);

  /** 加载配置 */
  const load = useCallback(() => {
    setLoading(true);
    fetchNotifyConfig()
      .then(setData)
      .catch(() => undefined)
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  /** 保存总开关与阈值 */
  const saveSettings = (changes: Partial<NotifyResponse['config']>) => {
    setSaving(true);
    saveNotifyConfig(changes)
      .then((result) => {
        message.success(result.message);
        load();
      })
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  /** 保存渠道列表（整体提交） */
  const saveChannels = (channels: NotifyChannel[]) => {
    setSaving(true);
    saveNotifyConfig({ channels })
      .then((result) => {
        message.success(result.message);
        setEditing(null);
        load();
      })
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  /** 测试单个渠道 */
  const testChannel = (channel: NotifyChannel) => {
    setTesting(channel.name);
    testNotifyChannel(channel)
      .then((result) => {
        if (result.ok) {
          message.success(result.message);
        } else {
          message.error(result.message);
        }
      })
      .catch(() => undefined)
      .finally(() => setTesting(null));
  };

  const config = data?.config;
  const channels = config?.channels ?? [];

  /** 渠道表格列 */
  const columns: ColumnsType<NotifyChannel> = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      width: 140,
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 130,
      render: (value: string) =>
        data?.channel_types?.find((item) => item.value === value)?.label ?? value,
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (value: boolean, record) => (
        <Switch
          size="small"
          checked={value}
          onChange={(checked) =>
            saveChannels(channels.map((item) => (item.name === record.name ? { ...item, enabled: checked } : item)))
          }
        />
      ),
    },
    {
      title: '地址 / 收件人',
      key: 'target',
      ellipsis: true,
      render: (_value, record) =>
        record.type === 'email' ? record.mail_to || record.smtp_host || '-' : record.url || '-',
    },
    {
      title: '操作',
      key: 'actions',
      width: 160,
      render: (_value, record) => (
        <Space size={4}>
          <Button size="small" loading={testing === record.name} onClick={() => testChannel(record)}>
            测试
          </Button>
          <Button size="small" onClick={() => setEditing(record)}>
            编辑
          </Button>
          <Button
            size="small"
            danger
            onClick={() => saveChannels(channels.filter((item) => item.name !== record.name))}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <Card
      title="预警通知"
      loading={loading && !data}
      extra={
        <Button
          type="primary"
          icon={<PlusOutlined />}
          onClick={() => setEditing({ type: 'webhook', name: '', enabled: true })}
        >
          添加渠道
        </Button>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="仅在产生新告警时推送；同一规则同一主机在静默期内只推一次"
        description="告警详情页触发的新告警会按下面的阈值判断是否通知，通知在后台发送，失败不影响告警入库。"
      />

      <Space size={24} wrap style={{ marginBottom: 16 }}>
        <Space size={8}>
          <Typography.Text>启用通知</Typography.Text>
          <Switch
            checked={config?.enabled ?? false}
            loading={saving}
            onChange={(checked) => saveSettings({ enabled: checked })}
          />
        </Space>
        <Space size={8}>
          <Typography.Text>最低风险等级</Typography.Text>
          <Select
            style={{ width: 110 }}
            value={config?.min_risk_level ?? 'high'}
            options={[
              { value: 'low', label: '低危' },
              { value: 'medium', label: '中危' },
              { value: 'high', label: '高危' },
              { value: 'critical', label: '严重' },
            ]}
            onChange={(value) => saveSettings({ min_risk_level: value })}
          />
        </Space>
        <Space size={8}>
          <Typography.Text>最低风险分</Typography.Text>
          <InputNumber
            min={0}
            style={{ width: 90 }}
            value={config?.min_risk_score ?? 0}
            onChange={(value) => saveSettings({ min_risk_score: Number(value ?? 0) })}
          />
        </Space>
        <Space size={8}>
          <Typography.Text>静默期（秒）</Typography.Text>
          <InputNumber
            min={0}
            max={86400}
            style={{ width: 110 }}
            value={config?.silence_seconds ?? 600}
            onChange={(value) => saveSettings({ silence_seconds: Number(value ?? 600) })}
          />
        </Space>
      </Space>

      <Divider style={{ margin: '8px 0 16px' }} />

      <Table<NotifyChannel>
        rowKey="name"
        size="small"
        pagination={false}
        columns={columns}
        dataSource={channels}
        locale={{ emptyText: '还没有配置通知渠道' }}
      />

      {data?.stats ? (
        <Space wrap style={{ marginTop: 16 }}>
          <Tag color="green">已发送 {data.stats.sent} 次</Tag>
          <Tag color="red">失败 {data.stats.failed} 次</Tag>
          <Tag>跳过 {data.stats.skipped} 次</Tag>
          {data.stats.last_sent_at ? <Tag>最近发送 {formatTime(data.stats.last_sent_at)}</Tag> : null}
          {data.stats.last_error ? (
            <Typography.Text type="danger" style={{ fontSize: 12 }}>
              {data.stats.last_error}
            </Typography.Text>
          ) : null}
        </Space>
      ) : null}

      {editing ? (
        <ChannelEditor
          channel={editing}
          channelTypes={data?.channel_types ?? []}
          existingNames={channels.map((item) => item.name)}
          onCancel={() => setEditing(null)}
          onSave={(channel) => {
            const exists = channels.some((item) => item.name === channel.name);
            saveChannels(
              exists
                ? channels.map((item) => (item.name === channel.name ? channel : item))
                : [...channels, channel],
            );
          }}
        />
      ) : null}
    </Card>
  );
}

/** 渠道编辑器（内嵌弹窗） */
function ChannelEditor({
  channel,
  channelTypes,
  existingNames,
  onCancel,
  onSave,
}: {
  channel: NotifyChannel;
  channelTypes: Array<{ value: string; label: string }>;
  existingNames: string[];
  onCancel: () => void;
  onSave: (channel: NotifyChannel) => void;
}) {
  const [form] = Form.useForm<NotifyChannel>();
  // 编辑已存在的渠道时允许同名；新增时名称不能与已有渠道冲突
  const isNew = !existingNames.includes(channel.name);

  // 类型必须用本地 state 驱动字段渲染：此前直接用 props 的 channel.type，
  // 下拉框切换的只是表单内部值，props 不会更新，导致选中「邮件」也看不到
  // SMTP 输入框（界面一直停留在「推送地址」）。初始值取该渠道的类型。
  const [channelType, setChannelType] = useState<string>(channel.type);

  useEffect(() => {
    form.setFieldsValue(channel);
    setChannelType(channel.type);
  }, [channel, form]);

  const fields = CHANNEL_FIELDS[channelType] ?? ['url'];

  const handleOk = async () => {
    const values = await form.validateFields();
    if (isNew && existingNames.includes(values.name)) {
      message.warning('渠道名称已存在');
      return;
    }
    onSave({ ...channel, ...values });
  };

  return (
    <div
      style={{
        marginTop: 16,
        padding: 16,
        border: '1px solid var(--border-soft)',
        borderRadius: 12,
      }}
    >
      <Typography.Text strong>{isNew ? '添加渠道' : `编辑渠道 · ${channel.name}`}</Typography.Text>
      <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
        <Space size={12} wrap align="start">
          <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
            <Input style={{ width: 160 }} maxLength={64} />
          </Form.Item>
          <Form.Item name="type" label="类型" rules={[{ required: true }]}>
            <Select
              style={{ width: 160 }}
              options={channelTypes}
              onChange={(value) => {
                // 同步到本地 state 以切换下方字段（SMTP / 推送地址 / 收件人）
                form.setFieldValue('type', value);
                setChannelType(value);
                // 切换类型后清空另一类字段，避免把 A 类型的值残留在 B 类型里提交
                if (value === 'email') {
                  form.setFieldValue('url', undefined);
                } else {
                  form.setFieldsValue({ smtp_host: undefined, smtp_port: undefined, smtp_user: undefined, smtp_password: undefined, mail_to: undefined });
                }
              }}
            />
          </Form.Item>
        </Space>

        {fields.includes('url') ? (
          <Form.Item
            name="url"
            label="推送地址"
            rules={[{ required: true, message: '请填写推送地址' }]}
            extra="钉钉/企微请填机器人 webhook 地址"
          >
            <Input placeholder="https://..." maxLength={512} />
          </Form.Item>
        ) : null}

        {fields.includes('smtp') ? (
          <>
            <Space size={12} wrap align="start">
              <Form.Item
                name="smtp_host"
                label="SMTP 服务器"
                rules={[{ required: true, message: '请填写 SMTP' }]}
                extra="如 smtp.163.com / smtp.qq.com"
              >
                <Input style={{ width: 200 }} placeholder="smtp.example.com" />
              </Form.Item>
              <Form.Item name="smtp_port" label="端口" extra="465 加密 / 587 或 25 STARTTLS">
                <InputNumber style={{ width: 110 }} min={1} max={65535} placeholder="465" />
              </Form.Item>
              <Form.Item
                name="smtp_user"
                label="发件邮箱"
                rules={[{ required: true, message: '请填写发件邮箱' }]}
                extra="必须与登录账号一致，否则会被拒信"
              >
                <Input style={{ width: 220 }} placeholder="xxx@163.com" />
              </Form.Item>
              <Form.Item
                name="smtp_password"
                label="密码 / 授权码"
                extra="163/QQ 等需用「授权码」，不是登录密码"
              >
                <Input.Password style={{ width: 180 }} placeholder="授权码" />
              </Form.Item>
              <Form.Item
                name="use_ssl"
                label="SSL 加密"
                valuePropName="checked"
                initialValue={true}
                extra="465 端口勾选；587/25 取消"
              >
                <Switch />
              </Form.Item>
            </Space>
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 12 }}
              message="163 / QQ 邮箱需要「授权码」，不能用登录密码"
              description="登录邮箱网页版 → 设置 → 开启 SMTP 服务 → 生成授权码，把 16 位授权码填到上面「密码」栏。"
            />
          </>
        ) : null}

        {fields.includes('mail') ? (
          <Form.Item name="mail_to" label="收件人" rules={[{ required: true, message: '请填写收件人' }]}>
            <Input placeholder="多个收件人用英文逗号分隔" maxLength={1024} />
          </Form.Item>
        ) : null}

        <Space>
          <Button type="primary" icon={<SendOutlined />} onClick={handleOk}>
            保存
          </Button>
          <Button onClick={onCancel}>取消</Button>
        </Space>
      </Form>
    </div>
  );
}