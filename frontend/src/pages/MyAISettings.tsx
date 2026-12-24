/**
 * 个人设置：每个账号可以配置自己的大模型 API，用于告警的 AI 研判。
 *
 * 优先级：自己的 API（启用且完整）→ 被管理员授权后可使用管理员配置的 AI。
 * 管理员在「用户与权限」里勾选「可使用管理员 AI」来授权某个用户。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import { ApiOutlined, RobotOutlined } from '@ant-design/icons';
import {
  fetchMyAIConfig,
  resetMyAIConfig,
  saveMyAIConfig,
  testMyAIConfig,
} from '../api/endpoints';
import type { AIConfig, AIProvider } from '../api/types';

/** 表单字段（与后端 AIConfigUpdate 对应） */
interface AIFormValues {
  enabled: boolean;
  provider: string;
  base_url?: string;
  model?: string;
  api_key?: string;
  temperature: number;
  max_tokens: number;
  timeout_seconds: number;
  max_sample_events: number;
  system_prompt?: string;
}

/** 渲染个人 AI 配置页面。 */
export default function MyAISettings() {
  const [form] = Form.useForm<AIFormValues>();
  const [providers, setProviders] = useState<AIProvider[]>([]);
  const [config, setConfig] = useState<AIConfig | null>(null);
  const [canUseAdminAi, setCanUseAdminAi] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchMyAIConfig();
      setProviders(data.providers);
      setConfig(data.config);
      setCanUseAdminAi(data.can_use_admin_ai);
      form.setFieldsValue({
        enabled: data.config.enabled,
        provider: data.config.provider,
        base_url: data.config.base_url,
        model: data.config.model,
        api_key: undefined,
        temperature: data.config.temperature,
        max_tokens: data.config.max_tokens,
        timeout_seconds: data.config.timeout_seconds,
        max_sample_events: data.config.max_sample_events,
        system_prompt: data.config.system_prompt,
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

  const handleProviderChange = (value: string) => {
    const preset = providers.find((item) => item.key === value);
    if (preset) {
      form.setFieldsValue({ base_url: preset.base_url, model: preset.model });
    }
  };

  const handleSave = async () => {
    let values: AIFormValues;
    try {
      values = await form.validateFields();
    } catch {
      message.warning('请检查表单中标记为红字的必填项');
      return;
    }
    const payload: Record<string, unknown> = {
      enabled: values.enabled,
      provider: values.provider,
      base_url: values.base_url ?? '',
      model: values.model ?? '',
      temperature: values.temperature,
      max_tokens: values.max_tokens,
      timeout_seconds: values.timeout_seconds,
      max_sample_events: values.max_sample_events,
      system_prompt: values.system_prompt ?? '',
    };
    const typedKey = values.api_key?.trim();
    if (typedKey) {
      payload.api_key = typedKey;
    }
    setSaving(true);
    try {
      const result = await saveMyAIConfig(payload);
      setConfig(result.config);
      setCanUseAdminAi(result.can_use_admin_ai);
      form.setFieldValue('api_key', undefined);
      message.success(result.message);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    const values = form.getFieldsValue();
    const preset = providers.find((item) => item.key === values.provider);
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testMyAIConfig({
        provider: values.provider,
        base_url: values.base_url || preset?.base_url || '',
        model: values.model || preset?.model || '',
        ...(values.api_key?.trim() ? { api_key: values.api_key.trim() } : {}),
        ...(values.timeout_seconds ? { timeout_seconds: values.timeout_seconds } : {}),
      });
      setTestResult(`✅ ${result.message}｜模型回复：${result.reply}`);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setTesting(false);
    }
  };

  const handleReset = async () => {
    try {
      const result = await resetMyAIConfig();
      setConfig(result.config);
      setCanUseAdminAi(result.can_use_admin_ai);
      setTestResult(null);
      await load();
      message.success(result.message);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">个人设置 · AI 配置</h2>
          <div className="page-subtitle">
            配置你自己的大模型 API 用于告警研判；未配置或未启用时，若管理员授权可使用管理员配置的 AI
          </div>
        </div>
      </div>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="研判时用哪套配置"
        description={
          <div>
            <div>
              1. 优先使用<strong>你自己的 API</strong>（上面保存并启用后生效）；
            </div>
            <div>
              2. 未配置自己的 API 时，只有
              {canUseAdminAi ? <Tag color="green">已被授权使用管理员 AI</Tag> : <Tag color="default">未获授权使用管理员 AI</Tag>}
              的账号会使用管理员在「系统设置 → AI 分析」里配置的 API。
            </div>
            <div>调用模型时只发送当前这一条告警及其日志样本，不会发送全部日志。</div>
          </div>
        }
      />

      <Card
        title={
          <Space>
            <RobotOutlined />
            <span>我的 AI 配置</span>
            {config?.enabled ? <Tag color="blue">已启用</Tag> : <Tag>未启用</Tag>}
            {config?.ready ? <Tag color="green">配置完整</Tag> : null}
            {config?.api_key_set ? <Tag>{config.api_key}</Tag> : <Tag>未配置密钥</Tag>}
          </Space>
        }
        className="settings-card"
        loading={loading}
        extra={
          <Space>
            <Button icon={<ApiOutlined />} onClick={handleTest} loading={testing}>
              测试连通性
            </Button>
            <Button type="primary" onClick={handleSave} loading={saving}>
              保存我的 AI 配置
            </Button>
            <Popconfirm
              title="清空我的 AI 配置？"
              description="将删除你的 API Key 与配置，不影响其他人的配置。"
              onConfirm={handleReset}
              okText="确认清空"
              cancelText="取消"
            >
              <Button danger>清空配置</Button>
            </Popconfirm>
          </Space>
        }
      >
        {testResult ? (
          <Typography.Paragraph type="success" style={{ marginBottom: 12 }}>
            {testResult}
          </Typography.Paragraph>
        ) : null}

        <Form form={form} layout="vertical">
          <Form.Item name="enabled" label="启用我的 AI 配置" valuePropName="checked">
            <Switch checkedChildren="开" unCheckedChildren="关" />
          </Form.Item>
          <Form.Item name="provider" label="服务商">
            <Select
              options={providers.map((item) => ({ value: item.key, label: item.label }))}
              onChange={handleProviderChange}
            />
          </Form.Item>
          <Form.Item name="base_url" label="接口地址（base_url）" extra="OpenAI 兼容或 Anthropic 接口地址">
            <Input placeholder="如 https://api.deepseek.com/v1" allowClear />
          </Form.Item>
          <Form.Item name="model" label="模型名称">
            <Input placeholder="如 deepseek-chat" allowClear />
          </Form.Item>
          <Form.Item
            name="api_key"
            label="API Key"
            extra="留空表示保持已保存的密钥不变；需要更换时直接输入新的密钥"
          >
            <Input.Password placeholder={config?.api_key_set ? `当前：${config.api_key}` : '输入你的 API Key（本地 Ollama 可留空）'} allowClear />
          </Form.Item>
          <Space wrap size={24}>
            <Form.Item name="temperature" label="温度">
              <InputNumber min={0} max={2} step={0.05} />
            </Form.Item>
            <Form.Item name="max_tokens" label="最大输出 Tokens">
              <InputNumber min={64} max={32000} step={64} />
            </Form.Item>
            <Form.Item name="timeout_seconds" label="超时（秒）">
              <InputNumber min={5} max={600} />
            </Form.Item>
            <Form.Item name="max_sample_events" label="最多附带日志样本数">
              <InputNumber min={0} max={50} />
            </Form.Item>
          </Space>
          <Form.Item name="system_prompt" label="系统提示词（可选，留空用默认）">
            <Input.TextArea rows={3} maxLength={4000} showCount />
          </Form.Item>
        </Form>
      </Card>
    </div>
  );
}
