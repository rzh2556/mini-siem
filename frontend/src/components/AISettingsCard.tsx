/**
 * AI 分析设置卡片：开关、服务商与密钥配置、连通性测试。
 *
 * 只做配置，不自动分析任何日志：分析动作始终由管理员在「告警中心 → 单条告警」里手动触发。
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
import { fetchAIConfig, resetAIConfig, saveAIConfig, testAIConfig } from '../api/endpoints';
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

/** 渲染 AI 分析配置卡片。 */
export default function AISettingsCard() {
  const [form] = Form.useForm<AIFormValues>();
  const [providers, setProviders] = useState<AIProvider[]>([]);
  const [config, setConfig] = useState<AIConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<string | null>(null);

  /** 拉取 AI 配置与服务商预设 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchAIConfig();
      setProviders(data.providers);
      setConfig(data.config);
      form.setFieldsValue({
        enabled: data.config.enabled,
        provider: data.config.provider,
        base_url: data.config.base_url,
        model: data.config.model,
        // 密钥只回掩码，留空表示「不修改」；要替换时直接输入新值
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

  /** 切换服务商时自动填入该服务商的默认接口地址与模型 */
  const handleProviderChange = (value: string) => {
    const preset = providers.find((item) => item.key === value);
    if (preset) {
      form.setFieldsValue({ base_url: preset.base_url, model: preset.model });
    }
  };

  /** 保存 AI 配置：只提交发生变化且非空的字段，避免把掩码当成密钥写回 */
  const handleSave = async () => {
    let values: AIFormValues;
    try {
      values = await form.validateFields();
    } catch {
      // 校验失败是 reject 而非业务错误，单独接住并给提示，避免 unhandled rejection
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
    // 只有在用户真正输入了新密钥时才提交 api_key，否则保持后端原值
    const typedKey = values.api_key?.trim();
    if (typedKey) {
      payload.api_key = typedKey;
    }
    setSaving(true);
    try {
      const result = await saveAIConfig(payload);
      setConfig(result.config);
      form.setFieldValue('api_key', undefined);
      message.success(result.message);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  /** 用当前表单值测试连通性（不需要先保存） */
  const handleTest = async () => {
    const values = form.getFieldsValue();
    const preset = providers.find((item) => item.key === values.provider);
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testAIConfig({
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

  /** 清空 AI 配置与历史分析结果 */
  const handleReset = async () => {
    try {
      const result = await resetAIConfig();
      setConfig(result.config);
      setTestResult(null);
      await load();
      message.success(result.message);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    }
  };

  /** 已保存的密钥状态提示 */
  const keyStatus = () => {
    if (!config) {
      return null;
    }
    if (config.api_key_set) {
      return <Tag color="green">已配置 {config.api_key}</Tag>;
    }
    return <Tag>未配置</Tag>;
  };

  return (
    <Card
      title={
        <Space>
          <RobotOutlined />
          <span>AI 分析</span>
          {config?.enabled ? <Tag color="blue">已启用</Tag> : <Tag>未启用</Tag>}
          {config?.ready ? <Tag color="green">配置完整</Tag> : null}
        </Space>
      }
      style={{ marginTop: 16 }}
      className="settings-card"
      loading={loading}
      extra={
        <Space>
          <Button icon={<ApiOutlined />} onClick={handleTest} loading={testing}>
            测试连通性
          </Button>
          <Button type="primary" onClick={handleSave} loading={saving}>
            保存 AI 配置
          </Button>
          <Popconfirm
            title="清空 AI 配置？"
            description="将删除密钥与全部历史分析结果，且不可恢复。"
            onConfirm={handleReset}
            okText="确认清空"
            cancelText="取消"
          >
            <Button danger>清空配置</Button>
          </Popconfirm>
        </Space>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="AI 按需分析单条告警，不会自动把全部日志或全部告警发给模型"
        description={
          <span>
            在「告警中心」打开某条告警详情后点击「AI 分析」，只把
            <b>这一条告警</b>及其有限条日志样本（可在下方设置条数）发送给模型；结果会落库保存，
            便于事后复查。密钥仅存储在本机系统库中，接口只返回掩码。
          </span>
        }
      />

      {testResult ? (
        <Alert type="success" showIcon style={{ marginBottom: 16 }} message={testResult} />
      ) : null}

      <Form form={form} layout="vertical">
        <Form.Item name="enabled" label="启用 AI 分析" valuePropName="checked">
          <Switch checkedChildren="开" unCheckedChildren="关" />
        </Form.Item>

        <Form.Item
          name="provider"
          label="服务商"
          extra="选择服务商后会自动填入默认接口地址与模型；自建网关选「自定义」。"
        >
          <Select
            options={providers.map((item) => ({ label: `${item.label}（${item.protocol}）`, value: item.key }))}
            onChange={handleProviderChange}
          />
        </Form.Item>

        <Form.Item
          name="api_key"
          label="API Key"
          extra={
            <Space size={4}>
              当前状态：{keyStatus()}
              <span>留空表示不修改已保存的密钥；本地 Ollama 一般无需填写。</span>
            </Space>
          }
        >
          <Input.Password placeholder="输入新的 API Key（不会回显明文）" autoComplete="new-password" allowClear />
        </Form.Item>

        <Form.Item
          name="base_url"
          label="接口地址（base_url）"
          extra="OpenAI 兼容接口填到 /v1 为止，例如 https://api.deepseek.com/v1；Anthropic 填 https://api.anthropic.com。"
        >
          <Input placeholder="https://api.deepseek.com/v1" />
        </Form.Item>

        <Form.Item name="model" label="模型名称" extra="例如 deepseek-chat、gpt-4o-mini、qwen-plus、claude-3-5-sonnet-latest。">
          <Input placeholder="deepseek-chat" />
        </Form.Item>

        <Space size={16} wrap>
          <Form.Item name="temperature" label="温度" extra="越低越稳定，建议 0~0.3">
            <InputNumber min={0} max={2} step={0.1} style={{ width: 140 }} />
          </Form.Item>
          <Form.Item name="max_tokens" label="最大输出 tokens">
            <InputNumber min={64} max={32000} step={64} style={{ width: 160 }} />
          </Form.Item>
          <Form.Item name="timeout_seconds" label="超时（秒）">
            <InputNumber min={5} max={600} style={{ width: 140 }} />
          </Form.Item>
          <Form.Item
            name="max_sample_events"
            label="随告警发送的样本条数"
            extra="0 表示只发告警描述，不发原始日志"
          >
            <InputNumber min={0} max={50} style={{ width: 180 }} />
          </Form.Item>
        </Space>

        <Form.Item
          name="system_prompt"
          label="自定义提示词（可选）"
          extra="留空使用内置的 SOC 分析师提示词：输出结论、判断依据、攻击链推测、处置建议。"
        >
          <Input.TextArea rows={4} placeholder="留空使用默认提示词" maxLength={2000} showCount />
        </Form.Item>
      </Form>

      <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
        数据外发提示：启用后，被分析的告警内容与日志样本会发送到上面配置的第三方接口。
        如涉及敏感数据，建议改用内网自建模型（如 Ollama）或对接公司内部网关。
      </Typography.Paragraph>
    </Card>
  );
}
