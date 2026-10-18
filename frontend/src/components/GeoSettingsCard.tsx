/**
 * 在线 IP 解析设置卡片：选择 / 自定义在线解析接口，并当场测试字段映射。
 *
 * 解析优先级固定为「本地离线库优先 → 在线接口 → 不解析」，这里只配置在线这一段；
 * 在线接口的地址模板与返回字段都可以改，方便接自建服务或第三方 IP 定位 API。
 */
import { useCallback, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import {
  Alert,
  Button,
  Card,
  Collapse,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  message,
} from 'antd';
import { ApiOutlined, ExperimentOutlined, GlobalOutlined } from '@ant-design/icons';
import {
  fetchGeoConfig,
  saveGeoConfig,
  testGeoConfig,
} from '../api/endpoints';
import type { GeoConfig, GeoConfigUpdate, GeoProvider, GeoTestResponse } from '../api/types';

/** 表单字段（与后端 GeoConfigUpdate 对应） */
interface GeoFormValues {
  enabled: boolean;
  provider: string;
  url_template: string;
  api_key?: string;
  key_param: string;
  field_country: string;
  field_country_code: string;
  field_city: string;
  field_lat: string;
  field_lon: string;
  success_path: string;
  success_value: string;
  coord_order: 'latlon' | 'lonlat';
  timeout_seconds: number;
  min_interval: number;
  cache_seconds: number;
}

const COORD_OPTIONS = [
  { value: 'latlon', label: '纬度,经度（如 ipinfo 的 loc）' },
  { value: 'lonlat', label: '经度,纬度（如高德 rectangle）' },
];

/** 渲染在线 IP 解析配置卡片。 */
export default function GeoSettingsCard() {
  const [form] = Form.useForm<GeoFormValues>();
  const [providers, setProviders] = useState<GeoProvider[]>([]);
  const [config, setConfig] = useState<GeoConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testIp, setTestIp] = useState('45.33.32.156');
  const [testResult, setTestResult] = useState<GeoTestResponse | null>(null);
  // 默认跳过离线库：这一页测的是「在线接口」能不能用，命中离线库等于没测
  const [skipOffline, setSkipOffline] = useState(true);
  const [advanced, setAdvanced] = useState<string[]>([]);
  const [cacheSize, setCacheSize] = useState(0);
  const [offlineLoaded, setOfflineLoaded] = useState(false);

  const provider = Form.useWatch('provider', form);
  const enabled = Form.useWatch('enabled', form);
  const providerInfo = providers.find((item) => item.name === provider);

  /** 拉取配置与预设接口 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchGeoConfig();
      setProviders(data.providers);
      setConfig(data.config);
      setCacheSize(data.cache_size);
      setOfflineLoaded(data.offline_loaded);
      form.setFieldsValue({
        enabled: data.config.enabled,
        provider: data.config.provider,
        url_template: data.config.url_template,
        // 密钥只回掩码，留空表示「不修改」
        api_key: undefined,
        key_param: data.config.key_param,
        field_country: data.config.field_country,
        field_country_code: data.config.field_country_code,
        field_city: data.config.field_city,
        field_lat: data.config.field_lat,
        field_lon: data.config.field_lon,
        success_path: data.config.success_path,
        success_value: data.config.success_value,
        coord_order: data.config.coord_order,
        timeout_seconds: data.config.timeout_seconds,
        min_interval: data.config.min_interval,
        cache_seconds: data.config.cache_seconds,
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

  /** 切换服务商时自动填入该预设的地址模板与字段映射 */
  const handleProviderChange = (value: string) => {
    const preset = providers.find((item) => item.name === value);
    if (!preset) {
      return;
    }
    form.setFieldsValue({
      url_template: preset.url_template,
      key_param: preset.key_param,
      field_country: preset.fields.country ?? '',
      field_country_code: preset.fields.country_code ?? '',
      field_city: preset.fields.city ?? '',
      field_lat: preset.fields.lat ?? '',
      field_lon: preset.fields.lon ?? '',
      success_path: preset.success_path,
      success_value: preset.success_value,
      coord_order: preset.coord_order,
    });
    if (preset.url_template.includes('{key}') || preset.need_key) {
      setAdvanced(['fields']);
    }
  };

  /** 把当前表单值整理成接口入参 */
  const buildPayload = (): GeoConfigUpdate => {
    const values = form.getFieldsValue(true) as GeoFormValues;
    return {
      enabled: values.enabled,
      provider: values.provider,
      url_template: values.url_template,
      key_param: values.key_param,
      field_country: values.field_country,
      field_country_code: values.field_country_code,
      field_city: values.field_city,
      field_lat: values.field_lat,
      field_lon: values.field_lon,
      success_path: values.success_path,
      success_value: values.success_value,
      coord_order: values.coord_order,
      timeout_seconds: values.timeout_seconds,
      min_interval: values.min_interval,
      cache_seconds: values.cache_seconds,
      // 只有真正输入了新密钥才提交，避免把掩码写回后端
      ...(values.api_key?.trim() ? { api_key: values.api_key.trim() } : {}),
    };
  };

  /** 保存在线解析配置 */
  const handleSave = async () => {
    try {
      await form.validateFields(['url_template', 'provider']);
    } catch {
      return;
    }
    setSaving(true);
    try {
      const result = await saveGeoConfig(buildPayload());
      setConfig(result.config);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  /** 用当前表单配置测试解析一个 IP */
  const handleTest = async () => {
    const ip = testIp.trim();
    if (!ip) {
      message.warning('请先填写要测试的 IP');
      return;
    }
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testGeoConfig({
        ip,
        config: buildPayload(),
        force_online: skipOffline,
      });
      setTestResult(result);
      if (result.ok) {
        message.success(
          result.source === 'offline' ? '命中本地离线库' : '在线接口解析成功',
        );
      } else {
        message.warning(result.message);
      }
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setTesting(false);
    }
  };

  const statusTag = config?.ready ? (
    <Tag color="green">已启用</Tag>
  ) : (
    <Tag color="default">未启用</Tag>
  );

  return (
    <Card
      size="small"
      loading={loading}
      className="settings-card"
      title={
        <Space>
          <GlobalOutlined />
          在线 IP 解析
          {statusTag}
        </Space>
      }
      extra={
        <Space>
          <Button size="small" onClick={load}>
            重新读取
          </Button>
          <Button size="small" type="primary" loading={saving} onClick={handleSave}>
            保存
          </Button>
        </Space>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message="解析顺序：本地离线库优先；没有离线库或未命中时才走这里配置的在线接口。"
        description="接口请求会把攻击源 IP 发给第三方服务，敏感环境请用自建接口或直接使用离线库。"
      />

      <Form form={form} layout="vertical" component={false}>
        <Form.Item
          name="enabled"
          label="启用在线解析"
          valuePropName="checked"
          extra="关闭后完全不做联网查询（已解析过的结果仍会保留到缓存过期）。"
        >
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>

        <Form.Item
          name="provider"
          label="接口类型"
          extra={enabled === false ? '当前已关闭，修改后开启才会生效。' : undefined}
        >
          <Select
            onChange={handleProviderChange}
            options={providers.map((item) => ({ value: item.name, label: item.label }))}
          />
        </Form.Item>

        {providerInfo ? (
          <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: -8 }}>
            {providerInfo.note}
          </Typography.Paragraph>
        ) : null}

        <Form.Item
          name="url_template"
          label="请求地址模板"
          rules={[{ required: true, message: '请填写请求地址模板' }]}
          extra="必须包含 {ip}，会被替换成要解析的 IP；如果模板里有 {key}，还会替换成下面的 API Key。"
        >
          <Input placeholder="https://api.example.com/geo?ip={ip}&key={key}" />
        </Form.Item>

        <Form.Item
          name="api_key"
          label="API Key"
          extra={
            config?.api_key_set
              ? `已配置（${config.api_key}），留空表示不修改；要更换请直接输入新值。`
              : '该接口需要密钥时填写（高德必须填）。'
          }
        >
          <Input.Password autoComplete="new-password" placeholder="留空表示不修改" />
        </Form.Item>

        <Collapse
          size="small"
          activeKey={advanced}
          onChange={(keys) => setAdvanced(Array.isArray(keys) ? keys : [keys])}
          items={[
            {
              key: 'fields',
              label: '返回字段映射（接自建接口时按实际 JSON 改）',
              children: (
                <>
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginBottom: 12 }}
                    message="字段路径用点号表示层级，例如 data.location.lat，数组用 list.0.name。留空表示该字段不取。"
                  />
                  <Space size={12} wrap>
                    <Form.Item name="field_country" label="国家名称" style={{ width: 190 }}>
                      <Input placeholder="country" />
                    </Form.Item>
                    <Form.Item name="field_country_code" label="国家代码" style={{ width: 190 }}>
                      <Input placeholder="countryCode" />
                    </Form.Item>
                    <Form.Item name="field_city" label="城市" style={{ width: 190 }}>
                      <Input placeholder="city" />
                    </Form.Item>
                    <Form.Item name="field_lat" label="纬度 / 坐标字段" style={{ width: 190 }}>
                      <Input placeholder="lat" />
                    </Form.Item>
                    <Form.Item name="field_lon" label="经度（可留空）" style={{ width: 190 }}>
                      <Input placeholder="lon" />
                    </Form.Item>
                  </Space>
                  <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
                    经纬度可以分两个字段给，也可以只给一个「纬度,经度」形式的字段（此时经度留空，
                    下面选择对应的顺序）。
                  </Typography.Paragraph>
                  <Row3>
                    <Form.Item name="coord_order" label="坐标顺序" style={{ width: 260 }}>
                      <Select options={COORD_OPTIONS} />
                    </Form.Item>
                    <Form.Item name="success_path" label="成功判定字段" style={{ width: 190 }}>
                      <Input placeholder="status" />
                    </Form.Item>
                    <Form.Item name="success_value" label="成功时的值" style={{ width: 190 }}>
                      <Input placeholder="success" />
                    </Form.Item>
                    <Form.Item name="key_param" label="Key 查询参数名" style={{ width: 190 }}>
                      <Input placeholder="token（模板无 {key} 时生效）" />
                    </Form.Item>
                  </Row3>
                  <Space size={12} wrap>
                    <Form.Item name="timeout_seconds" label="超时（秒）" style={{ width: 130 }}>
                      <InputNumber min={1} max={30} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item
                      name="min_interval"
                      label="请求间隔（秒）"
                      style={{ width: 150 }}
                      extra="0 表示不限制，免费接口建议 ≥ 1.4"
                    >
                      <InputNumber min={0} max={60} step={0.1} style={{ width: '100%' }} />
                    </Form.Item>
                    <Form.Item
                      name="cache_seconds"
                      label="缓存时长（秒）"
                      style={{ width: 150 }}
                      extra="0 表示不缓存"
                    >
                      <InputNumber min={0} max={2592000} style={{ width: '100%' }} />
                    </Form.Item>
                  </Space>
                </>
              ),
            },
          ]}
        />
      </Form>

      <Card size="small" title={<Space><ExperimentOutlined />测试解析</Space>} style={{ marginTop: 12 }}>
        <Space wrap>
          <Input
            value={testIp}
            onChange={(event) => setTestIp(event.target.value)}
            placeholder="输入一个公网 IP"
            style={{ width: 220 }}
          />
          <Button type="primary" loading={testing} onClick={handleTest} icon={<ApiOutlined />}>
            用当前配置测试
          </Button>
          <Space size={6}>
            <Switch size="small" checked={skipOffline} onChange={setSkipOffline} />
            <Typography.Text style={{ fontSize: 12 }}>跳过本地离线库</Typography.Text>
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            测试不会保存配置，也不会写入缓存。
          </Typography.Text>
        </Space>
        {testResult ? (
          <div style={{ marginTop: 12 }}>
            <Alert
              type={testResult.ok ? 'success' : 'error'}
              showIcon
              message={
                <Space size={8}>
                  <span>{testResult.message}</span>
                  {testResult.source ? (
                    <Tag color={testResult.source === 'online' ? 'blue' : 'default'}>
                      {testResult.source === 'online' ? '在线接口' : '本地离线库'}
                    </Tag>
                  ) : null}
                </Space>
              }
              description={testResult.url ? `请求地址：${testResult.url}` : undefined}
            />
            {testResult.geo ? (
              <Descriptions size="small" column={2} style={{ marginTop: 12 }} bordered>
                <Descriptions.Item label="国家">
                  {testResult.geo.country || '-'}
                  {testResult.geo.country_code ? ` (${testResult.geo.country_code})` : ''}
                </Descriptions.Item>
                <Descriptions.Item label="城市">{testResult.geo.city || '-'}</Descriptions.Item>
                <Descriptions.Item label="纬度">{testResult.geo.lat ?? '-'}</Descriptions.Item>
                <Descriptions.Item label="经度">{testResult.geo.lon ?? '-'}</Descriptions.Item>
              </Descriptions>
            ) : null}
            {testResult.raw ? (
              <Collapse
                size="small"
                style={{ marginTop: 12 }}
                items={[
                  {
                    key: 'raw',
                    label: '接口原始返回（用于核对字段路径）',
                    children: (
                      <pre className="raw-block" style={{ maxHeight: 260 }}>
                        {JSON.stringify(testResult.raw, null, 2)}
                      </pre>
                    ),
                  },
                ]}
              />
            ) : null}
          </div>
        ) : null}
      </Card>

      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}>
        离线库：{offlineLoaded ? '已加载（优先使用）' : '未加载'}；在线结果缓存：{cacheSize} 条
        （每条按上面配置的缓存时长过期）。修改接口后会自动清空旧缓存，之前查不到结果的 IP
        会重新查询。
      </Typography.Paragraph>
    </Card>
  );
}

/** 一行放多个表单项的简易容器（避免为了排版引入额外栅格嵌套）。 */
function Row3({ children }: { children: ReactNode }) {
  return <Space size={12} wrap align="start">{children}</Space>;
}
