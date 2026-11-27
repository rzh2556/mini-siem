/**
 * 系统设置页：按主题分标签页组织运行参数、防火墙联动、AI 分析与数据维护。
 *
 * 保存采用「只提交改动项」的方式，避免把未修改的令牌等字段整体回写。
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd';
import { ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import { SEVERITY_OPTIONS } from '../api/constants';
import AISettingsCard from '../components/AISettingsCard';
import AuditLogCard from '../components/AuditLogCard';
import FirewallSettingsCard from '../components/FirewallSettingsCard';
import GeoSettingsCard from '../components/GeoSettingsCard';
import NotifySettingsCard from '../components/NotifySettingsCard';
import {
  fetchSettings,
  fetchSystemInfo,
  purgeAlerts,
  purgeLogs,
  regenerateAgentToken,
  saveSettings,
} from '../api/endpoints';
import type { EditableSettings, ReadOnlySettings, SystemInfo } from '../api/types';

/** 日志级别选项 */
const LOG_LEVEL_OPTIONS = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'].map((value) => ({
  label: value,
  value,
}));

/** 使用共享 Form 的标签页（保存按钮只在这些页出现） */
const FORM_TABS = new Set(['ingest', 'detection', 'geoip']);

/** 全部设置分区（与地址栏 hash 对应） */
const SETTING_TABS = [
  'overview',
  'ingest',
  'detection',
  'firewall',
  'geoip',
  'ai',
  'maintenance',
];

/** 字节数转可读文本。 */
function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KB', 'MB', 'GB'];
  let value = bytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < units.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }
  return `${value.toFixed(value >= 10 || unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
}

/** 秒数转运行时长（天/小时/分钟）。 */
function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const parts: string[] = [];
  if (days) {
    parts.push(`${days} 天`);
  }
  if (hours) {
    parts.push(`${hours} 小时`);
  }
  if (minutes || parts.length === 0) {
    parts.push(`${minutes} 分钟`);
  }
  return parts.join(' ');
}

/** 比较两个表单值是否等价（数组按内容比较）。 */
function isSameValue(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) {
    return JSON.stringify(left ?? []) === JSON.stringify(right ?? []);
  }
  if (left === '' || left === undefined || left === null) {
    return right === '' || right === undefined || right === null;
  }
  return left === right;
}

/** 渲染系统设置后台页面。 */
export default function AdminSettings() {
  const [form] = Form.useForm<EditableSettings>();
  // 自动采集开关：关闭后隐藏 Agent 令牌等采集配置（未加载时按开启处理，避免闪烁）
  const agentIngestEnabled =
    Form.useWatch<boolean | undefined>('agent_ingest_enabled', form) ?? true;
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [readOnly, setReadOnly] = useState<ReadOnlySettings | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [purging, setPurging] = useState(false);
  const [purgingAlerts, setPurgingAlerts] = useState(false);
  // 当前标签页与地址栏 #hash 同步，便于直接分享到某个设置分区
  const [activeTab, setActiveTab] = useState<string>(() => {
    const hash = window.location.hash.replace('#', '');
    return SETTING_TABS.includes(hash) ? hash : 'overview';
  });
  // 上次从后端加载的参数，用于计算改动项
  const baselineRef = useRef<EditableSettings | null>(null);

  /** 加载系统信息与全部配置 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [settingsResult, infoResult] = await Promise.all([fetchSettings(), fetchSystemInfo()]);
      form.setFieldsValue(settingsResult.editable);
      baselineRef.current = { ...settingsResult.editable };
      setReadOnly(settingsResult.read_only);
      setInfo(infoResult);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    load();
  }, [load]);

  /** 保存运行参数：只提交真正改动过的字段 */
  const handleSave = async () => {
    // 校验失败会 reject（不是异常业务错误），必须自己接住，否则变成 unhandled rejection
    try {
      await form.validateFields();
    } catch {
      message.warning('请检查表单中标记为红字的必填项');
      return;
    }
    const values = form.getFieldsValue(true) as EditableSettings;
    const baseline = baselineRef.current;
    const payload: Partial<EditableSettings> = {};
    (Object.keys(values) as (keyof EditableSettings)[]).forEach((key) => {
      const next = values[key];
      const prev = baseline ? baseline[key] : undefined;
      if (!isSameValue(next, prev)) {
        Object.assign(payload, { [key]: next });
      }
    });
    if (Object.keys(payload).length === 0) {
      message.info('没有需要保存的修改');
      return;
    }
    setSaving(true);
    try {
      const result = await saveSettings(payload);
      message.success(result.message);
      form.setFieldsValue(result.editable);
      baselineRef.current = { ...result.editable };
      setInfo(await fetchSystemInfo());
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  /** 重新生成 Agent 采集令牌 */
  const handleRegenerateAgentToken = async () => {
    const result = await regenerateAgentToken();
    form.setFieldValue('agent_token', result.agent_token);
    if (baselineRef.current) {
      baselineRef.current = { ...baselineRef.current, agent_token: result.agent_token };
    }
    message.success('Agent 采集令牌已重新生成，请同步更新各 Agent 配置');
  };

  /** 清空全部日志与上传批次记录（不可恢复，不影响告警） */
  const handlePurgeLogs = async () => {
    setPurging(true);
    try {
      const result = await purgeLogs();
      message.success(`已清空 ${result.deleted} 条日志`);
      setInfo(await fetchSystemInfo());
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setPurging(false);
    }
  };

  /** 清空全部告警及其 AI 研判结果（不可恢复，不影响日志） */
  const handlePurgeAlerts = async () => {
    setPurgingAlerts(true);
    try {
      const result = await purgeAlerts();
      const suffix = result.analyses ? `，同时清理 ${result.analyses} 条 AI 研判记录` : '';
      message.success(`已清空 ${result.deleted} 条告警${suffix}`);
      setInfo(await fetchSystemInfo());
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setPurgingAlerts(false);
    }
  };

  const showSave = FORM_TABS.has(activeTab);

  const overviewTab = (
    <Row gutter={16}>
      <Col xs={24} lg={10}>
        <Card title="系统信息" size="small" style={{ marginBottom: 16 }} loading={loading}>
          {info ? (
            <>
              <Row gutter={16} style={{ marginBottom: 12 }}>
                <Col span={8}>
                  <div className="mini-stat">
                    <div className="mini-stat__title">存储状态</div>
                    <Tag color={info.storage_ok ? 'success' : 'error'} style={{ marginTop: 4 }}>
                      {info.storage_ok ? '正常' : '未连接'}
                    </Tag>
                  </div>
                </Col>
                <Col span={8}>
                  <Statistic
                    title="启用规则"
                    value={info.rules_enabled}
                    suffix={`/ ${info.rules_loaded}`}
                  />
                </Col>
                <Col span={8}>
                  <Statistic title="运行时长" value={formatUptime(info.uptime_seconds)} />
                </Col>
              </Row>
              <Descriptions column={1} size="small" labelStyle={{ width: 100 }}>
                <Descriptions.Item label="版本">
                  <Space size={6}>
                    <Typography.Text code>v{info.version}</Typography.Text>
                    {info.commit_date ? (
                      <Typography.Text type="secondary">提交于 {info.commit_date}</Typography.Text>
                    ) : null}
                    {info.dirty ? <Tag color="orange">有未提交改动</Tag> : null}
                  </Space>
                </Descriptions.Item>
                <Descriptions.Item label="存储后端">{info.backend}</Descriptions.Item>
                <Descriptions.Item label="主机名">{info.hostname}</Descriptions.Item>
                <Descriptions.Item label="操作系统">{info.platform}</Descriptions.Item>
                <Descriptions.Item label="Python">{info.python}</Descriptions.Item>
                <Descriptions.Item label="业务库占用">
                  {formatBytes(info.business_db_bytes)}
                </Descriptions.Item>
                <Descriptions.Item label="系统库占用">
                  {formatBytes(info.system_db_bytes)}
                </Descriptions.Item>
                <Descriptions.Item label="服务器时间">{info.server_time}</Descriptions.Item>
              </Descriptions>
            </>
          ) : null}
        </Card>
      </Col>
      <Col xs={24} lg={14}>
        <Card title="部署参数（只读，改 .env 后重启生效）" size="small">
          <Descriptions column={1} size="small" labelStyle={{ width: 110 }}>
            <Descriptions.Item label="存储后端">
              {readOnly?.storage_backend ?? '-'}
            </Descriptions.Item>
            <Descriptions.Item label="SQLite 路径">{readOnly?.sqlite_path ?? '-'}</Descriptions.Item>
            <Descriptions.Item label="ES 地址">{readOnly?.es_url ?? '-'}</Descriptions.Item>
            <Descriptions.Item label="前端目录">
              {readOnly?.frontend_dist || '未启用托管'}
            </Descriptions.Item>
            <Descriptions.Item label="规则目录">{readOnly?.rules_dir ?? '-'}</Descriptions.Item>
            <Descriptions.Item label="系统库路径">
              {readOnly?.system_db_path ?? '-'}
            </Descriptions.Item>
            <Descriptions.Item label="管理员账号">
              {readOnly?.admin_username ?? '-'}
            </Descriptions.Item>
            <Descriptions.Item label="登录有效期">
              {readOnly ? `${readOnly.token_expire_hours} 小时` : '-'}
            </Descriptions.Item>
          </Descriptions>
        </Card>
      </Col>
    </Row>
  );

  const ingestTab = (
    <Row gutter={16}>
      <Col xs={24} xl={12}>
        <Card title="日志采集" size="small" style={{ marginBottom: 16 }}>
          <Form.Item
            name="agent_ingest_enabled"
            label="允许 Agent 自动采集日志"
            valuePropName="checked"
            extra={
              agentIngestEnabled
                ? '关闭后采集接口暂停接收上报，本页采集配置自动隐藏；网页与 API 上传不受影响。'
                : '已关闭：Agent 上报一律被拒绝，只能通过网页或 API 手动上传。'
            }
          >
            <Switch checkedChildren="开启" unCheckedChildren="关闭" />
          </Form.Item>

          {agentIngestEnabled ? (
            <>
              <Form.Item
                name="agent_token"
                label="Agent 采集令牌（X-Agent-Token）"
                extra="所有采集 Agent 必须携带此令牌；重新生成后旧令牌立即失效。"
              >
                <Input.Password autoComplete="new-password" />
              </Form.Item>
              <Popconfirm
                title="重新生成 Agent 采集令牌？"
                description="生成后需同步修改每台主机 Agent 的配置，否则上报会被拒绝。"
                okText="确认生成"
                cancelText="取消"
                onConfirm={handleRegenerateAgentToken}
              >
                <Button danger>重新生成 Agent 令牌</Button>
              </Popconfirm>
            </>
          ) : (
            <Alert
              type="info"
              showIcon
              message="自动采集已关闭，Agent 采集配置已隐藏"
              description="打开上面的开关并保存后，再确认各主机上的 Agent 仍在运行。"
            />
          )}

          <Form.Item
            name="api_token"
            label="第三方 API 令牌（可选）"
            style={{ marginTop: 16 }}
            extra="用于脚本或第三方系统以 Bearer 令牌调用查询接口；留空表示仅允许登录后的浏览器访问。"
          >
            <Input.Password
              placeholder="留空表示仅允许登录后的浏览器访问"
              autoComplete="new-password"
            />
          </Form.Item>
        </Card>
      </Col>
      <Col xs={24} xl={12}>
        <Card title="文件上传" size="small" style={{ marginBottom: 16 }}>
          <Form.Item
            name="max_upload_mb"
            label="单文件大小上限"
            extra="超限返回 413；Docker 部署同时受 nginx（500MB）约束。"
          >
            <InputNumber min={1} max={4096} addonAfter="MB" style={{ width: 200 }} />
          </Form.Item>
          <Form.Item
            name="max_upload_lines"
            label="单文件最多解析条数"
            extra="超出部分被丢弃，上传结果会提示已截断的条数。"
          >
            <InputNumber
              min={10000}
              max={2000000}
              step={10000}
              addonAfter="条"
              style={{ width: 220 }}
            />
          </Form.Item>
        </Card>
      </Col>
    </Row>
  );

  const detectionTab = (
    <Card title="检测与降噪" size="small" className="settings-card">
      <Row gutter={16}>
        <Col xs={24} md={8}>
          <Form.Item name="es_retention_days" label="日志保留天数" extra="超期日志自动清理，告警不受影响。">
            <InputNumber min={1} max={3650} addonAfter="天" style={{ width: '100%' }} />
          </Form.Item>
        </Col>
        <Col xs={24} md={8}>
          <Form.Item name="alert_cooldown" label="告警聚合冷却" extra="同规则同分组在窗口内合并为一条。">
            <InputNumber min={0} addonAfter="秒" style={{ width: '100%' }} />
          </Form.Item>
        </Col>
        <Col xs={24} md={8}>
          <Form.Item name="min_alert_severity" label="最低告警等级" extra="低于该等级的命中不产生告警。">
            <Select options={SEVERITY_OPTIONS} />
          </Form.Item>
        </Col>
      </Row>
      <Form.Item
        name="ip_whitelist"
        label="源 IP 白名单"
        extra="英文逗号分隔，仅支持精确 IP；来自这些 IP 的事件不产生告警。"
      >
        <Input placeholder="如 1.2.3.4,5.6.7.8" />
      </Form.Item>
      <Form.Item name="ignore_internal_src" valuePropName="checked" label="忽略内网攻击源">
        <Switch checkedChildren="开启" unCheckedChildren="关闭" />
      </Form.Item>
    </Card>
  );

  const geoipTab = (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <GeoSettingsCard />
      <Card title="GeoIP 离线库与运行参数" size="small" className="settings-card">
        <Form.Item
          name="geoip_db_path"
          label="GeoIP 数据库路径（.mmdb）"
          extra="修改后需重启服务生效；留空则只能依赖上面的在线接口。"
        >
          <Input placeholder="如 geoip/GeoLite2-City.mmdb" />
        </Form.Item>
        <Form.Item
          name="geoip_online_fallback"
          valuePropName="checked"
          label="无本地库时使用在线地理位置查询"
          extra="关闭后在线接口完全不生效，攻击地图将只有离线库能覆盖的 IP。"
        >
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>
        <Form.Item
          name="geoip_offline_only"
          valuePropName="checked"
          label="离线库可用时禁用在线解析"
          extra="避免批量解析时逐个 IP 联网造成卡顿。"
        >
          <Switch checkedChildren="开启" unCheckedChildren="关闭" />
        </Form.Item>
        <Form.Item
          name="geoip_prefer_online"
          label="解析优先级"
          extra="安全态势与攻击地图按该顺序解析 IP；本地库是离线快照，在线接口信息更新但更慢。"
        >
          <Select
            options={[
              { label: '优先本地离线库，未命中再联机（推荐）', value: false },
              { label: '优先在线接口，失败或未取到再回退本地库', value: true },
            ]}
          />
        </Form.Item>
        <Row gutter={16}>
          <Col xs={24} md={8}>
            <Form.Item name="log_level" label="日志级别">
              <Select options={LOG_LEVEL_OPTIONS} />
            </Form.Item>
          </Col>
          <Col xs={24} md={16}>
            <Form.Item
              name="cors_origins"
              label="允许的跨域来源"
              extra="英文逗号分隔；修改后需重启服务生效。"
            >
              <Input placeholder="如 http://localhost:5173" />
            </Form.Item>
          </Col>
        </Row>
      </Card>
    </Space>
  );

  const maintenanceTab = (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card title="数据清理" size="small" className="settings-card">
        <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
          两个操作互不影响且均不可恢复：清空日志只删日志，清空告警只删告警（含对应 AI 研判）。
        </Typography.Paragraph>
        <Space wrap>
          <Popconfirm
            title="确认清空全部日志？"
            description="将永久删除全部日志与上传记录，无法恢复；告警数据不受影响。"
            okText="确认清空"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={handlePurgeLogs}
          >
            <Button danger loading={purging}>
              清空全部日志
            </Button>
          </Popconfirm>
          <Popconfirm
            title="确认清空全部告警？"
            description="将永久删除全部告警及其 AI 研判结果，无法恢复；日志数据不受影响。"
            okText="确认清空"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={handlePurgeAlerts}
          >
            <Button danger loading={purgingAlerts}>
              清空全部告警
            </Button>
          </Popconfirm>
        </Space>
      </Card>
      <Card title="管理员账号" size="small" className="settings-card">
        <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 0 }}>
          修改密码：点击左下角用户名 →「修改密码」。忘记密码时，在服务器 backend 目录执行{' '}
          <Typography.Text code>python reset_admin.py</Typography.Text> 重置。
        </Typography.Paragraph>
      </Card>
    </Space>
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">系统设置</h2>
          <div className="page-subtitle">运行参数、防火墙联动、AI 分析与数据维护</div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>
            刷新
          </Button>
          {showSave ? (
            <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={handleSave}>
              保存修改
            </Button>
          ) : null}
        </div>
      </div>

      <Form form={form} layout="vertical" component={false}>
        <Tabs
          activeKey={activeTab}
          onChange={(key) => {
            setActiveTab(key);
            window.history.replaceState(null, '', `#${key}`);
          }}
          items={[
            { key: 'overview', label: '概览', children: overviewTab },
            { key: 'ingest', label: '采集与上传', children: ingestTab },
            { key: 'detection', label: '检测与降噪', children: detectionTab },
            { key: 'firewall', label: '防火墙封禁', children: <FirewallSettingsCard /> },
            { key: 'geoip', label: 'IP 定位与系统', children: geoipTab },
            { key: 'ai', label: 'AI 分析', children: <AISettingsCard /> },
            { key: 'notify', label: '预警通知', children: <NotifySettingsCard /> },
            { key: 'audit', label: '操作审计', children: <AuditLogCard /> },
            { key: 'maintenance', label: '数据维护', children: maintenanceTab },
          ]}
        />
      </Form>
    </div>
  );
}
