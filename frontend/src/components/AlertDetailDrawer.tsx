/** 告警详情抽屉：展示告警全部字段、原始日志样本与地理位置，并支持状态流转与 AI 研判。 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert as AlertBanner,
  Button,
  Descriptions,
  Divider,
  Drawer,
  Empty,
  List,
  Popconfirm,
  Select,
  Space,
  Spin,
  Tag,
  Typography,
  message,
} from 'antd';
import { BulbOutlined, RobotOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import {
  analyzeAlert,
  banAlertSource,
  fetchAlertAnalysis,
  fetchAlertFirewall,
  unbanAlertSource,
  updateAlert,
} from '../api/endpoints';
import type {
  AIAnalysisResult,
  Alert,
  AlertFirewallState,
  AlertStatus,
} from '../api/types';
import { formatTime } from '../utils/format';
import SeverityTag from './SeverityTag';

/** 告警状态 -> 中文文案 */
export const STATUS_LABELS: Record<AlertStatus, string> = {
  open: '未处理',
  acknowledged: '已处理',
  closed: '已关闭',
};

/** 告警状态 -> 标签颜色 */
export const STATUS_COLORS: Record<AlertStatus, string> = {
  open: 'red',
  acknowledged: 'gold',
  closed: 'default',
};

/** 封禁时长预设（与后端 ban_seconds 的 60~2592000 约束一致） */
const BAN_DURATION_OPTIONS = [
  { value: 600, label: '10 分钟' },
  { value: 1800, label: '30 分钟' },
  { value: 3600, label: '1 小时' },
  { value: 21600, label: '6 小时' },
  { value: 86400, label: '1 天' },
  { value: 604800, label: '7 天' },
];

/** 抽屉属性 */
interface AlertDetailDrawerProps {
  /** 是否可见 */
  open: boolean;
  /** 当前展示的告警 */
  alert: Alert | null;
  /** 详情加载中 */
  loading?: boolean;
  /** 关闭回调 */
  onClose: () => void;
  /** 状态更新成功后的回调（用于刷新列表） */
  onUpdated: () => void;
}

/** 渲染告警详情抽屉。 */
export default function AlertDetailDrawer({
  open,
  alert,
  loading,
  onClose,
  onUpdated,
}: AlertDetailDrawerProps) {
  const [submitting, setSubmitting] = useState(false);
  // ---- AI 研判 ----
  const [analysis, setAnalysis] = useState<AIAnalysisResult | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  // ---- 源 IP 封禁 ----
  const [firewallState, setFirewallState] = useState<AlertFirewallState | null>(null);
  const [banLoading, setBanLoading] = useState(false);
  const [banSeconds, setBanSeconds] = useState(3600);

  /** 打开抽屉时读取该告警源 IP 的封禁状态 */
  useEffect(() => {
    if (!open || !alert?.id || !alert.src_ip) {
      setFirewallState(null);
      return;
    }
    let cancelled = false;
    fetchAlertFirewall(alert.id)
      .then((data) => {
        if (!cancelled) {
          setFirewallState(data);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [open, alert?.id, alert?.src_ip]);

  /** 一键封禁源 IP */
  const handleBan = async () => {
    if (!alert?.id) {
      return;
    }
    setBanLoading(true);
    try {
      const result = await banAlertSource(alert.id, { seconds: banSeconds });
      message.success(result.message);
      setFirewallState(await fetchAlertFirewall(alert.id));
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      if (detail) {
        message.error(detail);
      }
    } finally {
      setBanLoading(false);
    }
  };

  /** 解封源 IP */
  const handleUnban = async () => {
    if (!alert?.id) {
      return;
    }
    setBanLoading(true);
    try {
      const result = await unbanAlertSource(alert.id);
      message.success(result.message);
      setFirewallState(await fetchAlertFirewall(alert.id));
    } catch (error) {
      const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
      if (detail) {
        message.error(detail);
      }
    } finally {
      setBanLoading(false);
    }
  };

  /** 打开抽屉（或切换告警）时读取已有研判结果，不触发新的模型调用 */
  useEffect(() => {
    if (!open || !alert?.id) {
      setAnalysis(null);
      setAnalysisError(null);
      return;
    }
    let cancelled = false;
    setAnalysis(null);
    setAnalysisError(null);
    fetchAlertAnalysis(alert.id)
      .then((data) => {
        if (!cancelled && data.latest) {
          setAnalysis({ ...data.latest, alert_id: data.alert_id, cached: true });
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [open, alert?.id]);

  /** 请求 AI 分析当前这一条告警 */
  const runAnalysis = useCallback(
    async (force: boolean) => {
      if (!alert?.id) {
        return;
      }
      setAnalysisLoading(true);
      setAnalysisError(null);
      try {
        const result = await analyzeAlert(alert.id, force);
        setAnalysis(result);
        message.success(result.cached ? '已展示 10 分钟内的研判结果' : 'AI 研判完成');
      } catch (error) {
        const detail = (error as { response?: { data?: { detail?: string } } })?.response?.data?.detail;
        setAnalysisError(detail || 'AI 分析失败，请检查「系统设置 → AI 分析」中的配置');
      } finally {
        setAnalysisLoading(false);
      }
    },
    [alert?.id],
  );

  /** 变更告警状态并提示结果 */
  const changeStatus = (status: AlertStatus, comment?: string) => {
    if (!alert?.id) {
      return;
    }
    setSubmitting(true);
    updateAlert(alert.id, { status, comment })
      .then(() => {
        message.success(`告警已${comment ? '更新备注并' : ''}标记为${STATUS_LABELS[status]}`);
        onUpdated();
      })
      .catch(() => undefined)
      .finally(() => setSubmitting(false));
  };

  /** 渲染状态操作按钮 */
  const renderActions = () => {
    if (!alert) {
      return null;
    }
    return (
      <Space>
        <Button
          type="primary"
          size="small"
          loading={submitting}
          disabled={alert.status === 'acknowledged'}
          onClick={() => changeStatus('acknowledged', '已确认')}
        >
          标记已处理
        </Button>
        <Button
          size="small"
          loading={submitting}
          disabled={alert.status === 'closed'}
          onClick={() => changeStatus('closed', '已关闭')}
        >
          关闭告警
        </Button>
      </Space>
    );
  };

  return (
    <Drawer
      title={alert ? `告警详情：${alert.rule_name}` : '告警详情'}
      width={720}
      open={open}
      onClose={onClose}
      destroyOnClose
      extra={renderActions()}
    >
      {alert ? (
        <>
          <Descriptions column={2} size="small" bordered>
            <Descriptions.Item label="告警 ID" span={2}>
              <Typography.Text copyable>{alert.id || '-'}</Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="严重等级">
              <SeverityTag severity={alert.severity} />
            </Descriptions.Item>
            <Descriptions.Item label="处理状态">
              <Tag color={STATUS_COLORS[alert.status]}>{STATUS_LABELS[alert.status]}</Tag>
            </Descriptions.Item>
            <Descriptions.Item label="规则 ID">{alert.rule_id}</Descriptions.Item>
            <Descriptions.Item label="关联次数">{alert.count}</Descriptions.Item>
            <Descriptions.Item label="源 IP">{alert.src_ip || '-'}</Descriptions.Item>
            <Descriptions.Item label="目标 IP">{alert.dst_ip || '-'}</Descriptions.Item>
            <Descriptions.Item label="受影响主机">{alert.host || '-'}</Descriptions.Item>
            <Descriptions.Item label="关联用户">{alert.user || '-'}</Descriptions.Item>
            <Descriptions.Item label="首次发现">{formatTime(alert.first_seen)}</Descriptions.Item>
            <Descriptions.Item label="最近发现">{formatTime(alert.last_seen)}</Descriptions.Item>
            <Descriptions.Item label="创建时间">{formatTime(alert.created_at)}</Descriptions.Item>
            <Descriptions.Item label="更新时间">{formatTime(alert.updated_at)}</Descriptions.Item>
            <Descriptions.Item label="分组标识" span={2}>
              {alert.group_key || '-'}
            </Descriptions.Item>
            <Descriptions.Item label="地理位置" span={2}>
              {alert.geo
                ? [alert.geo.country, alert.geo.country_code, alert.geo.city].filter(Boolean).join(' / ') ||
                  '未知'
                : '无地理位置数据'}
              {alert.geo?.lat != null && alert.geo?.lon != null
                ? `（${alert.geo.lat}, ${alert.geo.lon}）`
                : ''}
            </Descriptions.Item>
            <Descriptions.Item label="处理备注" span={2}>
              {alert.ack_comment || '-'}
            </Descriptions.Item>
          </Descriptions>

          <Divider orientation="left">告警描述</Divider>
          <Typography.Paragraph style={{ marginBottom: 0 }}>
            {alert.description || '无描述'}
          </Typography.Paragraph>

          <Divider orientation="left">标签</Divider>
          {alert.tags && alert.tags.length > 0 ? (
            alert.tags.map((tag) => (
              <Tag key={tag} color="blue">
                {tag}
              </Tag>
            ))
          ) : (
            <Typography.Text type="secondary">无标签</Typography.Text>
          )}

          <Divider orientation="left">处置 · 封禁源 IP</Divider>
          {alert.src_ip ? (
            <Space direction="vertical" style={{ width: '100%' }} size="small">
              <Space wrap>
                <span>
                  源 IP：<Typography.Text code>{alert.src_ip}</Typography.Text>
                </span>
                {firewallState?.banned ? <Tag color="red">已封禁</Tag> : null}
                {firewallState?.dry_run ? (
                  <Tag color="gold">策略为演练模式，手动封禁仍会真实下发</Tag>
                ) : null}
                {firewallState?.provider_label ? (
                  <Tag>{firewallState.provider_label}</Tag>
                ) : null}
              </Space>

              {firewallState?.banned && firewallState.ban ? (
                <>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {firewallState.ban.reason || '无原因'} · 到期 {firewallState.ban.expires_at_text}
                  </Typography.Text>
                  <Button
                    size="small"
                    icon={<SafetyCertificateOutlined />}
                    loading={banLoading}
                    onClick={handleUnban}
                  >
                    解封该 IP
                  </Button>
                </>
              ) : (
                <Space wrap>
                  <Select
                    size="small"
                    value={banSeconds}
                    onChange={setBanSeconds}
                    options={BAN_DURATION_OPTIONS}
                    style={{ width: 110 }}
                  />
                  <Popconfirm
                    title={`确认封禁 ${alert.src_ip}？`}
                    description="会立即在本机防火墙下发阻断规则，该 IP 将无法访问本机。"
                    okText="确认封禁"
                    okButtonProps={{ danger: true }}
                    cancelText="取消"
                    onConfirm={handleBan}
                  >
                    <Button
                      size="small"
                      type="primary"
                      danger
                      icon={<SafetyCertificateOutlined />}
                      loading={banLoading}
                    >
                      封禁源 IP
                    </Button>
                  </Popconfirm>
                  {firewallState && !firewallState.available ? (
                    <Typography.Text type="danger" style={{ fontSize: 12 }}>
                      未探测到可用防火墙，请在系统设置中检查权限
                    </Typography.Text>
                  ) : null}
                </Space>
              )}
            </Space>
          ) : (
            <Typography.Text type="secondary">该告警没有源 IP，无法封禁</Typography.Text>
          )}

          <Divider orientation="left">AI 研判</Divider>
          <Space direction="vertical" style={{ width: '100%' }} size="small">
            <Space wrap>
              <Button
                type="primary"
                icon={<RobotOutlined />}
                loading={analysisLoading}
                onClick={() => runAnalysis(Boolean(analysis))}
              >
                {analysis ? '重新研判' : 'AI 分析这条告警'}
              </Button>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                只把当前这一条告警及其日志样本发送给模型，不会发送全部日志
              </Typography.Text>
            </Space>

            {analysisError ? (
              <AlertBanner type="warning" showIcon message={analysisError} />
            ) : null}

            {analysisLoading && !analysis ? (
              <Spin tip="模型分析中，请稍候…">
                <div style={{ minHeight: 60 }} />
              </Spin>
            ) : null}

            {analysis ? (
              <div className="ai-analysis">
                <div className="ai-analysis__meta">
                  <Tag icon={<BulbOutlined />} color="purple">
                    {analysis.model}
                  </Tag>
                  <span>分析时间：{formatTime(analysis.created_at)}</span>
                  {analysis.operator ? <span>操作人：{analysis.operator}</span> : null}
                  {analysis.cached ? <Tag color="gold">复用历史结果</Tag> : null}
                </div>
                <pre className="raw-block ai-analysis__body">{analysis.content}</pre>
              </div>
            ) : null}
          </Space>

          <Divider orientation="left">原始日志样本</Divider>
          {alert.samples && alert.samples.length > 0 ? (
            <List
              size="small"
              dataSource={alert.samples}
              renderItem={(sample, index) => (
                <List.Item key={`${sample.timestamp}-${index}`} className="sample-item">
                  <div className="sample-item__meta">
                    <span>时间：{formatTime(sample.timestamp)}</span>
                    <span>主机：{sample.host || '-'}</span>
                    <span>源 IP：{sample.src_ip || '-'}</span>
                  </div>
                  <pre className="raw-block">{sample.raw || '（无原始内容）'}</pre>
                </List.Item>
              )}
            />
          ) : (
            <Empty description="暂无原始日志样本" />
          )}
        </>
      ) : (
        <Empty description={loading ? '加载中' : '暂无告警数据'} />
      )}
    </Drawer>
  );
}
