/**
 * 自动化响应编排：把「条件 → 动作」串成可复用剧本，告警命中后自动处置。
 *
 * 页面分三个标签页：
 *  1. 剧本——列表 + 编辑器（触发条件、动作序列、演练开关）；
 *  2. 执行记录——每次触发的逐动作结果；
 *  3. 动作说明——可用动作与触发条件的口径说明。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Divider,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { usePermissions } from '../components/RequireAuth';
import type { ColumnsType } from 'antd/es/table';
import {
  createPlaybook,
  deletePlaybook,
  fetchPlaybookRuns,
  fetchPlaybooks,
  fetchResponseMeta,
  fetchResponseStats,
  updatePlaybook,
} from '../api/endpoints';
import type { Playbook, PlaybookRun, PlaybookSavePayload } from '../api/types';
import { formatTime } from '../utils/format';

/** 动作执行状态颜色 */
const STATUS_COLORS: Record<string, string> = {
  success: 'green',
  failed: 'red',
  skipped: 'default',
  dry_run: 'blue',
};

/** 动作状态中文 */
const STATUS_LABELS: Record<string, string> = {
  success: '成功',
  failed: '失败',
  skipped: '跳过',
  dry_run: '演练',
};

/** 渲染响应编排页面。 */
export default function Response() {
  const { isAdmin } = usePermissions();
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [runs, setRuns] = useState<PlaybookRun[]>([]);
  const [stats, setStats] = useState<{
    playbooks: number;
    enabled: number;
    runs: number;
    success_rate: number;
  } | null>(null);
  const [actionTypes, setActionTypes] = useState<Array<{ value: string; label: string }>>([]);
  const [triggerTypes, setTriggerTypes] = useState<Array<{ value: string; label: string }>>([]);
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState<Playbook | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [form] = Form.useForm<PlaybookSavePayload>();

  /** 加载全部数据 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [pb, runData, statData, meta] = await Promise.all([
        fetchPlaybooks(),
        fetchPlaybookRuns(50),
        fetchResponseStats(),
        fetchResponseMeta(),
      ]);
      setPlaybooks(pb.items);
      setRuns(runData.items);
      setStats(statData);
      setActionTypes(meta.actions);
      setTriggerTypes(meta.triggers);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  /** 打开编辑器 */
  const openEditor = (playbook: Playbook | null) => {
    setEditing(playbook);
    setEditorOpen(true);
    if (playbook) {
      form.setFieldsValue(playbook);
    } else {
      form.resetFields();
      form.setFieldsValue({
        enabled: true,
        dry_run: true,
        cooldown_seconds: 300,
        stop_on_error: false,
        trigger: {},
        actions: [{ type: 'create_ticket' }],
      });
    }
  };

  /** 保存剧本 */
  const handleSave = async () => {
    const values = await form.validateFields();
    if (!values.actions || values.actions.length === 0) {
      message.warning('请至少配置一个动作');
      return;
    }
    const payload: PlaybookSavePayload = {
      ...values,
      actions: values.actions.filter((item) => item && item.type),
    };
    const action = editing ? updatePlaybook(editing.id, payload) : createPlaybook(payload);
    action
      .then(() => {
        message.success(editing ? '剧本已更新' : '剧本已创建');
        setEditorOpen(false);
        setEditing(null);
        form.resetFields();
        load();
      })
      .catch(() => undefined);
  };

  /** 快捷启停 */
  const toggleEnabled = (playbook: Playbook, enabled: boolean) => {
    updatePlaybook(playbook.id, { ...playbook, enabled })
      .then(() => {
        message.success(enabled ? '剧本已启用' : '剧本已停用');
        load();
      })
      .catch(() => undefined);
  };

  /** 剧本表格列 */
  const playbookColumns: ColumnsType<Playbook> = [
    {
      title: '剧本',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (value: string, record) => (
        <Space size={6} direction="vertical">
          <Space size={6}>
            <Typography.Text strong>{value}</Typography.Text>
            {record.dry_run ? (
              <Tooltip title="演练模式：只记录将要执行的动作，不真正下发">
                <Tag color="blue">演练</Tag>
              </Tooltip>
            ) : null}
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.description || '-'}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '触发条件',
      key: 'trigger',
      width: 220,
      render: (_value, record) => {
        const trigger = record.trigger ?? {};
        const parts: string[] = [];
        if (trigger.min_risk_level) parts.push(`≥${trigger.min_risk_level}`);
        if (trigger.min_risk_score) parts.push(`风险分≥${trigger.min_risk_score}`);
        if (trigger.severity?.length) parts.push(`等级 ${trigger.severity.join('/')}`);
        if (trigger.only_realtime) parts.push('仅实时');
        return parts.length > 0 ? <Tag>{parts.join(' · ')}</Tag> : <Tag>全部告警</Tag>;
      },
    },
    {
      title: '动作',
      key: 'actions',
      width: 220,
      render: (_value, record) => (
        <Space size={2} wrap>
          {record.actions.map((action, index) => (
            <Tag key={`${action.type}-${index}`} color="geekblue">
              {actionTypes.find((item) => item.value === action.type)?.label ?? action.type}
            </Tag>
          ))}
        </Space>
      ),
    },
    {
      title: '冷却',
      dataIndex: 'cooldown_seconds',
      key: 'cooldown',
      width: 90,
      render: (value: number) => (value > 0 ? `${value} 秒` : '无'),
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (value: boolean, record) => (
        <Switch size="small" checked={value} onChange={(checked) => toggleEnabled(record, checked)} />
      ),
    },
    {
      title: '操作',
      key: 'actions2',
      width: 100,
      fixed: 'right',
      render: (_value, record) =>
        isAdmin ? (
          <Space size={4}>
            <Tooltip title="编辑">
              <Button size="small" icon={<EditOutlined />} onClick={() => openEditor(record)} />
            </Tooltip>
            <Popconfirm
              title={`删除剧本「${record.name}」？`}
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => {
                deletePlaybook(record.id)
                  .then(() => {
                    message.success('剧本已删除');
                    load();
                  })
                  .catch(() => undefined);
              }}
            >
              <Tooltip title="删除">
                <Button size="small" danger icon={<DeleteOutlined />} />
              </Tooltip>
            </Popconfirm>
          </Space>
        ) : (
          <Typography.Text type="secondary">只读</Typography.Text>
        ),
    },
  ];

  /** 执行记录列 */
  const runColumns: ColumnsType<PlaybookRun> = [
    {
      title: '时间',
      dataIndex: 'started_at',
      key: 'started_at',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    { title: '剧本', dataIndex: 'playbook_name', key: 'playbook_name', width: 160, ellipsis: true },
    {
      title: '告警',
      key: 'alert',
      width: 200,
      render: (_value, record) => (
        <Space size={4} direction="vertical">
          <Typography.Text ellipsis style={{ maxWidth: 190, fontSize: 12 }}>
            {record.rule_name || '-'}
          </Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {record.host || '-'} {record.src_ip ? `· ${record.src_ip}` : ''}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '执行结果',
      key: 'results',
      render: (_value, record) => (
        <Space size={2} wrap>
          {record.results.map((item) => (
            <Tooltip key={item.index} title={item.message || item.type}>
              <Tag color={STATUS_COLORS[item.status]}>
                {actionTypes.find((a) => a.value === item.type)?.label ?? item.type}·{STATUS_LABELS[item.status]}
              </Tag>
            </Tooltip>
          ))}
        </Space>
      ),
    },
    {
      title: '状态',
      key: 'state',
      width: 100,
      render: (_value, record) =>
        record.failed > 0 ? (
          <Tag color="red">部分失败</Tag>
        ) : record.dry_run ? (
          <Tag color="blue">演练</Tag>
        ) : (
          <Tag color="green">成功</Tag>
        ),
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">自动化响应编排</h2>
          <div className="page-subtitle">
            把「触发条件 → 处置动作」串成剧本；告警命中后自动封禁、建单、通知，无需人工介入
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => openEditor(null)}>
              新建剧本
            </Button>
          ) : null}
        </div>
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="剧本总数" value={stats?.playbooks ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="已启用" value={stats?.enabled ?? 0} valueStyle={{ color: '#52c41a' }} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="执行次数" value={stats?.runs ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic
              title="执行成功率"
              value={stats?.success_rate ?? 0}
              suffix="%"
              valueStyle={{ color: (stats?.success_rate ?? 100) >= 90 ? '#52c41a' : '#faad14' }}
            />
          </Card>
        </Col>
      </Row>

      <Card>
        <Tabs
          items={[
            {
              key: 'playbooks',
              label: `剧本（${playbooks.length}）`,
              children: (
                <>
                  <Alert
                    type="warning"
                    showIcon
                    style={{ marginBottom: 12 }}
                    message="新剧本默认处于「演练模式」且未启用"
                    description="演练模式只记录将要执行的动作、不真正下发。确认逻辑无误后再关闭演练并启用，避免误封禁生产流量。"
                  />
                  <Table<Playbook>
                    rowKey="id"
                    size="small"
                    loading={loading}
                    columns={playbookColumns}
                    dataSource={playbooks}
                    scroll={{ x: 1100 }}
                    pagination={false}
                  />
                </>
              ),
            },
            {
              key: 'runs',
              label: `执行记录（${runs.length}）`,
              children: (
                <Table<PlaybookRun>
                  rowKey="id"
                  size="small"
                  loading={loading}
                  columns={runColumns}
                  dataSource={runs}
                  scroll={{ x: 1100 }}
                  pagination={{ pageSize: 20, hideOnSinglePage: true }}
                  expandable={{
                    expandedRowRender: (record) => (
                      <Space direction="vertical" size={6} style={{ width: '100%' }}>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          触发原因：{record.trigger_reason}
                        </Typography.Text>
                        {record.results.map((item) => (
                          <Space key={item.index} size={8}>
                            <Tag color={STATUS_COLORS[item.status]}>{STATUS_LABELS[item.status]}</Tag>
                            <Typography.Text strong>
                              {actionTypes.find((a) => a.value === item.type)?.label ?? item.type}
                            </Typography.Text>
                            <Typography.Text>{item.message || '-'}</Typography.Text>
                          </Space>
                        ))}
                      </Space>
                    ),
                  }}
                  locale={{ emptyText: '还没有执行记录：告警命中剧本后会出现在这里' }}
                />
              ),
            },
            {
              key: 'help',
              label: '动作说明',
              children: (
                <>
                  <div className="section-label">可用动作</div>
                  <Table
                    rowKey="value"
                    size="small"
                    pagination={false}
                    dataSource={actionTypes}
                    columns={[
                      { title: '动作', dataIndex: 'label', key: 'label', width: 260 },
                      {
                        title: '配置项',
                        key: 'params',
                        render: (_value, record) => (
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            {record.value === 'ban_ip'
                              ? 'seconds（封禁秒数，默认取防火墙配置）'
                              : record.value === 'create_ticket'
                                ? 'priority（优先级）、assignee（处理人）'
                                : record.value === 'tag_alert'
                                  ? 'tags（要追加的标签）'
                                  : record.value === 'webhook'
                                    ? 'url（外部回调地址）'
                                    : record.value === 'close_alert'
                                      ? 'comment（关闭备注）'
                                      : record.value === 'wait'
                                        ? 'seconds（最多 300 秒）'
                                        : '无'}
                          </Typography.Text>
                        ),
                      },
                    ]}
                  />

                  <div className="section-label">触发条件</div>
                  <Table
                    rowKey="value"
                    size="small"
                    pagination={false}
                    dataSource={triggerTypes}
                    columns={[
                      { title: '条件', dataIndex: 'label', key: 'label', width: 260 },
                      { title: '字段', dataIndex: 'value', key: 'value' },
                    ]}
                  />

                  <Divider />
                  <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
                    <ul style={{ paddingInlineStart: 20, lineHeight: 2 }}>
                      <li>
                        <strong>动作按顺序执行</strong>；默认单个动作失败不中断后续动作，
                        勾选「失败即停止」后则后续动作标记为跳过——避免封禁失败导致工单也开不出来。
                      </li>
                      <li>
                        <strong>冷却期</strong>：同一剧本 + 同规则 + 同主机在冷却期内只执行一次，
                        防止攻击持续时反复封禁、反复建单。
                      </li>
                      <li>
                        <strong>幂等</strong>：同一告警已有未关闭工单时，建单动作会跳过而不是重复开单。
                      </li>
                      <li>
                        <strong>只处理新告警</strong>：剧本在告警首次产生时触发；
                        合并到已有告警的后续命中不再重复触发。
                      </li>
                    </ul>
                  </Typography.Paragraph>
                </>
              ),
            },
          ]}
        />
      </Card>

      <Modal
        open={editorOpen}
        title={editing ? `编辑剧本 · ${editing.name}` : '新建剧本'}
        okText="保存"
        cancelText="取消"
        width={760}
        onOk={handleSave}
        onCancel={() => {
          setEditorOpen(false);
          setEditing(null);
        }}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item
                name="id"
                label="剧本 ID"
                rules={[
                  { required: true, message: '请填写 ID' },
                  { pattern: /^[a-z0-9][a-z0-9_-]{1,63}$/, message: '小写字母、数字或中划线' },
                ]}
              >
                <Input disabled={Boolean(editing)} placeholder="如 auto-ban-critical" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="name" label="名称" rules={[{ required: true, message: '请填写名称' }]}>
                <Input placeholder="如 严重告警自动封禁" maxLength={128} />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="description" label="说明">
            <Input.TextArea rows={2} maxLength={1000} />
          </Form.Item>

          <Divider orientation="left" plain>
            触发条件
          </Divider>
          <Row gutter={12}>
            <Col span={8}>
              <Form.Item name={['trigger', 'min_risk_level']} label="最低风险等级">
                <Select
                  allowClear
                  placeholder="不限"
                  options={[
                    { value: 'low', label: '低危' },
                    { value: 'medium', label: '中危' },
                    { value: 'high', label: '高危' },
                    { value: 'critical', label: '严重' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name={['trigger', 'min_risk_score']} label="最低风险分">
                <InputNumber min={0} style={{ width: '100%' }} placeholder="不限" />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item name={['trigger', 'only_realtime']} label="仅实时告警" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>

          <Divider orientation="left" plain>
            动作（按顺序执行）
          </Divider>
          <Form.List name="actions" initialValue={[{ type: 'create_ticket' }]}>
            {(fields, { add, remove }) => (
              <>
                {fields.map((field) => (
                  <Space key={field.key} align="start" style={{ display: 'flex', marginBottom: 8 }}>
                    <Form.Item
                      {...field}
                      name={[field.name, 'type']}
                      rules={[{ required: true, message: '选择动作' }]}
                      style={{ marginBottom: 0 }}
                    >
                      <Select style={{ width: 200 }} options={actionTypes} placeholder="选择动作" />
                    </Form.Item>
                    <Form.Item {...field} name={[field.name, 'seconds']} style={{ marginBottom: 0 }}>
                      <InputNumber placeholder="秒" min={0} max={86400} style={{ width: 90 }} />
                    </Form.Item>
                    <Form.Item {...field} name={[field.name, 'priority']} style={{ marginBottom: 0 }}>
                      <Select
                        allowClear
                        placeholder="优先级"
                        style={{ width: 100 }}
                        options={[
                          { value: 'critical', label: '紧急' },
                          { value: 'high', label: '高' },
                          { value: 'medium', label: '中' },
                          { value: 'low', label: '低' },
                        ]}
                      />
                    </Form.Item>
                    <Form.Item {...field} name={[field.name, 'assignee']} style={{ marginBottom: 0 }}>
                      <Input placeholder="处理人" style={{ width: 100 }} />
                    </Form.Item>
                    <Form.Item {...field} name={[field.name, 'tags']} style={{ marginBottom: 0 }}>
                      <Select mode="tags" placeholder="标签" style={{ minWidth: 120 }} />
                    </Form.Item>
                    <Form.Item {...field} name={[field.name, 'url']} style={{ marginBottom: 0 }}>
                      <Input placeholder="Webhook 地址" style={{ width: 160 }} />
                    </Form.Item>
                    <Button
                      danger
                      type="text"
                      icon={<DeleteOutlined />}
                      onClick={() => remove(field.name)}
                    />
                  </Space>
                ))}
                <Button type="dashed" block icon={<PlusOutlined />} onClick={() => add({ type: 'notify' })}>
                  添加动作
                </Button>
              </>
            )}
          </Form.List>

          <Divider orientation="left" plain>
            执行策略
          </Divider>
          <Row gutter={12}>
            <Col span={6}>
              <Form.Item name="dry_run" label="演练模式" valuePropName="checked" tooltip="只记录不执行">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="stop_on_error" label="失败即停止" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="cooldown_seconds" label="冷却期（秒）">
                <InputNumber min={0} max={86400} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item name="enabled" label="启用" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </div>
  );
}