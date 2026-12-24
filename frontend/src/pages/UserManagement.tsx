/**
 * 用户与权限管理：管理员维护账号、角色与「负责主机」范围。
 *
 * 角色：
 * - 管理员 admin：全部权限（系统设置、规则、用户管理等）；
 * - 处置人员 operator：可查看并处置分配给自己负责的主机的数据（告警确认/关闭、建工单、封禁、AI 研判等）；
 * - 只读观察者 viewer：只能查看自己负责主机的数据，不能做任何处置。
 *
 * 非管理员的数据范围由「负责主机」限定：未分配主机时看不到任何数据。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  createAdminUser,
  deleteAdminUser,
  fetchAssets,
  fetchUsers,
  updateAdminUser,
} from '../api/endpoints';
import type { AdminUserInfo, UserRole } from '../api/types';

/** 角色选项与中文文案 */
const ROLE_OPTIONS: { value: UserRole; label: string }[] = [
  { value: 'admin', label: '管理员（全部权限）' },
  { value: 'operator', label: '处置人员（可处置负责主机）' },
  { value: 'viewer', label: '只读观察者（只能查看负责主机）' },
];
const ROLE_LABELS: Record<string, string> = {
  admin: '管理员',
  operator: '处置人员',
  viewer: '只读观察者',
};
const ROLE_COLORS: Record<string, string> = {
  admin: 'geekblue',
  operator: 'green',
  viewer: 'default',
};

/** 表单值 */
interface UserFormValues {
  username: string;
  password?: string;
  role: UserRole;
  display_name?: string;
  email?: string;
  admin_ai?: boolean;
  enabled?: boolean;
  must_change_password?: boolean;
  hosts?: string[];
}

/** 渲染用户与权限管理页面。 */
export default function UserManagement() {
  const [users, setUsers] = useState<AdminUserInfo[]>([]);
  const [hostOptions, setHostOptions] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<AdminUserInfo | null>(null);
  const [form, setForm] = useState<UserFormValues>({
    username: '',
    role: 'operator',
    display_name: '',
    email: '',
    password: '',
    admin_ai: false,
    enabled: true,
    must_change_password: true,
    hosts: [],
  });

  /** 加载账号列表与可选主机（来自资产库） */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchUsers();
      setUsers(data.items);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  /** 加载资产主机名，供分配选择 */
  const loadHosts = useCallback(async () => {
    try {
      const data = await fetchAssets({ page: 1, size: 200 });
      setHostOptions(data.items.map((item) => item.hostname).filter(Boolean));
    } catch {
      // 资产库不可用时不阻塞用户管理
    }
  }, []);

  useEffect(() => {
    load();
    loadHosts();
  }, [load, loadHosts]);

  /** 打开新建弹窗 */
  const openCreate = () => {
    setEditing(null);
    setForm({
      username: '',
      password: '',
      role: 'operator',
      display_name: '',
      email: '',
      admin_ai: false,
      enabled: true,
      must_change_password: true,
      hosts: [],
    });
    setModalOpen(true);
  };

  /** 打开编辑弹窗 */
  const openEdit = (user: AdminUserInfo) => {
    setEditing(user);
    setForm({
      username: user.username,
      password: '',
      role: user.role,
      display_name: user.display_name ?? '',
      email: user.email ?? '',
      admin_ai: Boolean(user.admin_ai),
      enabled: user.enabled,
      must_change_password: user.must_change_password,
      hosts: user.hosts ?? [],
    });
    setModalOpen(true);
  };

  /** 保存（新建或编辑） */
  const handleSave = async () => {
    const username = (form.username || '').trim();
    if (!username) {
      message.warning('请填写用户名');
      return;
    }
    if (!editing && !form.password) {
      message.warning('请填写初始密码');
      return;
    }
    if (form.password && form.password.length < 8) {
      message.warning('密码至少 8 位');
      return;
    }
    setSaving(true);
    try {
      if (editing) {
        await updateAdminUser(editing.username, {
          role: form.role,
          display_name: form.display_name || null,
          email: (form.email || '').trim() || null,
          admin_ai: Boolean(form.admin_ai),
          enabled: form.enabled,
          hosts: form.hosts ?? [],
          ...(form.password ? { password: form.password } : {}),
        });
        message.success(`账号 ${editing.username} 已更新`);
      } else {
        await createAdminUser({
          username,
          password: form.password as string,
          role: form.role,
          display_name: form.display_name || null,
          email: (form.email || '').trim() || null,
          admin_ai: Boolean(form.admin_ai),
          must_change_password: Boolean(form.must_change_password),
          hosts: form.hosts ?? [],
        });
        message.success(`账号 ${username} 已创建`);
      }
      setModalOpen(false);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  /** 删除账号 */
  const handleDelete = async (username: string) => {
    try {
      await deleteAdminUser(username);
      message.success(`账号 ${username} 已删除`);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    }
  };

  const columns: ColumnsType<AdminUserInfo> = useMemo(
    () => [
      {
        title: '用户名',
        dataIndex: 'username',
        key: 'username',
        width: 160,
        render: (value: string, record) => (
          <Space size={6}>
            <Typography.Text strong>{value}</Typography.Text>
            {record.username === 'admin' ? <Tag color="gold">内置</Tag> : null}
          </Space>
        ),
      },
      {
        title: '显示名',
        dataIndex: 'display_name',
        key: 'display_name',
        width: 140,
        render: (value?: string | null) => value || '-',
      },
      {
        title: '角色',
        dataIndex: 'role',
        key: 'role',
        width: 120,
        render: (value: UserRole) => (
          <Tag color={ROLE_COLORS[value] ?? 'default'}>{ROLE_LABELS[value] ?? value}</Tag>
        ),
      },
      {
        title: '负责主机',
        dataIndex: 'hosts',
        key: 'hosts',
        render: (hosts: string[], record) => {
          if (record.role === 'admin') {
            return <Typography.Text type="secondary">全部主机（不受限）</Typography.Text>;
          }
          if (!hosts || hosts.length === 0) {
            return <Typography.Text type="secondary">未分配（看不到任何主机数据）</Typography.Text>;
          }
          const shown = hosts.slice(0, 4);
          return (
            <Space size={4} wrap>
              {shown.map((host) => (
                <Tag key={host}>{host}</Tag>
              ))}
              {hosts.length > shown.length ? <Tag>+{hosts.length - shown.length}</Tag> : null}
            </Space>
          );
        },
      },
      {
        title: '状态',
        dataIndex: 'enabled',
        key: 'enabled',
        width: 90,
        render: (value: boolean) => (
          <Tag color={value ? 'green' : 'default'}>{value ? '启用' : '已停用'}</Tag>
        ),
      },
      {
        title: '操作',
        key: 'actions',
        width: 150,
        render: (_value, record) => (
          <Space size={4}>
            <Button size="small" icon={<EditOutlined />} onClick={() => openEdit(record)}>
              编辑
            </Button>
            <Popconfirm
              title={`删除账号 ${record.username}？`}
              description="删除后该账号将无法登录，其负责主机的数据仍保留。"
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              disabled={record.username === 'admin'}
              onConfirm={() => handleDelete(record.username)}
            >
              <Button
                size="small"
                danger
                icon={<DeleteOutlined />}
                disabled={record.username === 'admin'}
              />
            </Popconfirm>
          </Space>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [load],
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">用户与权限</h2>
          <div className="page-subtitle">
            维护账号角色与负责主机：非管理员只能看到并处置分配给自己负责的主机的数据
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>
            刷新
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
            新建账号
          </Button>
        </div>
      </div>

      <div style={{ marginBottom: 16 }}>
        <Alert
          type="info"
          showIcon
          message="角色说明"
          description={
            <div>
              <div>
                <Tag color={ROLE_COLORS.admin}>管理员</Tag>全部权限，含系统设置、规则、用户管理；
              </div>
              <div>
                <Tag color={ROLE_COLORS.operator}>处置人员</Tag>
                可查看并处置负责主机的数据（告警确认/关闭、建工单、封禁源 IP、AI 研判等）；
              </div>
              <div>
                <Tag color={ROLE_COLORS.viewer}>只读观察者</Tag>
                只能查看负责主机的数据，不能做任何处置。
              </div>
            </div>
          }
        />
      </div>

      <Card title="账号列表" size="small">
        <Table<AdminUserInfo>
          rowKey="username"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={users}
          pagination={false}
          scroll={{ x: 900 }}
        />
      </Card>

      <Modal
        title={editing ? `编辑账号：${editing.username}` : '新建账号'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={handleSave}
        confirmLoading={saving}
        okText={editing ? '保存' : '创建'}
        destroyOnClose
        width={560}
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <div>
            <Typography.Text>用户名</Typography.Text>
            <input
              className="ant-input ant-input-outlined"
              style={{ width: '100%', marginTop: 4 }}
              value={form.username}
              disabled={Boolean(editing)}
              placeholder="如 zhangsan（字母数字下划线）"
              maxLength={64}
              onChange={(event) => setForm({ ...form, username: event.target.value })}
            />
          </div>
          <div>
            <Typography.Text>{editing ? '重置密码（留空则不修改）' : '初始密码'}</Typography.Text>
            <input
              className="ant-input ant-input-outlined"
              type="password"
              style={{ width: '100%', marginTop: 4 }}
              value={form.password || ''}
              placeholder="至少 8 位"
              maxLength={128}
              onChange={(event) => setForm({ ...form, password: event.target.value })}
            />
          </div>
          <div>
            <Typography.Text>角色</Typography.Text>
            <Select
              style={{ width: '100%', marginTop: 4 }}
              value={form.role}
              options={ROLE_OPTIONS}
              onChange={(value: UserRole) => setForm({ ...form, role: value })}
            />
          </div>
          <div>
            <Typography.Text>显示名</Typography.Text>
            <input
              className="ant-input ant-input-outlined"
              style={{ width: '100%', marginTop: 4 }}
              value={form.display_name || ''}
              placeholder="可选，用于界面展示"
              maxLength={64}
              onChange={(event) => setForm({ ...form, display_name: event.target.value })}
            />
          </div>
          <div>
            <Typography.Text>邮箱（接收负责主机的告警邮件）</Typography.Text>
            <input
              className="ant-input ant-input-outlined"
              type="email"
              style={{ width: '100%', marginTop: 4 }}
              value={form.email || ''}
              placeholder="可选，如 zhangsan@example.com"
              maxLength={128}
              onChange={(event) => setForm({ ...form, email: event.target.value })}
            />
            <div style={{ marginTop: 4 }}>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                告警邮件渠道会额外抄送该主机负责账号的邮箱（与渠道里配置的收件人合并）。
              </Typography.Text>
            </div>
          </div>
          <div>
            <Space size={8}>
              <Typography.Text>可使用管理员 AI</Typography.Text>
              <Switch
                checked={Boolean(form.admin_ai)}
                onChange={(checked) => setForm({ ...form, admin_ai: checked })}
              />
            </Space>
            <div style={{ marginTop: 4 }}>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                开启后该账号在未配置个人 API 时，可以使用管理员在「系统设置 → AI 分析」配置的 API；
                关闭则只能用自己「我的 AI 配置」里的 API。
              </Typography.Text>
            </div>
          </div>
          {form.role !== 'admin' ? (
            <div>
              <Typography.Text>负责主机</Typography.Text>
              <Select
                mode="tags"
                style={{ width: '100%', marginTop: 4 }}
                value={form.hosts}
                placeholder="从资产中选择，或直接输入主机名回车"
                options={hostOptions.map((host) => ({ label: host, value: host }))}
                onChange={(value: string[]) => setForm({ ...form, hosts: value })}
                allowClear
              />
              <div style={{ marginTop: 4 }}>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  不选任何主机时，该账号登录后看不到任何主机数据；管理员不受此限制。
                </Typography.Text>
              </div>
            </div>
          ) : null}
          {editing ? (
            <>
              <Space size={8}>
                <Typography.Text>启用账号</Typography.Text>
                <Switch
                  checked={Boolean(form.enabled)}
                  onChange={(checked) => setForm({ ...form, enabled: checked })}
                />
              </Space>
              <div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  停用后该账号无法登录，已签发的登录令牌立即失效。
                </Typography.Text>
              </div>
            </>
          ) : (
            <Space size={8}>
              <Typography.Text>要求首次登录时修改密码</Typography.Text>
              <Switch
                checked={Boolean(form.must_change_password)}
                onChange={(checked) => setForm({ ...form, must_change_password: checked })}
              />
            </Space>
          )}
        </Space>
      </Modal>
    </div>
  );
}
