/**
 * 应用整体布局：左侧可折叠导航 + 顶部状态栏（健康状态、当前用户）+ 右侧内容区。
 *
 * 导航按「概览 / 检测 / 配置」分组；小屏下侧边栏收起为抽屉，避免内容被挤压。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Alert,
  Avatar,
  Badge,
  Button,
  Drawer,
  Dropdown,
  Grid,
  Layout,
  Menu,
  Tooltip,
  Typography,
} from 'antd';
import {
  AlertOutlined,
  AuditOutlined,
  BarChartOutlined,
  BgColorsOutlined,
  BookOutlined,
  BugOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  DesktopOutlined,
  FileSearchOutlined,
  GlobalOutlined,
  KeyOutlined,
  RobotOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuOutlined,
  MenuUnfoldOutlined,
  NodeIndexOutlined,
  SafetyCertificateOutlined,
  SafetyOutlined,
  ScheduleOutlined,
  SettingOutlined,
  SlidersOutlined,
  StopOutlined,
  TeamOutlined,
  ThunderboltOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { fetchHealth } from '../api/endpoints';
import { clearToken } from '../api/client';
import ChangePasswordModal from './ChangePasswordModal';
import ThemeStudio from './ThemeStudio';
import { useAuthUser } from './RequireAuth';
import type { HealthResponse } from '../api/types';

/** 导航项定义：key 即路由路径 */
interface NavItem {
  key: string;
  icon: ReactNode;
  label: string;
}

/** 导航分组（adminOnly 表示仅管理员可见） */
const NAV_GROUPS: Array<{ title: string; adminOnly?: boolean; items: NavItem[] }> = [
  {
    title: '概览',
    items: [
      { key: '/', icon: <DashboardOutlined />, label: '仪表盘' },
      { key: '/screen', icon: <DesktopOutlined />, label: '态势大屏' },
      { key: '/map', icon: <GlobalOutlined />, label: '攻击地图' },
    ],
  },
  {
    title: '检测',
    items: [
      { key: '/alerts', icon: <AlertOutlined />, label: '告警中心' },
      { key: '/logs', icon: <FileSearchOutlined />, label: '日志检索' },
      { key: '/trace', icon: <NodeIndexOutlined />, label: '关联溯源' },
    ],
  },
  {
    title: '资产',
    items: [
      { key: '/assets', icon: <DatabaseOutlined />, label: '资产管理' },
      { key: '/vulns', icon: <BugOutlined />, label: '漏洞管理' },
    ],
  },
  {
    title: '运营',
    items: [
      { key: '/tickets', icon: <ScheduleOutlined />, label: '工单中心' },
      { key: '/response', icon: <ThunderboltOutlined />, label: '响应编排' },
      { key: '/silence', icon: <StopOutlined />, label: '告警静默' },
      { key: '/intel', icon: <SafetyOutlined />, label: '威胁情报' },
      { key: '/compliance', icon: <AuditOutlined />, label: '配置合规' },
      { key: '/knowledge', icon: <BookOutlined />, label: '安全知识库' },
      { key: '/reports', icon: <BarChartOutlined />, label: '安全报表' },
    ],
  },
  {
    title: '个人',
    items: [
      { key: '/my-ai', icon: <RobotOutlined />, label: '我的 AI 配置' },
      { key: '/firewall', icon: <SafetyCertificateOutlined />, label: '我的主机防火墙' },
    ],
  },
  {
    title: '配置',
    adminOnly: true,
    items: [
      { key: '/rules', icon: <SlidersOutlined />, label: '规则管理' },
      { key: '/admin', icon: <SettingOutlined />, label: '系统设置' },
      { key: '/users', icon: <TeamOutlined />, label: '用户与权限' },
    ],
  },
];

/** 路由与页面标题映射（用于顶部面包屑） */
const PAGE_TITLES: Record<string, string> = {
  '/': '仪表盘',
  '/map': '攻击地图',
  '/alerts': '告警中心',
  '/logs': '日志检索',
  '/trace': '关联溯源',
  '/assets': '资产管理',
  '/vulns': '漏洞管理',
  '/tickets': '工单中心',
  '/intel': '威胁情报',
  '/compliance': '配置合规',
  '/knowledge': '安全知识库',
  '/reports': '安全报表',
  '/response': '响应编排',
  '/silence': '告警静默',
  '/rules': '规则管理',
  '/admin': '系统设置',
  '/users': '用户与权限',
  '/my-ai': '我的 AI 配置',
  '/firewall': '我的主机防火墙',
  '/screen': '态势大屏',
};

/** 布局属性 */
interface AppLayoutProps {
  /** 右侧内容区 */
  children: ReactNode;
}

/** 渲染应用框架。 */
export default function AppLayout({ children }: AppLayoutProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const screens = Grid.useBreakpoint();
  // 首帧 screens 为空对象，此时按桌面端渲染，避免侧边栏闪烁
  const isMobile = screens.lg === false;

  const [collapsed, setCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthFailed, setHealthFailed] = useState(false);
  // 用户名与是否需要改密均由 RequireAuth 统一拉取一次，这里只读取，不再单独请求 /auth/me
  const authUser = useAuthUser();
  const [mustChangePassword, setMustChangePassword] = useState(
    authUser?.mustChangePassword ?? false,
  );
  const [passwordOpen, setPasswordOpen] = useState(authUser?.mustChangePassword ?? false);
  // 外观面板：配色、主色与背景纹理都在里面调
  const [themeOpen, setThemeOpen] = useState(false);

  /** 拉取后端健康状态 */
  const loadHealth = useCallback(() => {
    fetchHealth()
      .then((data) => {
        setHealth(data);
        setHealthFailed(false);
      })
      .catch(() => {
        setHealth(null);
        setHealthFailed(true);
      });
  }, []);

  // 每 30 秒刷新后端健康状态（顶栏指示灯需要保持新鲜）；登录态失效交给 401 拦截器处理
  useEffect(() => {
    loadHealth();
    const timer = window.setInterval(loadHealth, 30000);
    return () => window.clearInterval(timer);
  }, [loadHealth]);

  // 路由变化时收起移动端抽屉
  useEffect(() => {
    setDrawerOpen(false);
  }, [location.pathname]);

  /** 计算健康状态指示灯的颜色与文案 */
  const healthBadge = () => {
    if (healthFailed) {
      return { status: 'error' as const, text: '后端不可达' };
    }
    if (!health) {
      return { status: 'processing' as const, text: '检测中' };
    }
    if (health.status === 'ok') {
      return { status: 'success' as const, text: '服务正常' };
    }
    return { status: 'warning' as const, text: '存储未连接' };
  };

  const badge = healthBadge();

  /** 选中菜单项：未匹配时停在仪表盘 */
  const selectedKey = useMemo(
    () => (PAGE_TITLES[location.pathname] ? location.pathname : '/'),
    [location.pathname],
  );

  /** 退出登录：清除本地令牌并回到登录页 */
  const handleLogout = () => {
    clearToken();
    navigate('/login', { replace: true });
  };

  const role = authUser?.role ?? 'admin';
  const displayName = authUser?.displayName || authUser?.username || '管理员';
  const roleLabel = role === 'admin' ? '管理员' : role === 'operator' ? '处置人员' : '只读观察者';

  /** 用户下拉菜单 */
  const userMenu = {
    items: [
      {
        key: 'whoami',
        disabled: true,
        label: (
          <span style={{ fontSize: 12 }}>
            {displayName} · {roleLabel}
          </span>
        ),
      },
      { type: 'divider' as const },
      { key: 'password', icon: <KeyOutlined />, label: '修改密码' },
      ...(role === 'admin'
        ? [{ key: 'users', icon: <TeamOutlined />, label: '用户与权限' }]
        : []),
      { type: 'divider' as const },
      { key: 'logout', icon: <LogoutOutlined />, label: '退出登录', danger: true },
    ],
    onClick: ({ key }: { key: string }) => {
      if (key === 'password') {
        setPasswordOpen(true);
      } else if (key === 'users') {
        navigate('/users');
      } else if (key === 'logout') {
        handleLogout();
      }
    },
  };

  /** 侧边导航菜单：按角色过滤分组（配置类仅管理员可见） */
  const menuItems = NAV_GROUPS.filter((group) => !group.adminOnly || role === 'admin').map(
    (group) => ({
      key: group.title,
      type: 'group' as const,
      label: group.title,
      children: group.items.map((item) => ({
        key: item.key,
        icon: item.icon,
        label: <Link to={item.key}>{item.label}</Link>,
      })),
    }),
  );

  const navMenu = (
    <Menu
      mode="inline"
      theme="dark"
      className="app-nav"
      selectedKeys={[selectedKey]}
      items={menuItems}
      inlineIndent={16}
    />
  );

  /** 品牌区（侧边栏与移动端抽屉复用） */
  const brand = (
    <Link to="/" className="app-brand">
      <span className="app-brand__mark">
        <SafetyCertificateOutlined />
      </span>
      <span className="app-brand__text">
        <span className="app-brand__title">Mini SIEM</span>
        <span className="app-brand__subtitle">威胁检测平台</span>
      </span>
    </Link>
  );

  const pageTitle = PAGE_TITLES[location.pathname] ?? '仪表盘';

  return (
    <Layout className="app-layout" hasSider>
      {!isMobile ? (
        <Layout.Sider
          width={248}
          collapsedWidth={78}
          collapsed={collapsed}
          collapsible
          trigger={null}
          className="app-sider"
        >
          <div className="app-sider__inner">
            {brand}
            {navMenu}
            <div className="app-sider__footer">
              <Tooltip title={collapsed ? '展开导航' : '收起导航'} placement="right">
                <Button
                  type="text"
                  block
                  className={`app-sider__collapse${collapsed ? ' app-sider__collapse--mini' : ''}`}
                  icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
                  onClick={() => setCollapsed((value) => !value)}
                >
                  {collapsed ? null : '收起导航'}
                </Button>
              </Tooltip>
              <Typography.Text className="app-sider__version">
                {health ? `v${health.base_version ?? health.version}` : 'v-'}
                {health?.commit ? (
                  <span className="app-sider__commit"> · {health.commit}</span>
                ) : null}
              </Typography.Text>
            </div>
          </div>
        </Layout.Sider>
      ) : null}

      <Layout className="app-main">
        <Layout.Header className="app-topbar">
          <div className="app-topbar__left">
            {isMobile ? (
              <Button
                type="text"
                className="app-topbar__menu"
                icon={<MenuOutlined />}
                onClick={() => setDrawerOpen(true)}
              />
            ) : null}
            <div className="app-topbar__crumb">
              <span className="app-topbar__crumb-root">控制台</span>
              <span className="app-topbar__crumb-sep">/</span>
              <span className="app-topbar__crumb-current">{pageTitle}</span>
            </div>
          </div>

          <div className="app-topbar__right">
            <Tooltip
              title={
                health
                  ? `版本 ${health.version}${
                      health.commit_date ? `（提交于 ${health.commit_date}）` : ''
                    } · 规则 ${health.rules_enabled}/${health.rules_loaded} 启用 · 存储 ${
                      health.backend
                    } ${health.storage ? '已连接' : '未连接'}`
                  : '暂时无法获取后端信息'
              }
            >
              <span className={`app-status app-status--${badge.status}`}>
                <Badge status={badge.status} />
                <span className="app-status__text">{badge.text}</span>
              </span>
            </Tooltip>

            <Tooltip title="外观与配色">
              <button
                type="button"
                className="app-topbar__icon-btn"
                aria-label="外观与配色"
                onClick={() => setThemeOpen(true)}
              >
                <BgColorsOutlined />
              </button>
            </Tooltip>

            <Dropdown menu={userMenu} placement="bottomRight" trigger={['click']}>
              <button type="button" className="app-user" aria-label="账号菜单">
                <Avatar size={28} className="app-user__avatar" icon={<UserOutlined />} />
                <span className="app-user__name">{displayName}</span>
              </button>
            </Dropdown>
          </div>
        </Layout.Header>

        <Layout.Content className="app-content">
          {mustChangePassword ? (
            // 只在「绕过登录页强制改密」的情况下出现（例如令牌是改密前签发的），属于兜底提示
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 12 }}
              message="当前账号仍在使用初始密码"
              description="除修改密码外的接口都会被后端拒绝，请先完成改密。"
              action={
                <Button size="small" type="primary" onClick={() => setPasswordOpen(true)}>
                  立即修改
                </Button>
              }
            />
          ) : null}
          {role === 'viewer' ? (
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 12 }}
              message="当前账号为只读观察者：只能查看负责主机的数据，不能执行处置操作"
              description={
                authUser?.hosts && authUser.hosts.length > 0
                  ? `负责主机：${authUser.hosts.slice(0, 8).join('、')}${authUser.hosts.length > 8 ? ` 等 ${authUser.hosts.length} 台` : ''}`
                  : '尚未分配负责主机：请管理员在「用户与权限」中分配后才能看到主机数据'
              }
            />
          ) : null}
          <div className="app-content__inner">{children}</div>
        </Layout.Content>
      </Layout>

      <Drawer
        placement="left"
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        width={260}
        className="app-drawer"
        styles={{ body: { padding: 0, background: 'var(--bg-panel)' } }}
        title={null}
        closable={false}
      >
        {brand}
        {navMenu}
      </Drawer>

      <ThemeStudio open={themeOpen} onClose={() => setThemeOpen(false)} />

      <ChangePasswordModal
        open={passwordOpen}
        onClose={() => setPasswordOpen(false)}
        onChanged={() => setMustChangePassword(false)}
      />
    </Layout>
  );
}
