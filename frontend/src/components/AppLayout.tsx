/**
 * 应用整体布局：左侧可折叠导航 + 顶部状态栏（健康状态、当前用户）+ 右侧内容区。
 *
 * 导航按「概览 / 检测 / 配置」分组；小屏下侧边栏收起为抽屉，避免内容被挤压。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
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
  DashboardOutlined,
  FileSearchOutlined,
  GlobalOutlined,
  KeyOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuOutlined,
  MenuUnfoldOutlined,
  SafetyCertificateOutlined,
  SettingOutlined,
  SlidersOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { fetchHealth, fetchMe } from '../api/endpoints';
import { clearToken } from '../api/client';
import ChangePasswordModal from './ChangePasswordModal';
import type { HealthResponse } from '../api/types';

/** 导航项定义：key 即路由路径 */
interface NavItem {
  key: string;
  icon: ReactNode;
  label: string;
}

/** 导航分组 */
const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: '概览',
    items: [
      { key: '/', icon: <DashboardOutlined />, label: '仪表盘' },
      { key: '/map', icon: <GlobalOutlined />, label: '攻击地图' },
    ],
  },
  {
    title: '检测',
    items: [
      { key: '/alerts', icon: <AlertOutlined />, label: '告警中心' },
      { key: '/logs', icon: <FileSearchOutlined />, label: '日志检索' },
    ],
  },
  {
    title: '配置',
    items: [
      { key: '/rules', icon: <SlidersOutlined />, label: '规则管理' },
      { key: '/admin', icon: <SettingOutlined />, label: '系统设置' },
    ],
  },
];

/** 路由与页面标题映射（用于顶部面包屑） */
const PAGE_TITLES: Record<string, string> = {
  '/': '仪表盘',
  '/map': '攻击地图',
  '/alerts': '告警中心',
  '/logs': '日志检索',
  '/rules': '规则管理',
  '/admin': '系统设置',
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
  const [username, setUsername] = useState('');
  const [passwordOpen, setPasswordOpen] = useState(false);

  /** 拉取后端健康状态与当前登录用户 */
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
    fetchMe()
      .then((user) => setUsername(user.username))
      .catch(() => undefined);
  }, []);

  // 每 30 秒轮询一次健康状态，组件卸载时清除定时器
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

  /** 用户下拉菜单 */
  const userMenu = {
    items: [
      { key: 'password', icon: <KeyOutlined />, label: '修改密码' },
      { type: 'divider' as const },
      { key: 'logout', icon: <LogoutOutlined />, label: '退出登录', danger: true },
    ],
    onClick: ({ key }: { key: string }) => {
      if (key === 'password') {
        setPasswordOpen(true);
      } else if (key === 'logout') {
        handleLogout();
      }
    },
  };

  /** 侧边导航菜单（分组渲染，链接与选中态由 key 决定） */
  const menuItems = NAV_GROUPS.map((group) => ({
    key: group.title,
    type: 'group' as const,
    label: group.title,
    children: group.items.map((item) => ({
      key: item.key,
      icon: item.icon,
      label: <Link to={item.key}>{item.label}</Link>,
    })),
  }));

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

            <Dropdown menu={userMenu} placement="bottomRight" trigger={['click']}>
              <button type="button" className="app-user" aria-label="账号菜单">
                <Avatar size={28} className="app-user__avatar" icon={<UserOutlined />} />
                <span className="app-user__name">{username || '管理员'}</span>
              </button>
            </Dropdown>
          </div>
        </Layout.Header>

        <Layout.Content className="app-content">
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

      <ChangePasswordModal open={passwordOpen} onClose={() => setPasswordOpen(false)} />
    </Layout>
  );
}
