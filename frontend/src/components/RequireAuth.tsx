/** 登录路由守卫：无令牌或令牌失效时重定向到登录页，登录后回到原页面。 */
import { createContext, useContext, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { Spin } from 'antd';
import { resolveToken } from '../api/client';
import { fetchMe } from '../api/endpoints';

/** 登录用户信息（字段名在此处转成前端习惯的驼峰） */
export interface AuthUser {
  username: string;
  displayName?: string | null;
  /** 角色：admin 管理员 / operator 处置人员 / viewer 只读观察者 */
  role: 'admin' | 'operator' | 'viewer';
  mustChangePassword: boolean;
  /** 负责的主机；管理员不受限时为 null */
  hosts: string[] | null;
}

const AuthContext = createContext<AuthUser | null>(null);

/**
 * 读取当前登录用户。
 * 之所以放在 context 里：/auth/me 只应由守卫拉一次，布局等子组件再各拉一次既浪费
 * 请求，也会让顶栏用户名在令牌失效后继续显示旧值。
 */
export function useAuthUser(): AuthUser | null {
  return useContext(AuthContext);
}

/** 当前账号的权限视图：管理员全部；operator 可处置自己主机；viewer 只读。 */
export interface Permissions {
  role: 'admin' | 'operator' | 'viewer';
  isAdmin: boolean;
  /** 能否执行处置类写操作（确认/关闭告警、建工单、封禁、静默、漏洞处置等） */
  canOperate: boolean;
  /** 只读观察者：所有写操作按钮应隐藏或禁用 */
  readOnly: boolean;
}

export function usePermissions(): Permissions {
  const user = useAuthUser();
  const role = (user?.role ?? 'viewer') as Permissions['role'];
  return {
    role,
    isAdmin: role === 'admin',
    canOperate: role === 'admin' || role === 'operator',
    readOnly: role === 'viewer',
  };
}

interface RequireAuthProps {
  children: ReactNode;
}

/** 校验本地登录态，通过后渲染受保护内容。 */
export default function RequireAuth({ children }: RequireAuthProps) {
  const location = useLocation();
  const [status, setStatus] = useState<'checking' | 'ok' | 'fail'>('checking');
  const [user, setUser] = useState<AuthUser | null>(null);

  useEffect(() => {
    if (!resolveToken()) {
      setStatus('fail');
      return;
    }
    let cancelled = false;
    fetchMe()
      .then((me) => {
        if (cancelled) {
          return;
        }
        setUser({
          username: me.username,
          displayName: me.display_name ?? null,
          role: (me.role as AuthUser['role']) ?? 'admin',
          mustChangePassword: Boolean(me.must_change_password),
          hosts: me.hosts ?? null,
        });
        setStatus('ok');
      })
      .catch(() => {
        // 401 拦截器会处理跳转，这里仅停止渲染受保护内容
        if (!cancelled) {
          setStatus('fail');
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (status === 'checking') {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh' }}>
        <Spin size="large" tip="正在校验登录状态…" />
      </div>
    );
  }
  if (status === 'fail' || !user) {
    const redirect = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?redirect=${redirect}`} replace />;
  }
  return <AuthContext.Provider value={user}>{children}</AuthContext.Provider>;
}

/** 仅管理员可访问的路由包装：非管理员看到无权提示，而不是白屏或进入管理页。 */
export function AdminOnly({ children }: { children: ReactNode }) {
  const user = useAuthUser();
  if (user && user.role !== 'admin') {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '50vh' }}>
        <Spin size="large" tip="当前账号无权访问该页面，仅管理员可用" />
      </div>
    );
  }
  return <>{children}</>;
}
