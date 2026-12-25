import { createContext, useContext, useEffect, useState } from 'react';
import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { Spin } from 'antd';
import { resolveToken } from '../api/client';
import { fetchMe } from '../api/endpoints';

export interface AuthUser {
  username: string;
  displayName?: string | null;
  role: 'admin' | 'operator' | 'viewer';
  mustChangePassword: boolean;
  /** 管理员不受主机限制，此时为 null */
  hosts: string[] | null;
}

const AuthContext = createContext<AuthUser | null>(null);

/** 通过 context 读取守卫拉取的 /auth/me，避免子组件重复请求或展示失效会话。 */
export function useAuthUser(): AuthUser | null {
  return useContext(AuthContext);
}

export interface Permissions {
  role: 'admin' | 'operator' | 'viewer';
  isAdmin: boolean;
  canOperate: boolean;
  /** 写操作按钮应隐藏或禁用。 */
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
        // 401 的跳转由拦截器处理；其他失败也停止渲染受保护内容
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
