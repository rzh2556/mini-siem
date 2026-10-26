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
  mustChangePassword: boolean;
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
        setUser({ username: me.username, mustChangePassword: Boolean(me.must_change_password) });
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
