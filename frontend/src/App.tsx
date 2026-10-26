/** 应用根组件：登录页为公开路由，其余页面均经过登录守卫并套入整体布局。 */
import { lazy, Suspense } from 'react';
import { Spin } from 'antd';
import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/AppLayout';
import RequireAuth from './components/RequireAuth';
import Login from './pages/Login';

// 业务页面按路由拆包：Dashboard/AttackMapPage 各自带着 echarts、leaflet，
// 静态导入会让登录页也先把这两块（1MB+）下完，首屏因此被拖慢
const Dashboard = lazy(() => import('./pages/Dashboard'));
const AttackMapPage = lazy(() => import('./pages/AttackMapPage'));
const Alerts = lazy(() => import('./pages/Alerts'));
const Logs = lazy(() => import('./pages/Logs'));
const Rules = lazy(() => import('./pages/Rules'));
const AdminSettings = lazy(() => import('./pages/AdminSettings'));

/** 分包加载期间的占位，避免整页空白 */
function PageFallback() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh' }}>
      {/* antd 的 tip 只在嵌套模式（带 children）下生效，单独使用会告警，这里只用图标 */}
      <Spin size="large" />
    </div>
  );
}

/** 渲染路由表：/login 公开，其余路由必须登录。 */
export default function App() {
  return (
    <Routes>
      {/* 登录页：无需登录态 */}
      <Route path="/login" element={<Login />} />

      {/* 业务页面：统一经过登录守卫与侧边布局 */}
      <Route
        path="/*"
        element={
          <RequireAuth>
            <AppLayout>
              <Suspense fallback={<PageFallback />}>
                <Routes>
                  <Route path="/" element={<Dashboard />} />
                  <Route path="/map" element={<AttackMapPage />} />
                  <Route path="/alerts" element={<Alerts />} />
                  <Route path="/logs" element={<Logs />} />
                  <Route path="/rules" element={<Rules />} />
                  <Route path="/admin" element={<AdminSettings />} />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </Suspense>
            </AppLayout>
          </RequireAuth>
        }
      />
    </Routes>
  );
}
