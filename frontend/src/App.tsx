/** 应用根组件：登录页为公开路由，其余页面均经过登录守卫并套入整体布局。 */
import { lazy, Suspense } from 'react';
import { Spin } from 'antd';
import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/AppLayout';
import RequireAuth, { AdminOnly } from './components/RequireAuth';
import Login from './pages/Login';

// 业务页面按路由拆包：Dashboard/AttackMapPage 各自带着 echarts、leaflet，
// 静态导入会让登录页也先把这两块（1MB+）下完，首屏因此被拖慢
const Dashboard = lazy(() => import('./pages/Dashboard'));
const AttackMapPage = lazy(() => import('./pages/AttackMapPage'));
const Alerts = lazy(() => import('./pages/Alerts'));
const Logs = lazy(() => import('./pages/Logs'));
const Rules = lazy(() => import('./pages/Rules'));
const Assets = lazy(() => import('./pages/Assets'));
const Tickets = lazy(() => import('./pages/Tickets'));
const Trace = lazy(() => import('./pages/Trace'));
const Intel = lazy(() => import('./pages/Intel'));
const Vulnerabilities = lazy(() => import('./pages/Vulnerabilities'));
const Compliance = lazy(() => import('./pages/Compliance'));
const Knowledge = lazy(() => import('./pages/Knowledge'));
const Reports = lazy(() => import('./pages/Reports'));
const Response = lazy(() => import('./pages/Response'));
const Screen = lazy(() => import('./pages/Screen'));
const Silence = lazy(() => import('./pages/Silence'));
const AdminSettings = lazy(() => import('./pages/AdminSettings'));
const UserManagement = lazy(() => import('./pages/UserManagement'));
const MyAISettings = lazy(() => import('./pages/MyAISettings'));
const HostFirewall = lazy(() => import('./pages/HostFirewall'));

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

      {/* 大屏：需要登录，但不套侧边布局（投屏时不能有导航栏） */}
      <Route
        path="/screen"
        element={
          <RequireAuth>
            <Suspense fallback={<PageFallback />}>
              <Screen />
            </Suspense>
          </RequireAuth>
        }
      />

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
                  <Route path="/trace" element={<Trace />} />
                  <Route path="/assets" element={<Assets />} />
                  <Route path="/vulns" element={<Vulnerabilities />} />
                  <Route path="/tickets" element={<Tickets />} />
                  <Route path="/intel" element={<Intel />} />
                  <Route path="/compliance" element={<Compliance />} />
                  <Route path="/knowledge" element={<Knowledge />} />
                  <Route path="/reports" element={<Reports />} />
                  <Route path="/response" element={<Response />} />
                  <Route path="/silence" element={<Silence />} />
                  <Route path="/rules" element={<AdminOnly><Rules /></AdminOnly>} />
                  <Route path="/admin" element={<AdminOnly><AdminSettings /></AdminOnly>} />
                  <Route path="/users" element={<AdminOnly><UserManagement /></AdminOnly>} />
                  <Route path="/my-ai" element={<MyAISettings />} />
                  <Route path="/firewall" element={<HostFirewall />} />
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
