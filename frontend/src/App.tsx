import { lazy, Suspense } from 'react';
import { Spin } from 'antd';
import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/AppLayout';
import RequireAuth, { AdminOnly } from './components/RequireAuth';
import Login from './pages/Login';

// 地图与图表页按需加载，避免 echarts / leaflet 拖慢首屏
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
const AgentManagement = lazy(() => import('./pages/AgentManagement'));
const MyAISettings = lazy(() => import('./pages/MyAISettings'));
const HostFirewall = lazy(() => import('./pages/HostFirewall'));

function PageFallback() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '60vh' }}>
      <Spin size="large" />
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />

      {/* 大屏全屏投屏，不套侧边导航栏 */}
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
                  <Route path="/agents" element={<AdminOnly><AgentManagement /></AdminOnly>} />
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
