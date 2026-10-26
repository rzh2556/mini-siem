/** 登录页：左侧品牌介绍 + 右侧登录卡片；默认密码首次登录时强制修改。 */
import { useState } from 'react';
import type { AxiosError } from 'axios';
import { Button, Card, Form, Input, Typography } from 'antd';
import {
  CheckCircleFilled,
  LockOutlined,
  SafetyCertificateOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { changePassword, login } from '../api/endpoints';
import { saveToken } from '../api/client';

/** 与后端保持一致的密码长度约束，避免前后端规则漂移 */
const MIN_PASSWORD_LENGTH = 8;

/** 左侧品牌区的要点文案 */
const HIGHLIGHTS = [
  '多源日志统一归一化：Nginx、Apache、SSH、Windows 事件',
  '27 条内置检测规则，支持阈值统计与首次出现检测',
  '告警降噪、攻击地图、AI 单条研判与防火墙联动',
];

interface LoginFormValues {
  username: string;
  password: string;
}

interface ChangeFormValues {
  oldPassword: string;
  newPassword: string;
  confirmPassword: string;
}

/** 从 axios 错误中提取后端 detail 文案。 */
function extractError(error: unknown): string {
  const axiosError = error as AxiosError<{ detail?: unknown }>;
  const detail = axiosError.response?.data?.detail;
  return typeof detail === 'string' && detail ? detail : '登录失败，请稍后重试';
}

/**
 * 校验登录后的跳转目标。
 * redirect 来自地址栏，属于不可信输入：必须是以单个 `/` 开头的站内路径，
 * 否则 `//evil.com`、`/\evil.com` 会被浏览器当成外站地址，形成开放重定向。
 */
function safeRedirect(raw: string): string {
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) {
    return '/';
  }
  // 回到登录页本身没有意义，直接进首页
  return raw.startsWith('/login') ? '/' : raw;
}

/** 渲染登录页。 */
export default function Login() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const redirectTarget = searchParams.get('redirect') || '/';

  const [loading, setLoading] = useState(false);
  const [changing, setChanging] = useState(false);
  const [loginError, setLoginError] = useState('');
  // 首次登录强制改密时保存刚登录成功的凭证上下文
  const [session, setSession] = useState<{ username: string; password: string } | null>(null);
  const [loginForm] = Form.useForm<LoginFormValues>();
  const [changeForm] = Form.useForm<ChangeFormValues>();

  /** 登录成功后的统一跳转。 */
  const enterApp = () => {
    navigate(safeRedirect(redirectTarget), { replace: true });
  };

  /** 提交登录表单。 */
  const handleLogin = async (values: LoginFormValues) => {
    setLoginError('');
    setLoading(true);
    try {
      const result = await login({
        username: values.username.trim(),
        password: values.password,
      });
      saveToken(result.access_token);
      if (result.must_change_password) {
        setSession({ username: result.username, password: values.password });
      } else {
        enterApp();
      }
    } catch (error) {
      setLoginError(extractError(error));
    } finally {
      setLoading(false);
    }
  };

  /** 首次登录场景下提交新密码。 */
  const handleChangePassword = async (values: ChangeFormValues) => {
    setChanging(true);
    try {
      const result = await changePassword({
        old_password: values.oldPassword,
        new_password: values.newPassword,
      });
      // 改密后后端作废旧令牌，必须换成响应里的新令牌，否则进主页立刻 401 被弹回登录页
      saveToken(result.access_token);
      enterApp();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setChanging(false);
    }
  };

  return (
    <div className="login-page">
      <aside className="login-hero">
        <div className="login-hero__brand">
          <span className="login-hero__mark">
            <SafetyCertificateOutlined />
          </span>
          <div>
            <div className="login-hero__title">Mini SIEM</div>
            <div className="login-hero__tagline">Threat Detection Console</div>
          </div>
        </div>

        <div className="login-hero__body">
          <h1 className="login-hero__headline">把海量安全日志，变成可以处置的告警</h1>
          <p className="login-hero__desc">
            采集、归一化、规则检测、降噪聚合、攻击地图与 AI 研判，全部收敛到一个轻量控制台里。
          </p>
          <ul className="login-hero__features">
            {HIGHLIGHTS.map((text) => (
              <li className="login-hero__feature" key={text}>
                <CheckCircleFilled className="login-hero__feature-icon" />
                <span>{text}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="login-hero__footer">单进程部署 · SQLite / Elasticsearch 双后端</div>
      </aside>

      <main className="login-panel">
        <Card className="login-card" bordered={false}>
          <div className="login-brand">
            <span className="login-brand__icon">
              <SafetyCertificateOutlined />
            </span>
            <div>
              <div className="login-brand__title">管理后台</div>
              <div className="login-brand__subtitle">请使用管理员账号登录</div>
            </div>
          </div>

          {session ? (
            <>
              <Typography.Paragraph type="warning" style={{ marginBottom: 16 }}>
                检测到当前为初始密码，为保证安全请先修改密码后再进入系统。
              </Typography.Paragraph>
              <Form
                form={changeForm}
                layout="vertical"
                initialValues={{ oldPassword: session.password }}
                onFinish={handleChangePassword}
              >
                <Form.Item
                  name="oldPassword"
                  label="原密码"
                  rules={[{ required: true, message: '请输入原密码' }]}
                >
                  <Input.Password
                    prefix={<LockOutlined />}
                    placeholder="原密码"
                    size="large"
                    autoComplete="current-password"
                  />
                </Form.Item>
                <Form.Item
                  name="newPassword"
                  label="新密码"
                  rules={[
                    { required: true, message: '请输入新密码' },
                    { min: MIN_PASSWORD_LENGTH, message: `新密码至少 ${MIN_PASSWORD_LENGTH} 位` },
                    ({ getFieldValue }) => ({
                      validator(_rule, value) {
                        if (value && /\s/.test(value)) {
                          return Promise.reject(new Error('新密码不能包含空格'));
                        }
                        if (value && getFieldValue('oldPassword') === value) {
                          return Promise.reject(new Error('新密码不能与原密码相同'));
                        }
                        return Promise.resolve();
                      },
                    }),
                  ]}
                >
                  <Input.Password
                    prefix={<LockOutlined />}
                    placeholder={`至少 ${MIN_PASSWORD_LENGTH} 位`}
                    size="large"
                    autoComplete="new-password"
                  />
                </Form.Item>
                <Form.Item
                  name="confirmPassword"
                  label="确认新密码"
                  dependencies={['newPassword']}
                  rules={[
                    { required: true, message: '请再次输入新密码' },
                    ({ getFieldValue }) => ({
                      validator(_rule, value) {
                        if (!value || getFieldValue('newPassword') === value) {
                          return Promise.resolve();
                        }
                        return Promise.reject(new Error('两次输入的新密码不一致'));
                      },
                    }),
                  ]}
                >
                  <Input.Password
                    prefix={<LockOutlined />}
                    placeholder="再次输入新密码"
                    size="large"
                    autoComplete="new-password"
                  />
                </Form.Item>
                <Button type="primary" htmlType="submit" block loading={changing}>
                  修改密码并进入系统
                </Button>
              </Form>
            </>
          ) : (
            <Form
              form={loginForm}
              layout="vertical"
              initialValues={{ username: 'admin' }}
              onFinish={handleLogin}
            >
              <Form.Item
                name="username"
                label="账号"
                rules={[{ required: true, message: '请输入管理员账号' }]}
              >
                <Input
                  prefix={<UserOutlined />}
                  placeholder="管理员账号"
                  size="large"
                  autoComplete="username"
                />
              </Form.Item>
              <Form.Item
                name="password"
                label="密码"
                rules={[{ required: true, message: '请输入密码' }]}
                validateStatus={loginError ? 'error' : undefined}
                help={loginError || undefined}
              >
                <Input.Password
                  prefix={<LockOutlined />}
                  placeholder="密码"
                  size="large"
                  autoComplete="current-password"
                />
              </Form.Item>
              <Button type="primary" htmlType="submit" block loading={loading}>
                登录
              </Button>
            </Form>
          )}

          <div className="login-note">
            初始账号 admin，初始密码在服务启动日志中随机生成并只打印一次（首次登录需修改）。
            忘记密码可在服务器 backend 目录执行 <Typography.Text code>python reset_admin.py</Typography.Text> 重置。
          </div>
        </Card>
      </main>
    </div>
  );
}
