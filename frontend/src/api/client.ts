import axios, { AxiosError } from 'axios';
import { message } from 'antd';

export const TOKEN_STORAGE_KEY = 'siem_token';

export function resolveToken(): string {
  return (localStorage.getItem(TOKEN_STORAGE_KEY) ?? '').trim();
}

// 空值会清除已保存的令牌
export function saveToken(token: string): void {
  if (token && token.trim()) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
}

const client = axios.create({
  // 部署时通常与后端同域，默认走 /api/v1；可通过 VITE_API_BASE 覆盖
  baseURL: import.meta.env.VITE_API_BASE || '/api/v1',
  timeout: 30000,
});

client.interceptors.request.use((config) => {
  const token = resolveToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// 401 提示做去抖，避免自动刷新时反复弹窗
let unauthorizedNotifiedAt = 0;
// 「仍用初始密码」的 403 同样去抖：首屏会并发多个请求，全部弹一遍只会刷屏
let mustChangeNotifiedAt = 0;

function extractDetail(error: AxiosError<{ detail?: unknown }>): string {
  const detail = error.response?.data?.detail;
  if (typeof detail === 'string' && detail) {
    return detail;
  }
  return error.message || '请求失败';
}

// 登录接口的 401 由登录页处理，不能触发全局跳转
function isLoginRequest(error: AxiosError): boolean {
  const url = error.config?.url ?? '';
  return url.includes('/auth/login');
}

client.interceptors.response.use(
  (response) => response,
  (error: AxiosError<{ detail?: unknown }>) => {
    const status = error.response?.status;
    if (status === 401) {
      if (!isLoginRequest(error)) {
        clearToken();
        const now = Date.now();
        if (now - unauthorizedNotifiedAt > 5000 && !window.location.pathname.startsWith('/login')) {
          unauthorizedNotifiedAt = now;
          message.warning('登录已过期，请重新登录');
        }
        // 保留来源路径，登录成功后跳回
        if (!window.location.pathname.startsWith('/login')) {
          const redirect = encodeURIComponent(window.location.pathname + window.location.search);
          window.location.assign(`/login?redirect=${redirect}`);
        }
      }
    } else if (status === 403 && extractDetail(error).includes('初始密码')) {
      // 「仍用初始密码」以含「初始密码」的 403 detail 识别，提示用户自行改密
      const now = Date.now();
      if (now - mustChangeNotifiedAt > 5000) {
        mustChangeNotifiedAt = now;
        message.warning('当前账号仍在使用初始密码，请点击右上角用户名 →「修改密码」完成修改');
      }
    } else if (status !== 404) {
      // 404 由相关页面展示空态或跳转，不弹全局提示
      message.error(extractDetail(error));
    }
    return Promise.reject(error);
  },
);

export default client;
