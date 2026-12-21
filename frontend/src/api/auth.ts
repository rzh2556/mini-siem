/** 认证 API：登录、当前用户、修改密码。 */
import client from './client';
import type {
  ChangePasswordRequest,
  ChangePasswordResponse,
  CurrentUser,
  LoginRequest,
  LoginResponse,
} from './types';

/** 管理员登录，返回 JWT 与账号信息。 */
export async function login(payload: LoginRequest): Promise<LoginResponse> {
  const { data } = await client.post<LoginResponse>('/auth/login', payload);
  return data;
}

/** 查询当前登录用户，用于校验本地令牌是否仍有效。 */
export async function fetchMe(): Promise<CurrentUser> {
  const { data } = await client.get<CurrentUser>('/auth/me');
  return data;
}

/**
 * 修改当前账号密码。
 * 后端会在改密后作废旧令牌，因此响应里必须带回新 token 供调用方落盘。
 */
export async function changePassword(
  payload: ChangePasswordRequest,
): Promise<ChangePasswordResponse> {
  const { data } = await client.post<ChangePasswordResponse>('/auth/change-password', payload);
  return data;
}