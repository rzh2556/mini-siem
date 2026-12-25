import client from './client';
import type {
  ChangePasswordRequest,
  ChangePasswordResponse,
  CurrentUser,
  LoginRequest,
  LoginResponse,
} from './types';

export async function login(payload: LoginRequest): Promise<LoginResponse> {
  const { data } = await client.post<LoginResponse>('/auth/login', payload);
  return data;
}

/** 查询当前登录用户，用于校验本地令牌是否仍有效。 */
export async function fetchMe(): Promise<CurrentUser> {
  const { data } = await client.get<CurrentUser>('/auth/me');
  return data;
}

/** 改密后旧令牌立即失效，响应里的新 token 必须由调用方落盘。 */
export async function changePassword(
  payload: ChangePasswordRequest,
): Promise<ChangePasswordResponse> {
  const { data } = await client.post<ChangePasswordResponse>('/auth/change-password', payload);
  return data;
}