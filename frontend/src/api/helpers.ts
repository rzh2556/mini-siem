/** API 子模块共用的参数处理工具。 */

/** 过滤空值参数，避免把空字符串或 undefined 传给后端。 */
export function cleanParams(params: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  });
  return result;
}