import dayjs from 'dayjs';

export const DATETIME_FORMAT = 'YYYY-MM-DD HH:mm:ss';

/** 无效时间或空值返回 "-"。 */
export function formatTime(value?: string | number | null): string {
  if (!value) {
    return '-';
  }
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format(DATETIME_FORMAT) : '-';
}

export function formatSeconds(seconds?: number | null): string {
  if (!seconds || seconds <= 0) {
    return '-';
  }
  if (seconds % 86400 === 0) {
    return `${seconds / 86400} 天`;
  }
  if (seconds % 3600 === 0) {
    return `${seconds / 3600} 小时`;
  }
  if (seconds % 60 === 0) {
    return `${seconds / 60} 分钟`;
  }
  return `${seconds} 秒`;
}

export function formatNumber(value?: number | null): string {
  if (value === undefined || value === null) {
    return '0';
  }
  return value.toLocaleString('zh-CN');
}
