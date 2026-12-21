/** 日志 API：检索、筛选项、上传、按批次/单条/批量删除、清空。 */
import client from './client';
import { cleanParams } from './helpers';
import type {
  DeleteResult,
  LogEvent,
  LogFilters,
  LogQuery,
  PageResult,
  UploadBatchList,
  UploadResult,
} from './types';

/** 检索归一化日志，返回服务端分页结果。 */
export async function searchLogs(params: LogQuery): Promise<PageResult<LogEvent>> {
  const { data } = await client.get<PageResult<LogEvent>>('/logs/search', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 获取日志检索可用的筛选值（来源类型、主机、等级）。 */
export async function fetchLogFilters(hours = 24): Promise<LogFilters> {
  const { data } = await client.get<LogFilters>('/logs/filters', { params: { hours } });
  return data;
}

/** 分页查询日志文件上传批次列表（用于按批次管理/删除）。 */
export async function listUploadBatches(page = 1, size = 20): Promise<UploadBatchList> {
  const { data } = await client.get<UploadBatchList>('/logs/uploads', { params: { page, size } });
  return data;
}

/** 删除某次上传文件产生的整批日志。 */
export async function deleteUploadBatch(batchId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/uploads/${batchId}`);
  return data;
}

/** 删除单条日志（按日志 ID）。 */
export async function deleteLog(logId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/${logId}`);
  return data;
}

/** 批量删除日志（按日志 ID 列表）。 */
export async function bulkDeleteLogs(ids: string[]): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/delete', { ids });
  return data;
}

/** 清空全部日志（含上传批次记录，不影响告警）。 */
export async function purgeLogs(): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/purge');
  return data;
}

/**
 * 上传单个日志文件并解析入库。
 * @param file 待上传的日志文件
 * @param host 日志来源主机名，留空由后端使用默认值
 * @param sourceType 日志类型，auto 表示由后端自动识别
 * @param onProgress 可选的上传进度回调，参数为 0-100 的百分比
 */
export async function uploadLogFile(
  file: File,
  host: string,
  sourceType: string,
  onProgress?: (percent: number) => void,
): Promise<UploadResult> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('host', host);
  formData.append('source_type', sourceType);
  // 不手动设置 Content-Type，交给浏览器自动补全 multipart 的 boundary
  // 大 EVTX 文件解析较慢，单独放宽超时到 10 分钟（全局默认仅 30 秒）
  const { data } = await client.post<UploadResult>('/ingest/upload', formData, {
    timeout: 600000,
    onUploadProgress: (event) => {
      if (!onProgress || !event.total) {
        return;
      }
      onProgress(Math.round((event.loaded / event.total) * 100));
    },
  });
  return data;
}