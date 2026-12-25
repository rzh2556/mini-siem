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

export async function searchLogs(params: LogQuery): Promise<PageResult<LogEvent>> {
  const { data } = await client.get<PageResult<LogEvent>>('/logs/search', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

export async function fetchLogFilters(hours = 24): Promise<LogFilters> {
  const { data } = await client.get<LogFilters>('/logs/filters', { params: { hours } });
  return data;
}

export async function listUploadBatches(page = 1, size = 20): Promise<UploadBatchList> {
  const { data } = await client.get<UploadBatchList>('/logs/uploads', { params: { page, size } });
  return data;
}

export async function deleteUploadBatch(batchId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/uploads/${batchId}`);
  return data;
}

export async function deleteLog(logId: string): Promise<DeleteResult> {
  const { data } = await client.delete<DeleteResult>(`/logs/${logId}`);
  return data;
}

export async function bulkDeleteLogs(ids: string[]): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/delete', { ids });
  return data;
}

/** 清空全部日志（含上传批次记录，不影响告警）。 */
export async function purgeLogs(): Promise<DeleteResult> {
  const { data } = await client.post<DeleteResult>('/logs/purge');
  return data;
}

/** 上传日志文件并解析入库；onProgress 回调收到 0-100 的百分比。 */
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
  // 不手动设置 Content-Type，交给浏览器补全 multipart boundary；大 EVTX 解析慢，放宽超时到 10 分钟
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