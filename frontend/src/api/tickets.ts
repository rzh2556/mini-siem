import client from './client';
import { cleanParams } from './helpers';
import type {
  Ticket,
  TicketCreatePayload,
  TicketStats,
  TicketUpdatePayload,
} from './types';

export async function fetchTicketStats(): Promise<TicketStats> {
  const { data } = await client.get<TicketStats>('/tickets/stats');
  return data;
}

export async function fetchTickets(params: {
  page?: number;
  size?: number;
  status?: string;
  assignee?: string;
  priority?: string;
  keyword?: string;
  overdue_only?: boolean;
}): Promise<{ total: number; items: Ticket[] }> {
  const { data } = await client.get<{ total: number; items: Ticket[] }>('/tickets', {
    params: cleanParams(params as Record<string, unknown>),
  });
  return data;
}

/** 按告警查未关闭工单（没有则为 null）。 */
export async function fetchTicketByAlert(alertId: string): Promise<{ ticket: Ticket | null }> {
  const { data } = await client.get<{ ticket: Ticket | null }>(`/tickets/by-alert/${alertId}`);
  return data;
}

/** 新建工单（可从告警上下文自动补全）。 */
export async function createTicket(payload: TicketCreatePayload): Promise<Ticket> {
  const { data } = await client.post<Ticket>('/tickets', payload);
  return data;
}

export async function fetchTicket(id: string): Promise<Ticket> {
  const { data } = await client.get<Ticket>(`/tickets/${id}`);
  return data;
}

/** 更新工单：流转状态、指派、调整优先级或填写处置结论。 */
export async function updateTicket(
  id: string,
  payload: TicketUpdatePayload,
): Promise<Ticket> {
  const { data } = await client.patch<Ticket>(`/tickets/${id}`, payload);
  return data;
}

export async function addTicketComment(id: string, content: string): Promise<Ticket> {
  const { data } = await client.post<Ticket>(`/tickets/${id}/comments`, { content });
  return data;
}

export async function deleteTicket(id: string): Promise<{ deleted: boolean }> {
  const { data } = await client.delete<{ deleted: boolean }>(`/tickets/${id}`);
  return data;
}