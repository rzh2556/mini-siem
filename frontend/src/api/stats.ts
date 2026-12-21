/** 统计与仪表盘 API：健康检查、总览指标、趋势、攻击地图、风险、预测、异常基线。 */
import client from './client';
import type {
  AnomalyResponse,
  ForecastResponse,
  GeoResponse,
  HealthResponse,
  OverviewResponse,
  RiskOverview,
  TimelineResponse,
} from './types';

/** 健康检查：返回服务与 Elasticsearch 状态。 */
export async function fetchHealth(): Promise<HealthResponse> {
  const { data } = await client.get<HealthResponse>('/health');
  return data;
}

/** 仪表盘总览指标：指标卡与各类 TOP 排行。 */
export async function fetchOverview(hours: number): Promise<OverviewResponse> {
  const { data } = await client.get<OverviewResponse>('/stats/overview', {
    params: { hours },
  });
  return data;
}

/** 日志/告警时间趋势：按指定间隔分桶。 */
export async function fetchTimeline(hours: number, interval: string): Promise<TimelineResponse> {
  const { data } = await client.get<TimelineResponse>('/stats/timeline', {
    params: { hours, interval },
  });
  return data;
}

/** 攻击地图数据：返回带经纬度的攻击源汇总。 */
export async function fetchGeo(hours: number, limit?: number): Promise<GeoResponse> {
  const { data } = await client.get<GeoResponse>('/stats/geo', {
    params: { hours, limit },
  });
  return data;
}

/** 风险量化统计：安全评分、风险等级分布、风险最高的告警与资产。 */
export async function fetchRiskOverview(hours: number, top = 10): Promise<RiskOverview> {
  const { data } = await client.get<RiskOverview>('/stats/risk', {
    params: { hours, top },
  });
  return data;
}

/** 态势趋势预测。 */
export async function fetchForecast(
  hours: number,
  interval: string,
  steps = 6,
): Promise<ForecastResponse> {
  const { data } = await client.get<ForecastResponse>('/stats/forecast', {
    params: { hours, interval, steps },
  });
  return data;
}

/** 异常行为基线。 */
export async function fetchAnomalyBaseline(hours = 168): Promise<AnomalyResponse> {
  const { data } = await client.get<AnomalyResponse>('/stats/anomaly', { params: { hours } });
  return data;
}