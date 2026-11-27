/**
 * 资产详情抽屉：展示资产属性、日志量趋势与该资产关联的告警。
 *
 * 趋势与告警都按主机名向后端反查，而不是在资产库里冗余存一份统计，
 * 避免双写导致「资产页显示 12 条、告警页实有 8 条」这类口径不一致。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Descriptions, Drawer, Empty, Segmented, Space, Spin, Table, Tag, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import ReactECharts from 'echarts-for-react';
import {
  fetchAssetAlerts,
  fetchAssetTrend,
} from '../api/endpoints';
import {
  ASSET_SOURCE_LABELS,
  ASSET_STATUS_LABELS,
  ASSET_TYPE_LABELS,
  importanceStars,
} from '../api/constants';
import type { Asset, AssetAlertItem, AssetTrendResponse } from '../api/types';
import SeverityTag from './SeverityTag';
import { formatNumber, formatTime } from '../utils/format';
import { useTheme } from '../theme';

/** 抽屉属性 */
interface AssetDrawerProps {
  asset: Asset | null;
  open: boolean;
  onClose: () => void;
  onEdit: (asset: Asset) => void;
}

/** 趋势可选时间范围 */
const TREND_RANGES: { label: string; value: number }[] = [
  { label: '24 小时', value: 24 },
  { label: '7 天', value: 168 },
];

/** 渲染资产详情抽屉。 */
export default function AssetDrawer({ asset, open, onClose, onEdit }: AssetDrawerProps) {
  const { chart } = useTheme();
  const [trend, setTrend] = useState<AssetTrendResponse | null>(null);
  const [trendHours, setTrendHours] = useState(24);
  const [trendLoading, setTrendLoading] = useState(false);
  const [alerts, setAlerts] = useState<AssetAlertItem[]>([]);
  const [alertTotal, setAlertTotal] = useState(0);
  const [alertLoading, setAlertLoading] = useState(false);

  /** 拉取趋势数据 */
  const loadTrend = useCallback((id: string, hours: number) => {
    setTrendLoading(true);
    fetchAssetTrend(id, hours)
      .then(setTrend)
      .catch(() => setTrend(null))
      .finally(() => setTrendLoading(false));
  }, []);

  /** 拉取该资产的告警 */
  const loadAlerts = useCallback((id: string) => {
    setAlertLoading(true);
    fetchAssetAlerts(id, 168, 1, 10)
      .then((data) => {
        setAlerts(data.items);
        setAlertTotal(data.total);
      })
      .catch(() => {
        setAlerts([]);
        setAlertTotal(0);
      })
      .finally(() => setAlertLoading(false));
  }, []);

  // 打开抽屉（或切换资产）时拉取两部分数据
  useEffect(() => {
    if (!open || !asset) {
      return;
    }
    setTrendHours(24);
    loadTrend(asset.id, 24);
    loadAlerts(asset.id);
  }, [open, asset, loadTrend, loadAlerts]);

  /** 趋势折线图配置：复用全局主题色，与仪表盘风格保持一致 */
  const trendOption = useMemo(() => {
    const points = trend?.points ?? [];
    return {
      grid: { left: 48, right: 16, top: 32, bottom: 32 },
      tooltip: { trigger: 'axis' },
      legend: { data: ['日志量', '告警数'], right: 0, top: 0, icon: 'roundRect', itemWidth: 10 },
      xAxis: {
        type: 'category',
        data: points.map((point) => formatTime(point.time).slice(5, 16)),
        axisLabel: { hideOverlap: true },
      },
      yAxis: { type: 'value', splitLine: { lineStyle: { opacity: 0.15 } } },
      series: [
        {
          name: '日志量',
          type: 'line',
          smooth: true,
          showSymbol: false,
          areaStyle: { opacity: 0.12 },
          data: points.map((point) => point.logs),
          color: chart.series[0] ?? chart.primary,
        },
        {
          name: '告警数',
          type: 'line',
          smooth: true,
          showSymbol: false,
          data: points.map((point) => point.alerts),
          color: chart.severity.high,
        },
      ],
    };
  }, [trend, chart]);

  /** 告警列表列定义 */
  const alertColumns: ColumnsType<AssetAlertItem> = [
    {
      title: '规则',
      dataIndex: 'rule_name',
      ellipsis: true,
      render: (value: string | null | undefined) => value || '-',
    },
    {
      title: '等级',
      dataIndex: 'severity',
      width: 90,
      render: (value: AssetAlertItem['severity']) => <SeverityTag severity={value} />,
    },
    { title: '次数', dataIndex: 'count', width: 70 },
    {
      title: '最近发生',
      dataIndex: 'last_seen',
      width: 170,
      render: (value: string | null | undefined) => formatTime(value),
    },
  ];

  const title = asset ? asset.display_name || asset.hostname : '资产详情';

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width={680}
      title={
        <Space size={8}>
          <span>{title}</span>
          {asset ? (
            <Tag>{ASSET_TYPE_LABELS[asset.asset_type] ?? asset.asset_type}</Tag>
          ) : null}
        </Space>
      }
      extra={
        asset ? (
          <Button size="small" onClick={() => onEdit(asset)}>
            编辑
          </Button>
        ) : null
      }
    >
      {!asset ? (
        <Empty description="未选择资产" />
      ) : (
        <>
          <Descriptions column={2} size="small" bordered className="asset-detail-desc">
            <Descriptions.Item label="主机名">{asset.hostname}</Descriptions.Item>
            <Descriptions.Item label="重要性">
              {importanceStars(asset.importance)}（{asset.importance} 级）
            </Descriptions.Item>
            <Descriptions.Item label="IP 地址">{asset.ip || '-'}</Descriptions.Item>
            <Descriptions.Item label="操作系统">{asset.os || '-'}</Descriptions.Item>
            <Descriptions.Item label="责任人">{asset.owner || '-'}</Descriptions.Item>
            <Descriptions.Item label="所属部门">{asset.department || '-'}</Descriptions.Item>
            <Descriptions.Item label="状态">
              {ASSET_STATUS_LABELS[asset.status] ?? asset.status}
            </Descriptions.Item>
            <Descriptions.Item label="来源">
              {ASSET_SOURCE_LABELS[asset.source] ?? asset.source}
            </Descriptions.Item>
            <Descriptions.Item label="MAC">{asset.mac || '-'}</Descriptions.Item>
            <Descriptions.Item label="标签">
              {asset.tags.length > 0
                ? asset.tags.map((tag) => <Tag key={tag}>{tag}</Tag>)
                : '-'}
            </Descriptions.Item>
            <Descriptions.Item label="首次发现">{formatTime(asset.first_seen)}</Descriptions.Item>
            <Descriptions.Item label="最近活动">{formatTime(asset.last_seen)}</Descriptions.Item>
            <Descriptions.Item label="备注" span={2}>
              {asset.note || '-'}
            </Descriptions.Item>
          </Descriptions>

          <div className="section-label">
            日志趋势
            <Segmented
              size="small"
              style={{ marginInlineStart: 12 }}
              options={TREND_RANGES}
              value={trendHours}
              onChange={(value) => {
                setTrendHours(value as number);
                loadTrend(asset.id, value as number);
              }}
            />
          </div>
          {trendLoading ? (
            <div style={{ display: 'flex', justifyContent: 'center', padding: 32 }}>
              <Spin />
            </div>
          ) : (trend?.points?.length ?? 0) > 0 ? (
            <ReactECharts option={trendOption} style={{ height: 240 }} notMerge lazyUpdate />
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="该资产暂无日志数据" />
          )}

          <div className="section-label">
            关联告警
            {alertTotal > 0 ? (
              <Typography.Text type="secondary" style={{ marginInlineStart: 8, fontSize: 12 }}>
                近 7 天共 {formatNumber(alertTotal)} 条，显示最近 10 条
              </Typography.Text>
            ) : null}
          </div>
          <Table<AssetAlertItem>
            rowKey="id"
            size="small"
            loading={alertLoading}
            columns={alertColumns}
            dataSource={alerts}
            pagination={false}
            locale={{ emptyText: '该资产近 7 天没有产生告警' }}
          />
        </>
      )}
    </Drawer>
  );
}