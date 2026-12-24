/**
 * 资产管理页面：资产清单、筛选、批量标注、自动发现开关提示与「永久忽略」列表。
 *
 * 页面分三个标签页：
 *  1. 资产清单——列表 + 筛选 + 批量标注（重要性 / 责任人 / 部门 / 类型）；
 *  2. 永久忽略——被删除或手工登记后不再自动发现的主机名，可随时解除；
 *  3. 说明——自动发现的规则与字段口径，避免使用者对「为什么这里会多出一台机器」困惑。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Form,
  Input,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import {
  DatabaseOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  ReloadOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  addIgnoredHost,
  bulkDeleteAssets,
  bulkUpdateAssets,
  deleteAsset,
  fetchAssets,
  fetchAssetStats,
  fetchIgnoredHosts,
  removeIgnoredHost,
  saveSettings,
} from '../api/endpoints';
import {
  ASSET_SOURCE_LABELS,
  ASSET_SOURCE_OPTIONS,
  ASSET_STATUS_LABELS,
  ASSET_STATUS_OPTIONS,
  ASSET_TYPE_LABELS,
  ASSET_TYPE_OPTIONS,
  IMPORTANCE_OPTIONS,
} from '../api/constants';
import type { Asset, AssetQuery, AssetStats, IgnoredHost } from '../api/types';
import AssetDrawer from '../components/AssetDrawer';
import AssetEditModal from '../components/AssetEditModal';
import { usePermissions } from '../components/RequireAuth';
import { formatNumber, formatTime } from '../utils/format';

/** 批量标注弹窗里可设置的字段 */
interface BulkValues {
  importance?: number;
  asset_type?: string;
  owner?: string;
  department?: string;
  status?: string;
}

/** 渲染资产管理页面。 */
export default function Assets() {
  const { isAdmin } = usePermissions();
  const [items, setItems] = useState<Asset[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<AssetStats | null>(null);
  const [autoDiscovery, setAutoDiscovery] = useState(true);
  const [loading, setLoading] = useState(false);

  // 筛选与分页
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [filters, setFilters] = useState<AssetQuery>({ sort: 'last_seen', order: 'desc' });
  const [keyword, setKeyword] = useState('');

  // 选中项与弹窗状态
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [editOpen, setEditOpen] = useState(false);
  const [editing, setEditing] = useState<Asset | null>(null);
  const [detail, setDetail] = useState<Asset | null>(null);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [ignored, setIgnored] = useState<IgnoredHost[]>([]);
  const [ignoredLoading, setIgnoredLoading] = useState(false);
  const [bulkForm] = Form.useForm<BulkValues>();

  /** 加载列表与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, stat] = await Promise.all([
        fetchAssets({ ...filters, page, size }),
        fetchAssetStats(),
      ]);
      setItems(list.items);
      setTotal(list.total);
      setAutoDiscovery(list.auto_discovery);
      setStats(stat);
    } catch {
      // 错误提示已由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [filters, page, size]);

  useEffect(() => {
    load();
  }, [load]);

  /** 加载忽略列表 */
  const loadIgnored = useCallback(() => {
    setIgnoredLoading(true);
    fetchIgnoredHosts()
      .then(setIgnored)
      .catch(() => setIgnored([]))
      .finally(() => setIgnoredLoading(false));
  }, []);

  /** 切换自动发现总开关（走系统设置接口，热生效） */
  const handleToggleDiscovery = (checked: boolean) => {
    saveSettings({ asset_auto_discovery: checked })
      .then(() => {
        setAutoDiscovery(checked);
        message.success(checked ? '已开启资产自动发现' : '已暂停资产自动发现');
      })
      .catch(() => undefined);
  };

  /** 提交筛选条件：关键词走单独输入框，回车或点搜索生效 */
  const handleSearch = (value: string) => {
    setFilters((prev) => ({ ...prev, keyword: value.trim() || undefined }));
    setPage(1);
  };

  /** 删除单个资产 */
  const handleDelete = (asset: Asset) => {
    deleteAsset(asset.id, true)
      .then(() => {
        message.success(`资产 ${asset.hostname} 已删除，并加入忽略列表`);
        load();
        loadIgnored();
      })
      .catch(() => undefined);
  };

  /** 批量删除 */
  const handleBulkDelete = () => {
    bulkDeleteAssets(selectedKeys, true)
      .then((result) => {
        message.success(`已删除 ${result.deleted} 个资产，并加入忽略列表`);
        setSelectedKeys([]);
        load();
        loadIgnored();
      })
      .catch(() => undefined);
  };

  /** 提交批量标注 */
  const handleBulkSubmit = async () => {
    const values = await bulkForm.validateFields();
    const payload = Object.fromEntries(
      Object.entries(values).filter(([, value]) => value !== undefined && value !== ''),
    );
    if (Object.keys(payload).length === 0) {
      message.warning('请至少填写一项要设置的属性');
      return;
    }
    bulkUpdateAssets({ ids: selectedKeys, ...payload })
      .then((result) => {
        message.success(`已更新 ${result.updated} 个资产`);
        setBulkOpen(false);
        bulkForm.resetFields();
        setSelectedKeys([]);
        load();
      })
      .catch(() => undefined);
  };

  /** 重要性快捷修改：点击星级直接弹出下拉 */
  const handleImportanceChange = (asset: Asset, value: number) => {
    bulkUpdateAssets({ ids: [asset.id], importance: value })
      .then(() => {
        message.success(`${asset.hostname} 的重要性已设为 ${value} 级`);
        load();
      })
      .catch(() => undefined);
  };

  const columns: ColumnsType<Asset> = useMemo(
    () => [
      {
        title: '主机名',
        dataIndex: 'hostname',
        key: 'hostname',
        width: 200,
        fixed: 'left',
        render: (value: string, record) => (
          <Space size={6}>
            <Typography.Link onClick={() => setDetail(record)}>{value}</Typography.Link>
            {record.source === 'auto' ? (
              <Tooltip title="自动发现的资产，属性尚未补录">
                <Tag color="blue">自动</Tag>
              </Tooltip>
            ) : null}
          </Space>
        ),
      },
      {
        title: '所属部门',
        dataIndex: 'department',
        key: 'department',
        width: 120,
        ellipsis: true,
        render: (value: string | null | undefined) => value || '-',
      },
      {
        title: '资产类型',
        dataIndex: 'asset_type',
        key: 'asset_type',
        width: 110,
        render: (value: Asset['asset_type']) => (
          <Tag color={value === 'unknown' ? undefined : 'geekblue'}>
            {ASSET_TYPE_LABELS[value] ?? value}
          </Tag>
        ),
      },
      {
        title: '重要性',
        dataIndex: 'importance',
        key: 'importance',
        width: 140,
        render: (value: number, record) => (
          <Select
            size="small"
            variant="borderless"
            value={value}
            options={IMPORTANCE_OPTIONS}
            style={{ width: 92 }}
            onChange={(next) => handleImportanceChange(record, next)}
            aria-label={`修改 ${record.hostname} 的重要性`}
          />
        ),
      },
      {
        title: '责任人',
        dataIndex: 'owner',
        key: 'owner',
        width: 110,
        ellipsis: true,
        render: (value: string | null | undefined) => value || '-',
      },
      {
        title: 'IP 地址',
        dataIndex: 'ip',
        key: 'ip',
        width: 140,
        render: (value: string | null | undefined) => value || '-',
      },
      {
        title: '状态',
        dataIndex: 'status',
        key: 'status',
        width: 90,
        render: (value: Asset['status']) => (
          <Tag color={value === 'online' ? 'green' : value === 'offline' ? 'default' : 'orange'}>
            {ASSET_STATUS_LABELS[value] ?? value}
          </Tag>
        ),
      },
      {
        title: '来源',
        dataIndex: 'source',
        key: 'source',
        width: 100,
        render: (value: string) => ASSET_SOURCE_LABELS[value] ?? value,
      },
      {
        title: '最近活动',
        dataIndex: 'last_seen',
        key: 'last_seen',
        width: 170,
        render: (value: string) => formatTime(value),
      },
      {
        title: '操作',
        key: 'actions',
        width: 110,
        fixed: 'right',
        render: (_value, record) =>
          isAdmin ? (
            <Space size={4}>
              <Tooltip title="编辑">
                <Button
                  size="small"
                  icon={<EditOutlined />}
                  onClick={() => {
                    setEditing(record);
                    setEditOpen(true);
                  }}
                />
              </Tooltip>
              <Popconfirm
                title={`删除资产「${record.hostname}」？`}
                description="删除后会加入「永久忽略」列表，后续采集不再自动重建。"
                okText="删除"
                okButtonProps={{ danger: true }}
                cancelText="取消"
                onConfirm={() => handleDelete(record)}
              >
                <Tooltip title="删除">
                  <Button size="small" danger icon={<DeleteOutlined />} />
                </Tooltip>
              </Popconfirm>
            </Space>
          ) : (
            <Typography.Text type="secondary">只读</Typography.Text>
          ),
      },
    ],
    // handleImportanceChange / handleDelete 均为稳定闭包以外的一次性定义，跟随 items 刷新即可
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [isAdmin],
  );

  /** 忽略列表表格列 */
  const ignoredColumns: ColumnsType<IgnoredHost> = [
    { title: '主机名', dataIndex: 'hostname', key: 'hostname', width: 220 },
    {
      title: '说明',
      dataIndex: 'note',
      key: 'note',
      ellipsis: true,
      render: (value: string | null | undefined) => value || '-',
    },
    {
      title: '操作人',
      dataIndex: 'operator',
      key: 'operator',
      width: 120,
      render: (value: string | null | undefined) => value || 'system',
    },
    {
      title: '登记时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 170,
      render: (value: string) => formatTime(value),
    },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      render: (_value, record) =>
        isAdmin ? (
          <Button
            size="small"
            onClick={() => {
              removeIgnoredHost(record.hostname)
                .then(() => {
                  message.success(`已解除对 ${record.hostname} 的忽略`);
                  loadIgnored();
                })
                .catch(() => undefined);
            }}
          >
            解除忽略
          </Button>
        ) : (
          <Typography.Text type="secondary">只读</Typography.Text>
        ),
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">资产管理</h2>
          <div className="page-subtitle">
            共 {formatNumber(stats?.total ?? 0)} 台资产，其中自动发现 {formatNumber(stats?.auto ?? 0)}{' '}
            台
            {stats && stats.unannotated > 0
              ? `，${formatNumber(stats.unannotated)} 台尚未补录属性`
              : ''}
            ；支持按重要性 / 类型 / 部门筛选与批量标注
          </div>
        </div>
        <div className="page-toolbar">
          <Space size={8}>
            <Tooltip title="开启后，日志里首次出现的主机名会自动登记为资产（只登记、不猜测属性）">
              <Space size={6}>
                <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                  自动发现
                </Typography.Text>
                <Switch checked={autoDiscovery} onChange={handleToggleDiscovery} disabled={!isAdmin} />
              </Space>
            </Tooltip>
          </Space>
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={() => {
                setEditing(null);
                setEditOpen(true);
              }}
            >
              新建资产
            </Button>
          ) : null}
        </div>
      </div>

      {/* 统计卡片 */}
      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic
              title="资产总数"
              value={stats?.total ?? 0}
              prefix={<DatabaseOutlined />}
            />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="自动发现" value={stats?.auto ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic title="手工录入" value={stats?.manual ?? 0} />
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card className="stat-card" size="small">
            <Statistic
              title="待补录属性"
              value={stats?.unannotated ?? 0}
              valueStyle={stats && stats.unannotated > 0 ? { color: '#faad14' } : undefined}
            />
          </Card>
        </Col>
      </Row>

      {!autoDiscovery ? (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="资产自动发现已暂停"
          description="新增日志中的主机名不会再自动登记；已有资产与手工录入不受影响，可在右上角开关重新开启。"
        />
      ) : null}

      <Card>
        <Tabs
          items={[
            {
              key: 'list',
              label: '资产清单',
              children: (
                <>
                  <div className="filter-bar" style={{ marginBottom: 12 }}>
                    <Form layout="inline" onFinish={() => undefined}>
                      <Form.Item>
                        <Input.Search
                          allowClear
                          placeholder="主机名 / 显示名 / IP / 责任人"
                          style={{ width: 240 }}
                          value={keyword}
                          onChange={(event) => {
                            setKeyword(event.target.value);
                            if (!event.target.value) {
                              handleSearch('');
                            }
                          }}
                          onSearch={handleSearch}
                          enterButton={<SearchOutlined />}
                        />
                      </Form.Item>
                      <Form.Item label="类型">
                        <Select
                          allowClear
                          placeholder="全部"
                          style={{ width: 120 }}
                          options={ASSET_TYPE_OPTIONS}
                          value={filters.asset_type}
                          onChange={(value) => {
                            setFilters((prev) => ({ ...prev, asset_type: value }));
                            setPage(1);
                          }}
                        />
                      </Form.Item>
                      <Form.Item label="重要性">
                        <Select
                          allowClear
                          placeholder="全部"
                          style={{ width: 100 }}
                          options={IMPORTANCE_OPTIONS}
                          value={filters.importance}
                          onChange={(value) => {
                            setFilters((prev) => ({ ...prev, importance: value }));
                            setPage(1);
                          }}
                        />
                      </Form.Item>
                      <Form.Item label="状态">
                        <Select
                          allowClear
                          placeholder="全部"
                          style={{ width: 110 }}
                          options={ASSET_STATUS_OPTIONS}
                          value={filters.status}
                          onChange={(value) => {
                            setFilters((prev) => ({ ...prev, status: value }));
                            setPage(1);
                          }}
                        />
                      </Form.Item>
                      <Form.Item label="来源">
                        <Select
                          allowClear
                          placeholder="全部"
                          style={{ width: 120 }}
                          options={ASSET_SOURCE_OPTIONS}
                          value={filters.source}
                          onChange={(value) => {
                            setFilters((prev) => ({ ...prev, source: value }));
                            setPage(1);
                          }}
                        />
                      </Form.Item>
                    </Form>
                  </div>

                  {/* 批量操作条：有选中项时才出现，避免空白占位 */}
                  {selectedKeys.length > 0 ? (
                    <Space style={{ marginBottom: 12 }} wrap>
                      <Typography.Text>
                        已选 <strong>{selectedKeys.length}</strong> 项
                      </Typography.Text>
                      {isAdmin ? (
                        <>
                          <Button
                            size="small"
                            onClick={() => {
                              bulkForm.resetFields();
                              setBulkOpen(true);
                            }}
                          >
                            批量标注
                          </Button>
                          <Popconfirm
                            title={`删除选中的 ${selectedKeys.length} 个资产？`}
                            description="删除后会加入「永久忽略」列表，后续采集不再自动重建。"
                            okText="删除"
                            okButtonProps={{ danger: true }}
                            cancelText="取消"
                            onConfirm={handleBulkDelete}
                          >
                            <Button size="small" danger>
                              批量删除
                            </Button>
                          </Popconfirm>
                        </>
                      ) : null}
                      <Button size="small" type="link" onClick={() => setSelectedKeys([])}>
                        取消选择
                      </Button>
                    </Space>
                  ) : null}

                  <Table<Asset>
                    rowKey="id"
                    size="small"
                    loading={loading}
                    columns={columns}
                    dataSource={items}
                    scroll={{ x: 1400 }}
                    rowSelection={{
                      selectedRowKeys: selectedKeys,
                      onChange: (keys) => setSelectedKeys(keys as string[]),
                    }}
                    onRow={(record) => ({
                      onDoubleClick: () => setDetail(record),
                    })}
                    locale={{
                      emptyText: (
                        <Empty
                          image={Empty.PRESENTED_IMAGE_SIMPLE}
                          description={
                            autoDiscovery
                              ? '暂无资产。开启自动发现后，新的日志会自动登记主机；也可点右上角「新建资产」手工添加。'
                              : '暂无资产。自动发现已暂停，可手工新建或开启自动发现。'
                          }
                        />
                      ),
                    }}
                    pagination={{
                      current: page,
                      pageSize: size,
                      total,
                      showSizeChanger: true,
                      showTotal: (value) => `共 ${formatNumber(value)} 台`,
                      onChange: (nextPage, nextSize) => {
                        setPage(nextPage);
                        setSize(nextSize);
                      },
                    }}
                  />
                </>
              ),
            },
            {
              key: 'ignored',
              label: `永久忽略（${ignored.length}）`,
              children: (
                <>
                  <Alert
                    type="info"
                    showIcon
                    style={{ marginBottom: 12 }}
                    message="这里的主机名不会被自动发现"
                    description="删除资产时默认会登记到此列表；也可以手工添加「不想采集进来」的主机名。解除忽略后，下一次采集中出现即会被重新登记。"
                  />
                  <Space style={{ marginBottom: 12 }}>
                    <Input.Search
                      allowClear
                      placeholder="输入要忽略的主机名"
                      style={{ width: 280 }}
                      enterButton="添加"
                      onSearch={(value) => {
                        const hostname = value.trim();
                        if (!hostname) {
                          message.warning('请输入主机名');
                          return;
                        }
                        addIgnoredHost({ hostname, note: '手工添加' })
                          .then(setIgnored)
                          .then(() => {
                            message.success(`已忽略 ${hostname}`);
                            load();
                          })
                          .catch(() => undefined);
                      }}
                    />
                    <Button loading={ignoredLoading} onClick={loadIgnored}>
                      刷新
                    </Button>
                  </Space>
                  <Table<IgnoredHost>
                    rowKey="hostname"
                    size="small"
                    loading={ignoredLoading}
                    columns={ignoredColumns}
                    dataSource={ignored}
                    pagination={{ pageSize: 20, hideOnSinglePage: true }}
                    locale={{ emptyText: '暂无忽略项' }}
                  />
                </>
              ),
            },
            {
              key: 'help',
              label: '说明',
              children: (
                <Typography.Paragraph style={{ marginBottom: 0 }}>
                  <ul style={{ paddingInlineStart: 20, lineHeight: 2 }}>
                    <li>
                      <strong>只登记，不猜测</strong>：自动发现只把主机的「名字」记下来，资产的
                      类型（默认「未分类」）、重要性（默认 3 级）、状态（默认「未知」）都保持中性，
                      不会根据主机名叫 <code>db-01</code> 就推断成数据库服务器。需要时再人工补录。
                    </li>
                    <li>
                      <strong>主机名即标识</strong>：资产与日志通过 host 字段关联。若采集端上报的
                      host 与实际主机名不一致，请在这里改成一致的值，否则告警关联不到资产。
                    </li>
                    <li>
                      <strong>重要性的用途</strong>：1~5 级会参与后续的风险评分计算，数值越大
                      代表越关键，建议优先标注核心业务与对外暴露的资产。
                    </li>
                    <li>
                      <strong>永久忽略</strong>：删除资产默认加入忽略列表，避免下一次采集又把它
                      建回来；如果只是想清理列表而不想阻止采集，删除时可解除忽略（当前界面默认忽略）。
                    </li>
                  </ul>
                </Typography.Paragraph>
              ),
            },
          ]}
          onChange={(key) => {
            if (key === 'ignored') {
              loadIgnored();
            }
          }}
        />
      </Card>

      <AssetEditModal
        open={editOpen}
        initial={editing}
        onClose={() => setEditOpen(false)}
        onSaved={load}
      />

      <AssetDrawer
        open={detail !== null}
        asset={detail}
        onClose={() => setDetail(null)}
        onEdit={(asset) => {
          setEditing(asset);
          setDetail(null);
          setEditOpen(true);
        }}
      />

      <Modal
        open={bulkOpen}
        title={`批量标注 ${selectedKeys.length} 个资产`}
        okText="保存"
        cancelText="取消"
        onOk={handleBulkSubmit}
        onCancel={() => setBulkOpen(false)}
        destroyOnClose
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="只填写需要统一的字段，留空的项保持各自原值不变"
        />
        <Form form={bulkForm} layout="vertical" preserve={false}>
          <Form.Item name="importance" label="重要性">
            <Select allowClear options={IMPORTANCE_OPTIONS} placeholder="不修改" />
          </Form.Item>
          <Form.Item name="asset_type" label="资产类型">
            <Select allowClear options={ASSET_TYPE_OPTIONS} placeholder="不修改" />
          </Form.Item>
          <Form.Item name="owner" label="责任人">
            <Input placeholder="不修改" maxLength={128} />
          </Form.Item>
          <Form.Item name="department" label="所属部门">
            <Input placeholder="不修改" maxLength={128} />
          </Form.Item>
          <Form.Item name="status" label="状态">
            <Select allowClear options={ASSET_STATUS_OPTIONS} placeholder="不修改" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}