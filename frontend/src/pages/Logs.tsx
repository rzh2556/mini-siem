/** 日志检索页面：全文检索 + 多维筛选 + 服务端分页，筛选条件与 URL 查询参数保持同步。 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { ReactNode } from 'react';
import {
  Button,
  Card,
  Col,
  Descriptions,
  Drawer,
  Empty,
  Form,
  Input,
  message,
  Popconfirm,
  Row,
  Select,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { TIME_RANGE_OPTIONS } from '../api/constants';
import {
  bulkDeleteLogs,
  deleteLog,
  deleteUploadBatch,
  fetchLogFilters,
  listUploadBatches,
  searchLogs,
} from '../api/endpoints';
import type { LogEvent, LogFilters, LogQuery, UploadBatchItem } from '../api/types';
import { formatTime } from '../utils/format';
import UploadLogModal from '../components/UploadLogModal';
import { usePermissions } from '../components/RequireAuth';

/** 默认不限时间：检索属于主动查询，默认加 24 小时窗口会导致导入历史日志后“查不到内容” */
const DEFAULT_FROM = '';

/** 筛选表单字段（全部按字符串处理，提交时由后端解析） */
interface LogFilterForm {
  source_type?: string;
  host?: string;
  src_ip?: string;
  user?: string;
  level?: string;
  status_code?: string;
  matched_rule?: string;
  from?: string;
}

/** 根据 HTTP 状态码返回展示颜色 */
function statusColor(code?: number | null): string {
  if (code === undefined || code === null) {
    return 'default';
  }
  if (code >= 500) {
    return 'red';
  }
  if (code >= 400) {
    return 'orange';
  }
  if (code >= 300) {
    return 'blue';
  }
  return 'green';
}

/** 渲染日志检索页面。 */
export default function Logs() {
  const { isAdmin } = usePermissions();
  const [searchParams, setSearchParams] = useSearchParams();
  const [form] = Form.useForm<LogFilterForm>();
  const [items, setItems] = useState<LogEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState<LogFilters>({ source_types: [], hosts: [], levels: [] });
  const [keyword, setKeyword] = useState('');
  const [uploadOpen, setUploadOpen] = useState(false);
  // 上传批次管理抽屉：展示每次文件上传的记录，支持整批删除
  const [batchOpen, setBatchOpen] = useState(false);
  const [batches, setBatches] = useState<UploadBatchItem[]>([]);
  const [batchTotal, setBatchTotal] = useState(0);
  const [batchPage, setBatchPage] = useState(1);
  const [batchLoading, setBatchLoading] = useState(false);
  // 表格勾选的日志 ID：支持跨页选择后批量删除
  const [selectedRowKeys, setSelectedRowKeys] = useState<string[]>([]);
  const [batchDeleting, setBatchDeleting] = useState(false);

  /** 从 URL 查询参数解析检索条件，默认不限时间 */
  const query: LogQuery = useMemo(() => {
    const statusCode = searchParams.get('status_code');
    const size = Number(searchParams.get('size') ?? 20);
    // 空字符串代表“不限时间”，转成 undefined 后不会作为请求参数发送
    const from = (searchParams.get('from') ?? DEFAULT_FROM) || undefined;
    return {
      q: searchParams.get('q') ?? undefined,
      source_type: searchParams.get('source_type') ?? undefined,
      host: searchParams.get('host') ?? undefined,
      src_ip: searchParams.get('src_ip') ?? undefined,
      user: searchParams.get('user') ?? undefined,
      level: searchParams.get('level') ?? undefined,
      status_code: statusCode ? Number(statusCode) : undefined,
      matched_rule: searchParams.get('matched_rule') ?? undefined,
      from,
      to: searchParams.get('to') ?? undefined,
      sort: searchParams.get('sort') ?? 'timestamp',
      order: searchParams.get('order') === 'asc' ? 'asc' : 'desc',
      page: Number(searchParams.get('page') ?? 1),
      size: Number.isNaN(size) ? 20 : size,
    };
  }, [searchParams]);

  /** 按当前条件检索日志 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await searchLogs(query);
      setItems(data.items);
      setTotal(data.total);
    } catch {
      // 错误提示已由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [query]);

  useEffect(() => {
    load();
  }, [load]);

  /** 加载筛选项（来源类型、主机、等级） */
  const loadFilters = useCallback(() => {
    // 筛选项覆盖最近 30 天，避免导入历史日志后下拉框里看不到对应的来源类型 / 主机
    fetchLogFilters(720)
      .then(setFilters)
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    loadFilters();
  }, [loadFilters]);

  /** 上传解析成功后的处理：刷新筛选项与当前检索结果，让新入库日志立即可见 */
  const handleUploadSuccess = () => {
    loadFilters();
    load();
  };

  /** 加载上传批次列表（按页拉取，默认每页 10 条） */
  const loadBatches = useCallback((page = 1) => {
    setBatchLoading(true);
    listUploadBatches(page, 10)
      .then((data) => {
        setBatches(data.items);
        setBatchTotal(data.total);
        setBatchPage(page);
      })
      .catch(() => undefined)
      .finally(() => setBatchLoading(false));
  }, []);

  /** 删除某条日志，成功后刷新检索结果与批次列表 */
  const handleDeleteLog = (id: string) => {
    deleteLog(id)
      .then(() => {
        message.success('已删除该条日志');
        load();
        if (batchOpen) {
          loadBatches(batchPage);
        }
      })
      .catch(() => undefined);
  };

  /** 删除某次上传产生的全部日志，成功后刷新批次列表与检索结果 */
  const handleDeleteBatch = (batchId: string) => {
    deleteUploadBatch(batchId)
      .then((res) => {
        message.success(`已删除该批次的 ${res.deleted} 条日志`);
        loadBatches(1);
        load();
      })
      .catch(() => undefined);
  };

  /** 批量删除勾选的日志，成功后清空选择并刷新 */
  const handleBulkDelete = () => {
    setBatchDeleting(true);
    bulkDeleteLogs(selectedRowKeys)
      .then((res) => {
        message.success(`已删除 ${res.deleted} 条日志`);
        setSelectedRowKeys([]);
        load();
        if (batchOpen) {
          loadBatches(batchPage);
        }
      })
      .catch(() => undefined)
      .finally(() => setBatchDeleting(false));
  };

  // 搜索框与筛选表单跟随 URL 变化（例如从告警页跳转携带 src_ip 时）
  useEffect(() => {
    const nextKeyword = query.q ?? '';
    if (pendingKeyword.current !== null) {
      // 这次变更可能只是自己刚写入的防抖结果：URL 追平就不要再回填，避免打断输入
      const isOwnWrite = nextKeyword === pendingKeyword.current;
      pendingKeyword.current = null;
      if (!isOwnWrite) {
        setKeyword(nextKeyword);
      }
    } else {
      setKeyword(nextKeyword);
    }
    form.setFieldsValue({
      source_type: query.source_type,
      host: query.host,
      src_ip: query.src_ip,
      user: query.user,
      level: query.level,
      status_code: query.status_code !== undefined ? String(query.status_code) : undefined,
      matched_rule: query.matched_rule,
      from: query.from ?? DEFAULT_FROM,
    });
  }, [form, query]);

  /** 合并写入 URL 查询参数并触发重新检索，默认回到第一页 */
  const applyParams = useCallback(
    (patch: Record<string, unknown>, resetPage = true) => {
      const next = new URLSearchParams(searchParams);
      Object.entries(patch).forEach(([key, value]) => {
        if (value === undefined || value === null || value === '') {
          next.delete(key);
        } else {
          next.set(key, String(value));
        }
      });
      if (resetPage) {
        next.set('page', '1');
      }
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  // 关键词和筛选条件的每次击键都会改写 URL 并触发一次后端检索，连续输入时请求会成串堆积，
  // 因此用 350ms 尾触发防抖把一次输入过程合并成一次检索
  const debounceTimer = useRef<number | null>(null);
  // 记录输入框最近一次写入 URL 的关键词：URL 更新有延迟，同步 effect 若直接回填会把
  // 用户已经敲进去的新字符倒退回旧值，所以用这个值区分「自己的写入」和「外部改写」
  const pendingKeyword = useRef<string | null>(null);
  // 防抖窗口内可能先后改了关键词和某个筛选条件，必须把两次改动累积起来一起提交，
  // 否则后一次调用会把前一次的 patch 覆盖掉（例如刚输入的关键词被下拉框的改动吞掉）
  const pendingPatch = useRef<Record<string, unknown>>({});

  /** 取消尚未触发的防抖检索（已累积的改动一并丢弃） */
  const cancelDebounce = useCallback(() => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    pendingPatch.current = {};
  }, []);

  /** 防抖版 applyParams：把窗口内的改动合并后只发一次检索 */
  const applyParamsDebounced = useCallback(
    (patch: Record<string, unknown>) => {
      if (debounceTimer.current !== null) {
        window.clearTimeout(debounceTimer.current);
      }
      pendingPatch.current = { ...pendingPatch.current, ...patch };
      debounceTimer.current = window.setTimeout(() => {
        debounceTimer.current = null;
        const merged = pendingPatch.current;
        pendingPatch.current = {};
        applyParams(merged);
      }, 350);
    },
    [applyParams],
  );

  // 卸载时清掉未触发的定时器，避免离开页面后仍去改写 URL
  useEffect(() => cancelDebounce, [cancelDebounce]);

  /** 提交全文检索关键字（回车或点搜索时立即生效，不再等待防抖） */
  const handleSearchKeyword = (value: string) => {
    cancelDebounce();
    pendingKeyword.current = value.trim();
    applyParams({ q: value.trim() || undefined });
  };

  /** 关键词输入：输入框立即回显，检索请求走防抖 */
  const handleKeywordChange = (value: string) => {
    setKeyword(value);
    pendingKeyword.current = value.trim();
    applyParamsDebounced({ q: value.trim() || undefined });
  };

  /** 重置全部检索条件 */
  const handleReset = () => {
    cancelDebounce();
    pendingKeyword.current = null;
    setKeyword('');
    form.resetFields();
    applyParams({
      q: undefined,
      source_type: undefined,
      host: undefined,
      src_ip: undefined,
      user: undefined,
      level: undefined,
      status_code: undefined,
      matched_rule: undefined,
      from: DEFAULT_FROM,
    });
  };

  /** 行展开内容：归一化字段 + 命中规则 + 原始日志 */
  const renderExpanded = (record: LogEvent) => {
    const detailItems: { label: string; value: ReactNode }[] = [
      { label: '事件 ID', value: record.id || '-' },
      { label: '时间', value: formatTime(record.timestamp) },
      { label: '主机', value: record.host || '-' },
      { label: '来源类型', value: record.source_type || '-' },
      { label: '等级', value: record.level || '-' },
      { label: '源 IP', value: record.src_ip || '-' },
      { label: '源端口', value: record.src_port ?? '-' },
      { label: '目标 IP', value: record.dst_ip || '-' },
      { label: '目标端口', value: record.dst_port ?? '-' },
      { label: '用户', value: record.user || '-' },
      { label: '请求方法', value: record.method || '-' },
      { label: 'URL', value: record.url || '-' },
      { label: '路径', value: record.path || '-' },
      { label: '查询串', value: record.query || '-' },
      { label: '状态码', value: record.status_code ?? '-' },
      { label: 'User-Agent', value: record.user_agent || '-' },
      { label: 'Windows 事件 ID', value: record.event_id ?? '-' },
      { label: '日志通道', value: record.channel || '-' },
      { label: '进程', value: record.process || '-' },
      { label: '命令行', value: record.command || '-' },
      { label: '消息', value: record.message || '-' },
      {
        label: '地理位置',
        value: record.geo
          ? [record.geo.country, record.geo.city].filter(Boolean).join(' / ') || '未知'
          : '-',
      },
    ];

    return (
      <div>
        <div className="section-label">归一化字段</div>
        <Descriptions column={{ xs: 1, sm: 2, lg: 3 }} size="small" bordered>
          {detailItems.map((item) => (
            <Descriptions.Item key={item.label} label={item.label}>
              <span style={{ wordBreak: 'break-all' }}>{item.value}</span>
            </Descriptions.Item>
          ))}
        </Descriptions>

        <div className="section-label">命中规则</div>
        {record.matched_rules && record.matched_rules.length > 0 ? (
          record.matched_rules.map((rule) => (
            <Tag key={rule} color="red">
              {rule}
            </Tag>
          ))
        ) : (
          <span className="text-tertiary">未命中任何规则</span>
        )}

        {record.tags && record.tags.length > 0 ? (
          <>
            <div className="section-label">标签</div>
            {record.tags.map((tag) => (
              <Tag key={tag} color="blue">
                {tag}
              </Tag>
            ))}
          </>
        ) : null}

        <div className="section-label">原始日志</div>
        <pre className="raw-block">{record.raw || '（无原始内容）'}</pre>
      </div>
    );
  };

  /** 表格列定义 */
  const columns: ColumnsType<LogEvent> = [
    {
      title: '时间',
      dataIndex: 'timestamp',
      key: 'timestamp',
      width: 175,
      render: (value: string) => formatTime(value),
    },
    {
      title: '来源类型',
      dataIndex: 'source_type',
      key: 'source_type',
      width: 110,
      render: (value?: string | null) => (value ? <Tag color="cyan">{value}</Tag> : '-'),
    },
    {
      title: '主机',
      dataIndex: 'host',
      key: 'host',
      width: 140,
      render: (value?: string | null) => value || '-',
    },
    {
      title: '源 IP',
      dataIndex: 'src_ip',
      key: 'src_ip',
      width: 140,
      render: (value?: string | null) => value || '-',
    },
    {
      title: '用户',
      dataIndex: 'user',
      key: 'user',
      width: 110,
      render: (value?: string | null) => value || '-',
    },
    {
      title: '请求',
      key: 'request',
      width: 320,
      render: (_value, record) => {
        const text = [record.method, record.url || record.path].filter(Boolean).join(' ');
        if (!text) {
          return record.message ? (
            <Tooltip title={record.message}>
              <span className="table-cell-ellipsis">{record.message}</span>
            </Tooltip>
          ) : (
            '-'
          );
        }
        return (
          <Tooltip title={text}>
            <span className="table-cell-ellipsis">{text}</span>
          </Tooltip>
        );
      },
    },
    {
      title: '状态码',
      dataIndex: 'status_code',
      key: 'status_code',
      width: 92,
      render: (code?: number | null) =>
        code === undefined || code === null ? '-' : <Tag color={statusColor(code)}>{code}</Tag>,
    },
    {
      title: '命中规则',
      dataIndex: 'matched_rules',
      key: 'matched_rules',
      width: 220,
      render: (rules?: string[] | null) =>
        rules && rules.length > 0 ? (
          <>
            {rules.map((rule) => (
              <Tag key={rule} color="red">
                {rule}
              </Tag>
            ))}
          </>
        ) : (
          '-'
        ),
    },
    {
      title: '操作',
      key: 'action',
      width: 80,
      fixed: 'right',
      render: (_value, record) =>
        !isAdmin ? (
          <Typography.Text type="secondary">只读</Typography.Text>
        ) : record.id ? (
          <Popconfirm
            title="删除这条日志？"
            description="删除后不可恢复"
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => handleDeleteLog(record.id as string)}
          >
            <Button type="link" danger size="small">
              删除
            </Button>
          </Popconfirm>
        ) : (
          '-'
        ),
    },
  ];

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">日志检索</h2>
          <div className="page-subtitle">支持 AND / OR / NOT 全文语法与多维条件过滤</div>
        </div>
        <div className="page-toolbar">
          <Button
            onClick={() => {
              setBatchOpen(true);
              loadBatches(1);
            }}
          >
            上传记录
          </Button>
          {isAdmin ? (
            <Button type="primary" onClick={() => setUploadOpen(true)}>
              上传日志文件
            </Button>
          ) : null}
          <Input.Search
            allowClear
            style={{ width: 320 }}
            placeholder="全文检索，如 failed AND ssh NOT internal"
            value={keyword}
            onChange={(event) => handleKeywordChange(event.target.value)}
            onSearch={handleSearchKeyword}
          />
          <Button onClick={load}>刷新</Button>
          <Button onClick={handleReset}>重置条件</Button>
        </div>
      </div>

      <Card className="filter-bar">
        <Form<LogFilterForm>
          form={form}
          layout="vertical"
          onValuesChange={(_changed, allValues) => applyParamsDebounced({ ...allValues })}
        >
          <Row gutter={12}>
            <Col xs={12} md={4}>
              <Form.Item name="source_type" label="来源类型">
                <Select
                  allowClear
                  placeholder="全部"
                  options={filters.source_types.map((item) => ({ label: item, value: item }))}
                />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="host" label="主机">
                <Select
                  allowClear
                  showSearch
                  placeholder="全部"
                  options={filters.hosts.map((item) => ({ label: item, value: item }))}
                />
              </Form.Item>
            </Col>
            <Col xs={12} md={3}>
              <Form.Item name="level" label="等级">
                <Select
                  allowClear
                  placeholder="全部"
                  options={filters.levels.map((item) => ({ label: item, value: item }))}
                />
              </Form.Item>
            </Col>
            <Col xs={12} md={3}>
              <Form.Item name="status_code" label="状态码">
                <Input allowClear placeholder="如 404" />
              </Form.Item>
            </Col>
            <Col xs={12} md={4}>
              <Form.Item name="src_ip" label="源 IP">
                <Input allowClear placeholder="如 1.2.3.4" />
              </Form.Item>
            </Col>
            <Col xs={12} md={3}>
              <Form.Item name="user" label="用户">
                <Input allowClear placeholder="用户名" />
              </Form.Item>
            </Col>
            <Col xs={12} md={3}>
              <Form.Item name="matched_rule" label="命中规则 ID">
                <Input allowClear placeholder="规则 ID" />
              </Form.Item>
            </Col>
            <Col xs={12} md={3}>
              <Form.Item name="from" label="时间范围">
                <Select options={TIME_RANGE_OPTIONS} />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Card>

      <Card>
        <div className="table-toolbar">
          {isAdmin ? (
            <>
              <Popconfirm
                title={`删除选中的 ${selectedRowKeys.length} 条日志？`}
                description="删除后不可恢复"
                okText="删除"
                okButtonProps={{ danger: true }}
                cancelText="取消"
                disabled={selectedRowKeys.length === 0}
                onConfirm={handleBulkDelete}
              >
                <Button
                  danger
                  disabled={selectedRowKeys.length === 0}
                  loading={batchDeleting}
                >
                  批量删除{selectedRowKeys.length > 0 ? `（${selectedRowKeys.length}）` : ''}
                </Button>
              </Popconfirm>
              <span className="table-toolbar__hint">勾选左侧复选框可批量删除，支持跨页选择</span>
            </>
          ) : null}
        </div>
        <Table<LogEvent>
          rowKey={(record) => record.id ?? `${record.timestamp}-${record.src_ip ?? ''}-${record.host ?? ''}`}
          size="small"
          loading={loading}
          columns={columns}
          dataSource={items}
          rowSelection={{
            selectedRowKeys,
            onChange: (keys) => setSelectedRowKeys(keys as string[]),
            getCheckboxProps: (record) => ({ disabled: !record.id }),
            preserveSelectedRowKeys: true,
          }}
          scroll={{ x: 1440 }}
          locale={{ emptyText: <Empty description="暂无符合条件的日志" /> }}
          expandable={{
            expandedRowRender: renderExpanded,
            rowExpandable: () => true,
          }}
          pagination={{
            current: query.page ?? 1,
            pageSize: query.size ?? 20,
            total,
            showSizeChanger: true,
            showQuickJumper: true,
            showTotal: (count) => `共 ${count} 条日志`,
            onChange: (page, size) => applyParams({ page, size }, false),
          }}
        />
      </Card>

      <UploadLogModal
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onSuccess={handleUploadSuccess}
      />

      <Drawer
        title="上传记录（可按批次整批删除）"
        width={780}
        open={batchOpen}
        onClose={() => setBatchOpen(false)}
        extra={
          <Button size="small" onClick={() => loadBatches(batchPage)}>
            刷新
          </Button>
        }
      >
        <Table<UploadBatchItem>
          rowKey="batch_id"
          size="small"
          loading={batchLoading}
          dataSource={batches}
          locale={{ emptyText: <Empty description="暂无上传记录" /> }}
          pagination={{
            current: batchPage,
            pageSize: 10,
            total: batchTotal,
            showSizeChanger: false,
            showTotal: (count) => `共 ${count} 次上传`,
            onChange: (page) => loadBatches(page),
          }}
          columns={[
            {
              title: '文件名',
              dataIndex: 'filename',
              key: 'filename',
              render: (value?: string | null) => value || '-',
            },
            {
              title: '主机',
              dataIndex: 'host',
              key: 'host',
              width: 130,
              render: (value?: string | null) => value || '-',
            },
            {
              title: '类型',
              dataIndex: 'source_type',
              key: 'source_type',
              width: 90,
              render: (value?: string | null) => value || '-',
            },
            { title: '入库', dataIndex: 'accepted', key: 'accepted', width: 70 },
            { title: '剩余', dataIndex: 'current', key: 'current', width: 70 },
            {
              title: '上传时间',
              dataIndex: 'created_at',
              key: 'created_at',
              width: 165,
              render: (value?: string | null) => (value ? formatTime(value) : '-'),
            },
            {
              title: '操作',
              key: 'action',
              width: 96,
              render: (_value, record) =>
                isAdmin ? (
                  <Popconfirm
                    title="删除整批日志？"
                    description={`将删除该次上传剩余的 ${record.current} 条日志`}
                    okText="删除"
                    okButtonProps={{ danger: true }}
                    cancelText="取消"
                    onConfirm={() => handleDeleteBatch(record.batch_id)}
                  >
                    <Button type="link" danger size="small">
                      整批删除
                    </Button>
                  </Popconfirm>
                ) : (
                  <Typography.Text type="secondary">只读</Typography.Text>
                ),
            },
          ]}
        />
      </Drawer>
    </div>
  );
}
