/**
 * 工单中心：把安全事件转为工单，跟踪处置流程并形成闭环。
 *
 * 页面分两部分：上方统计条（各状态数量 / 超期数），下方工单表格 + 详情抽屉。
 * 状态流转遵循后端状态机，只展示当前状态允许的下一步按钮。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Col,
  Drawer,
  Empty,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Space,
  Statistic,
  Table,
  Tag,
  Timeline,
  Tooltip,
  Typography,
  message,
} from 'antd';
import { CheckCircleOutlined, ClockCircleOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import {
  addTicketComment,
  createTicket,
  fetchTicket,
  fetchTickets,
  fetchTicketStats,
  fetchUserOptions,
  updateTicket,
  type UserOption,
} from '../api/endpoints';
import {
  TICKET_PRIORITY_COLORS,
  TICKET_PRIORITY_LABELS,
  TICKET_PRIORITY_OPTIONS,
  TICKET_STATUS_COLORS,
  TICKET_STATUS_LABELS,
  TICKET_STATUS_OPTIONS,
} from '../api/constants';
import type { Ticket, TicketPriority, TicketStats, TicketStatus } from '../api/types';
import SeverityTag from '../components/SeverityTag';
import { usePermissions } from '../components/RequireAuth';
import { formatNumber, formatTime } from '../utils/format';

/** 状态机：当前状态可以流转到哪些状态（与后端 ALLOWED_TRANSITIONS 一致） */
const NEXT_STATUSES: Record<TicketStatus, TicketStatus[]> = {
  open: ['in_progress', 'review', 'closed'],
  in_progress: ['review', 'closed'],
  review: ['in_progress', 'closed'],
  closed: [],
};

/** 渲染工单中心页面。 */
export default function Tickets() {
  const { readOnly, isAdmin } = usePermissions();
  const [userOptions, setUserOptions] = useState<UserOption[]>([]);
  const [items, setItems] = useState<Ticket[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<TicketStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [statusFilter, setStatusFilter] = useState<string | undefined>();
  const [priorityFilter, setPriorityFilter] = useState<string | undefined>();
  const [keyword, setKeyword] = useState('');
  const [overdueOnly, setOverdueOnly] = useState(false);

  // 详情抽屉
  const [detail, setDetail] = useState<Ticket | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [commentText, setCommentText] = useState('');
  const [createOpen, setCreateOpen] = useState(false);
  const [createForm] = Form.useForm();

  /** 加载列表与统计 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [list, stat] = await Promise.all([
        fetchTickets({
          page,
          size,
          status: statusFilter,
          priority: priorityFilter,
          keyword: keyword || undefined,
          overdue_only: overdueOnly || undefined,
        }),
        fetchTicketStats(),
      ]);
      setItems(list.items);
      setTotal(list.total);
      setStats(stat);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [page, size, statusFilter, priorityFilter, keyword, overdueOnly]);

  useEffect(() => {
    load();
  }, [load]);

  /** 加载可选用户（分配人 / 处理人下拉框） */
  useEffect(() => {
    let cancelled = false;
    fetchUserOptions()
      .then((data) => {
        if (!cancelled) {
          setUserOptions(data.items);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  const assigneeOptions = useMemo(
    () => userOptions.map((item) => ({ value: item.username, label: item.label })),
    [userOptions],
  );

  /** 打开详情并拉取完整数据（含处置记录） */
  const openDetail = (ticket: Ticket) => {
    setDetail(ticket);
    setDetailOpen(true);
    fetchTicket(ticket.id)
      .then(setDetail)
      .catch(() => undefined);
  };

  /** 状态流转 */
  const changeStatus = (ticket: Ticket, status: TicketStatus) => {
    updateTicket(ticket.id, { status })
      .then((updated) => {
        message.success(`工单状态已更新为「${TICKET_STATUS_LABELS[status]}」`);
        setDetail(updated);
        load();
      })
      .catch(() => undefined);
  };

  /** 指派处理人 */
  const assign = (ticket: Ticket, assignee: string) => {
    updateTicket(ticket.id, { assignee })
      .then((updated) => {
        message.success('已指派处理人');
        setDetail(updated);
        load();
      })
      .catch(() => undefined);
  };

  /** 追加处置记录 */
  const submitComment = () => {
    if (!detail || !commentText.trim()) {
      message.warning('请输入处置记录内容');
      return;
    }
    addTicketComment(detail.id, commentText.trim())
      .then((updated) => {
        setDetail(updated);
        setCommentText('');
        message.success('已添加处置记录');
      })
      .catch(() => undefined);
  };

  /** 新建工单（手工，不关联告警） */
  const handleCreate = async () => {
    const values = await createForm.validateFields();
    createTicket(values)
      .then(() => {
        message.success('工单已创建');
        setCreateOpen(false);
        createForm.resetFields();
        load();
      })
      .catch(() => undefined);
  };

  /** 表格列 */
  const columns: ColumnsType<Ticket> = useMemo(
    () => [
      {
        title: '工单',
        dataIndex: 'title',
        key: 'title',
        ellipsis: true,
        render: (title: string, record) => (
          <Space size={6}>
            <Typography.Link onClick={() => openDetail(record)}>{title}</Typography.Link>
            {record.overdue ? (
              <Tooltip title="已超过 SLA 期限">
                <Tag color="red">超期</Tag>
              </Tooltip>
            ) : null}
          </Space>
        ),
      },
      {
        title: '优先级',
        dataIndex: 'priority',
        key: 'priority',
        width: 90,
        render: (value: TicketPriority) => (
          <Tag color={TICKET_PRIORITY_COLORS[value]}>{TICKET_PRIORITY_LABELS[value] ?? value}</Tag>
        ),
      },
      {
        title: '状态',
        dataIndex: 'status',
        key: 'status',
        width: 100,
        render: (value: TicketStatus) => (
          <Tag color={TICKET_STATUS_COLORS[value]}>{TICKET_STATUS_LABELS[value] ?? value}</Tag>
        ),
      },
      { title: '受影响主机', dataIndex: 'host', key: 'host', width: 140, ellipsis: true,
        render: (value?: string | null) => value || '-' },
      {
        title: '原始等级',
        dataIndex: 'severity',
        key: 'severity',
        width: 90,
        render: (value) => <SeverityTag severity={value} />,
      },
      {
        title: '风险分',
        dataIndex: 'risk_score',
        key: 'risk_score',
        width: 90,
        align: 'right',
        render: (value: number) => (value > 0 ? value.toFixed(1) : '-'),
      },
      {
        title: '处理人',
        dataIndex: 'assignee',
        key: 'assignee',
        width: 110,
        render: (value?: string | null) => value || <Typography.Text type="secondary">未指派</Typography.Text>,
      },
      {
        title: 'SLA 期限',
        dataIndex: 'sla_deadline',
        key: 'sla_deadline',
        width: 170,
        render: (value?: string | null, record?: Ticket) =>
          value ? (
            <span style={record?.overdue ? { color: '#ff4d4f' } : undefined}>{formatTime(value)}</span>
          ) : (
            '-'
          ),
      },
      { title: '创建时间', dataIndex: 'created_at', key: 'created_at', width: 170,
        render: (value: string) => formatTime(value) },
    ],
    // openDetail 是稳定的一次性定义，随 items 刷新即可
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">工单中心</h2>
          <div className="page-subtitle">
            共 {formatNumber(stats?.total ?? 0)} 张工单
            {stats && stats.overdue > 0 ? `，其中 ${stats.overdue} 张已超期` : ''}
            ；处置闭环率随状态流转自动统计
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {readOnly ? null : (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
              新建工单
            </Button>
          )}
        </div>
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        {(['open', 'in_progress', 'review', 'closed'] as TicketStatus[]).map((status) => (
          <Col xs={24} sm={12} lg={6} key={status}>
            <Card className="stat-card" size="small">
              <Statistic
                title={TICKET_STATUS_LABELS[status]}
                value={stats?.by_status?.[status] ?? 0}
                valueStyle={
                  status === 'open' && (stats?.by_status?.open ?? 0) > 0
                    ? { color: '#ff4d4f' }
                    : undefined
                }
              />
            </Card>
          </Col>
        ))}
      </Row>

      {stats && stats.overdue > 0 ? (
        <Card size="small" style={{ marginBottom: 16 }}>
          <Space>
            <ClockCircleOutlined style={{ color: '#ff4d4f' }} />
            <Typography.Text type="danger">
              {stats.overdue} 张工单已超过 SLA 期限
            </Typography.Text>
            <Button size="small" onClick={() => setOverdueOnly(true)}>
              只看超期
            </Button>
            {overdueOnly ? (
              <Button size="small" type="link" onClick={() => setOverdueOnly(false)}>
                显示全部
              </Button>
            ) : null}
          </Space>
        </Card>
      ) : null}

      <Card>
        <Space wrap style={{ marginBottom: 12 }}>
          <Input.Search
            allowClear
            placeholder="标题 / 描述 / 主机名"
            style={{ width: 240 }}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            onSearch={() => setPage(1)}
          />
          <Select
            allowClear
            placeholder="全部状态"
            style={{ width: 120 }}
            options={TICKET_STATUS_OPTIONS}
            value={statusFilter}
            onChange={(value) => {
              setStatusFilter(value);
              setPage(1);
            }}
          />
          <Select
            allowClear
            placeholder="全部优先级"
            style={{ width: 120 }}
            options={TICKET_PRIORITY_OPTIONS}
            value={priorityFilter}
            onChange={(value) => {
              setPriorityFilter(value);
              setPage(1);
            }}
          />
        </Space>

        <Table<Ticket>
          rowKey="id"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={items}
          scroll={{ x: 1200 }}
          onRow={(record) => ({ onDoubleClick: () => openDetail(record) })}
          locale={{ emptyText: <Empty description="暂无工单，可点右上角新建，或在告警详情页转工单" /> }}
          pagination={{
            current: page,
            pageSize: size,
            total,
            showSizeChanger: true,
            showTotal: (value) => `共 ${formatNumber(value)} 张`,
            onChange: (nextPage, nextSize) => {
              setPage(nextPage);
              setSize(nextSize);
            },
          }}
        />
      </Card>

      <Drawer
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
        width={620}
        title={detail ? `工单 · ${detail.title}` : '工单详情'}
      >
        {!detail ? (
          <Empty description="未选择工单" />
        ) : (
          <>
            <Space wrap style={{ marginBottom: 16 }}>
              <Tag color={TICKET_STATUS_COLORS[detail.status]}>
                {TICKET_STATUS_LABELS[detail.status]}
              </Tag>
              <Tag color={TICKET_PRIORITY_COLORS[detail.priority]}>
                {TICKET_PRIORITY_LABELS[detail.priority]}
              </Tag>
              {detail.overdue ? <Tag color="red">已超期</Tag> : null}
            </Space>

            <Space wrap style={{ marginBottom: 16 }}>
              {readOnly
                ? null
                : NEXT_STATUSES[detail.status].map((next) => (
                    <Button
                      key={next}
                      size="small"
                      type={next === 'closed' ? 'primary' : 'default'}
                      icon={next === 'closed' ? <CheckCircleOutlined /> : undefined}
                      onClick={() => changeStatus(detail, next)}
                    >
                      转为{TICKET_STATUS_LABELS[next]}
                    </Button>
                  ))}
              <Select
                size="small"
                placeholder="指派处理人"
                style={{ width: 190 }}
                showSearch
                optionFilterProp="label"
                value={detail.assignee ?? undefined}
                options={
                  detail.assignee && !assigneeOptions.some((item) => item.value === detail.assignee)
                    ? [{ value: detail.assignee, label: detail.assignee }, ...assigneeOptions]
                    : assigneeOptions
                }
                onChange={(value) => assign(detail, value)}
                disabled={readOnly}
                notFoundContent="暂无可选用户"
              />
            </Space>

            <Typography.Paragraph type="secondary" style={{ fontSize: 13 }}>
              受影响主机：{detail.host || '-'} · 源 IP：{detail.src_ip || '-'} · 风险分：
              {detail.risk_score > 0 ? detail.risk_score.toFixed(1) : '-'}
              <br />
              创建：{formatTime(detail.created_at)} · SLA 到期：{formatTime(detail.sla_deadline)}
              {detail.resolution ? (
                <>
                  <br />
                  处置结论：{detail.resolution}
                </>
              ) : null}
            </Typography.Paragraph>

            <div className="section-label">处置记录</div>
            <Timeline
              items={(detail.comments ?? []).map((comment) => ({
                children: (
                  <div>
                    <Typography.Text strong>{comment.author || 'system'}</Typography.Text>
                    <Typography.Text type="secondary" style={{ marginInlineStart: 8, fontSize: 12 }}>
                      {formatTime(comment.created_at)}
                    </Typography.Text>
                    <div>{comment.content}</div>
                  </div>
                ),
              }))}
            />

            {readOnly ? null : (
              <>
                <div className="section-label">追加处置记录</div>
                <Input.TextArea
                  rows={3}
                  value={commentText}
                  onChange={(event) => setCommentText(event.target.value)}
                  placeholder="记录排查过程与结论，便于后续复盘"
                  maxLength={4000}
                  showCount
                />
                <Button type="primary" style={{ marginTop: 8 }} onClick={submitComment}>
                  提交记录
                </Button>
              </>
            )}
          </>
        )}
      </Drawer>

      <Modal
        open={createOpen}
        title="新建工单"
        okText="创建"
        cancelText="取消"
        onOk={handleCreate}
        onCancel={() => setCreateOpen(false)}
        destroyOnClose
      >
        <Form form={createForm} layout="vertical" preserve={false}>
          <Form.Item name="title" label="标题" rules={[{ required: true, message: '请填写标题' }]}>
            <Input placeholder="如 排查 web-01 的异常登录" maxLength={255} />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={3} maxLength={4000} />
          </Form.Item>
          <Form.Item name="host" label="受影响主机">
            <Input placeholder="如 web-01" maxLength={255} />
          </Form.Item>
          <Form.Item name="priority" label="优先级">
            <Select allowClear options={TICKET_PRIORITY_OPTIONS} placeholder="留空按风险自动推断" />
          </Form.Item>
          <Form.Item
            name="assignee"
            label="分配人"
            extra={isAdmin ? '留空则自动分配给该工单受影响主机的负责人' : undefined}
          >
            {isAdmin ? (
              <Select
                allowClear
                showSearch
                optionFilterProp="label"
                placeholder="留空自动分配给负责人，或选择指定用户"
                options={assigneeOptions}
                notFoundContent="暂无可选用户"
              />
            ) : (
              <Input
                placeholder="默认自动分配给该主机的负责人"
                maxLength={128}
                disabled
              />
            )}
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}