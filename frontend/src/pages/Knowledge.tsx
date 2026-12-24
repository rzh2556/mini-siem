/**
 * 安全知识库：沉淀处置经验、分析方法与规则说明，支撑分析与决策。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Col,
  Drawer,
  Empty,
  Form,
  Input,
  List,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import { DeleteOutlined, EditOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { createArticle, deleteArticle, fetchArticle, fetchArticles, updateArticle } from '../api/endpoints';
import type { KbArticle } from '../api/types';
import { formatTime } from '../utils/format';
import { usePermissions } from '../components/RequireAuth';

/** 常用分类 */
const CATEGORY_SUGGESTIONS = ['处置手册', '分析方法', '规则说明', '攻击手法', '应急响应', '其他'];

/** 渲染知识库页面。 */
export default function Knowledge() {
  const { isAdmin } = usePermissions();
  const [items, setItems] = useState<KbArticle[]>([]);
  const [total, setTotal] = useState(0);
  const [categories, setCategories] = useState<Record<string, number>>({});
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [category, setCategory] = useState<string | undefined>();
  const [keyword, setKeyword] = useState('');
  const [detail, setDetail] = useState<KbArticle | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<KbArticle | null>(null);
  const [form] = Form.useForm();

  /** 加载列表 */
  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchArticles({
        page,
        size: 12,
        category,
        keyword: keyword || undefined,
      });
      setItems(data.items);
      setTotal(data.total);
      setCategories(data.categories ?? {});
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, [page, category, keyword]);

  useEffect(() => {
    load();
  }, [load]);

  /** 打开详情（拉完整正文） */
  const openDetail = (article: KbArticle) => {
    setDetail(article);
    fetchArticle(article.id)
      .then(setDetail)
      .catch(() => undefined);
  };

  /** 打开编辑器 */
  const openEditor = (article: KbArticle | null) => {
    setEditing(article);
    setEditorOpen(true);
    if (article) {
      fetchArticle(article.id)
        .then((full) => form.setFieldsValue(full))
        .catch(() => undefined);
    } else {
      form.resetFields();
    }
  };

  /** 保存 */
  const handleSave = async () => {
    const values = await form.validateFields();
    const payload = {
      title: values.title,
      category: values.category || '其他',
      tags: values.tags || [],
      content: values.content,
    };
    const action = editing ? updateArticle(editing.id, payload) : createArticle(payload);
    action
      .then(() => {
        message.success(editing ? '知识已更新' : '知识已保存');
        setEditorOpen(false);
        setEditing(null);
        form.resetFields();
        load();
      })
      .catch(() => undefined);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2 className="page-title">安全知识库</h2>
          <div className="page-subtitle">
            共 {total} 条知识；把重复出现的处置过程沉淀下来，减少下次重复排查
          </div>
        </div>
        <div className="page-toolbar">
          <Button icon={<ReloadOutlined />} onClick={load}>
            刷新
          </Button>
          {isAdmin ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => openEditor(null)}>
              新建知识
            </Button>
          ) : null}
        </div>
      </div>

      <Card style={{ marginBottom: 16 }} size="small">
        <Space wrap size={8}>
          <Input.Search
            allowClear
            placeholder="搜索标题或正文"
            style={{ width: 260 }}
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            onSearch={() => setPage(1)}
          />
          <Tag
            color={category ? undefined : 'blue'}
            style={{ cursor: 'pointer' }}
            onClick={() => {
              setCategory(undefined);
              setPage(1);
            }}
          >
            全部
          </Tag>
          {Object.entries(categories).map(([name, count]) => (
            <Tag
              key={name}
              color={category === name ? 'blue' : undefined}
              style={{ cursor: 'pointer' }}
              onClick={() => {
                setCategory(name);
                setPage(1);
              }}
            >
              {name} {count}
            </Tag>
          ))}
        </Space>
      </Card>

      <List
        loading={loading}
        grid={{ gutter: 16, xs: 1, sm: 1, md: 2, lg: 3 }}
        dataSource={items}
        locale={{ emptyText: <Empty description="还没有知识条目，点右上角新建" /> }}
        pagination={{
          current: page,
          pageSize: 12,
          total,
          onChange: setPage,
          hideOnSinglePage: true,
          style: { textAlign: 'center', marginTop: 16 },
        }}
        renderItem={(article) => (
          <List.Item>
            <Card
              size="small"
              className="card-lift"
              hoverable
              onClick={() => openDetail(article)}
              title={
                <Space size={6}>
                  <Tag color="blue">{article.category}</Tag>
                  <Typography.Text ellipsis style={{ maxWidth: 180 }}>
                    {article.title}
                  </Typography.Text>
                </Space>
              }
              extra={
                isAdmin ? (
                  <Space size={2} onClick={(event) => event.stopPropagation()}>
                    <Button size="small" type="text" icon={<EditOutlined />} onClick={() => openEditor(article)} />
                    <Popconfirm
                      title="删除这条知识？"
                      okText="删除"
                      okButtonProps={{ danger: true }}
                      cancelText="取消"
                      onConfirm={() => {
                        deleteArticle(article.id)
                          .then(() => {
                            message.success('已删除');
                            load();
                          })
                          .catch(() => undefined);
                      }}
                    >
                      <Button size="small" type="text" danger icon={<DeleteOutlined />} />
                    </Popconfirm>
                  </Space>
                ) : null
              }
            >
              <Typography.Paragraph type="secondary" ellipsis={{ rows: 3 }} style={{ marginBottom: 8 }}>
                {article.excerpt}
              </Typography.Paragraph>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {article.author || 'system'} · {formatTime(article.updated_at)}
              </Typography.Text>
            </Card>
          </List.Item>
        )}
      />

      <Drawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        width={720}
        title={detail?.title ?? '知识详情'}
      >
        {detail ? (
          <>
            <Space wrap style={{ marginBottom: 12 }}>
              <Tag color="blue">{detail.category}</Tag>
              {(detail.tags ?? []).map((tag) => (
                <Tag key={tag}>{tag}</Tag>
              ))}
            </Space>
            <Typography.Paragraph type="secondary" style={{ fontSize: 12 }}>
              {detail.author || 'system'} · 创建于 {formatTime(detail.created_at)} · 更新于{' '}
              {formatTime(detail.updated_at)}
            </Typography.Paragraph>
            {/* 正文按纯文本保留换行展示：不引入 Markdown 依赖，避免为一个页面增加打包体积 */}
            <pre className="json-block" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
              {detail.content}
            </pre>
          </>
        ) : null}
      </Drawer>

      <Modal
        open={editorOpen}
        title={editing ? '编辑知识' : '新建知识'}
        okText="保存"
        cancelText="取消"
        width={720}
        onOk={handleSave}
        onCancel={() => {
          setEditorOpen(false);
          setEditing(null);
        }}
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Form.Item name="title" label="标题" rules={[{ required: true, message: '请填写标题' }]}>
            <Input maxLength={255} placeholder="如 SSH 暴力破解处置流程" />
          </Form.Item>
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="category" label="分类">
                <Select
                  allowClear
                  options={CATEGORY_SUGGESTIONS.map((value) => ({ value, label: value }))}
                  placeholder="默认「其他」"
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="tags" label="标签">
                <Select mode="tags" placeholder="回车添加" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item
            name="content"
            label="正文"
            rules={[{ required: true, message: '请填写正文' }]}
            extra="支持纯文本，建议按「现象 → 排查 → 处置 → 复盘」组织"
          >
            <Input.TextArea rows={12} maxLength={50000} showCount />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}