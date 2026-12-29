/**
 * Sigma 规则导入弹窗：支持一次选择多个 .yml/.yaml 文件（批量导入，单个文件失败互不影响），
 * 也支持直接粘贴 YAML（单文件内可用 --- 分隔多条规则）。逐条展示导入/跳过/失败结果。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Descriptions,
  Modal,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  Upload,
  message,
} from 'antd';
import { ImportOutlined, UploadOutlined } from '@ant-design/icons';
import type { UploadFile } from 'antd/es/upload/interface';
import type { ColumnsType } from 'antd/es/table';
import { importSigmaDocuments, importSigmaRules } from '../api/endpoints';
import type { SigmaImportItem, SigmaImportResponse } from '../api/types';

interface SigmaImportModalProps {
  open: boolean;
  onClose: () => void;
  /** 仅在实际导入至少一条规则后回调，用于刷新规则列表。 */
  onImported: () => void;
}

const STATUS_META: Record<SigmaImportItem['status'], { color: string; text: string }> = {
  imported: { color: 'success', text: '已导入' },
  skipped: { color: 'warning', text: '已跳过' },
  error: { color: 'error', text: '失败' },
};

interface UploadedDoc {
  name: string;
  content: string;
}

export default function SigmaImportModal({ open, onClose, onImported }: SigmaImportModalProps) {
  const [content, setContent] = useState('');
  const [docs, setDocs] = useState<UploadedDoc[]>([]);
  const [textTouched, setTextTouched] = useState(false);
  const [fileList, setFileList] = useState<UploadFile[]>([]);
  const [overwrite, setOverwrite] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<SigmaImportResponse | null>(null);

  const handleClose = () => {
    setContent('');
    setDocs([]);
    setTextTouched(false);
    setFileList([]);
    setOverwrite(false);
    setResult(null);
    onClose();
  };

  /** 读取当前文件列表中所有文件的文本并按顺序合并预览；每个文件保留独立身份用于后端逐个解析。 */
  const loadFiles = useCallback(async (files: UploadFile[]) => {
    if (!files.length) {
      setDocs([]);
      setContent('');
      setTextTouched(false);
      return;
    }
    const loaded: UploadedDoc[] = [];
    for (const item of files) {
      const file = item.originFileObj ?? (item as unknown as File);
      try {
        const text = await file.text();
        loaded.push({ name: item.name || '未命名.yml', content: text });
      } catch {
        message.error(`读取文件失败：${item.name}`);
      }
    }
    setDocs(loaded);
    setContent(loaded.map((doc) => doc.content).join('\n\n---\n\n'));
    setTextTouched(false);
    setResult(null);
  }, []);

  useEffect(() => {
    loadFiles(fileList);
    // 仅在弹窗打开时读取文件；关闭时由 handleClose 清理
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileList]);

  const handleImport = () => {
    setSubmitting(true);
    // 文件已选且文本框未被手动改过 → 按文件逐个独立解析（一个文件坏了不影响其它文件）
    const request =
      docs.length > 0 && !textTouched
        ? importSigmaDocuments(docs, overwrite)
        : content.trim()
          ? importSigmaRules(content, overwrite)
          : null;
    if (!request) {
      message.warning('请先选择 Sigma YAML 文件或粘贴规则内容');
      setSubmitting(false);
      return;
    }
    request
      .then((data) => {
        setResult(data);
        if (data.imported > 0) {
          message.success(`成功导入 ${data.imported} 条规则`);
          onImported();
        } else {
          message.warning('没有可导入的规则，请查看逐条结果');
        }
      })
      .catch(() => undefined) // 错误由 axios 拦截器统一提示
      .finally(() => setSubmitting(false));
  };

  const columns: ColumnsType<SigmaImportItem> = [
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (status: SigmaImportItem['status']) => (
        <Tag color={STATUS_META[status].color}>{STATUS_META[status].text}</Tag>
      ),
    },
    {
      title: '来源文件',
      dataIndex: 'source',
      key: 'source',
      width: 180,
      ellipsis: true,
      render: (source?: string | null) => source || '-',
    },
    {
      title: '规则标题',
      dataIndex: 'title',
      key: 'title',
      width: 220,
      render: (title: string) => <Typography.Text strong>{title}</Typography.Text>,
    },
    {
      title: '生成的内部规则 ID',
      dataIndex: 'rule_ids',
      key: 'rule_ids',
      render: (ids?: string[] | null) =>
        ids && ids.length > 0 ? (
          <Space size={4} wrap>
            {ids.map((id) => (
              <Tag key={id} color="blue">
                {id}
              </Tag>
            ))}
          </Space>
        ) : (
          '-'
        ),
    },
    {
      title: '说明 / 警告 / 错误',
      key: 'detail',
      render: (_v, record) => (
        <Space direction="vertical" size={2} style={{ width: '100%' }}>
          {record.error ? (
            <Typography.Text type="danger" style={{ fontSize: 12 }}>
              {record.error}
            </Typography.Text>
          ) : null}
          {(record.warnings ?? []).map((warning) => (
            <Typography.Text key={warning} type="warning" style={{ fontSize: 12 }}>
              ⚠ {warning}
            </Typography.Text>
          ))}
        </Space>
      ),
    },
  ];

  return (
    <Modal
      title="导入 Sigma 规则（YAML，支持批量）"
      open={open}
      width={1000}
      onCancel={handleClose}
      maskClosable={false}
      destroyOnClose
      footer={
        <Space>
          <Button onClick={handleClose}>关闭</Button>
          <Button
            type="primary"
            icon={<ImportOutlined />}
            loading={submitting}
            onClick={handleImport}
          >
            {docs.length > 1 ? `开始转换并导入（${docs.length} 个文件）` : '开始转换并导入'}
          </Button>
        </Space>
      }
    >
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 12 }}
        message="支持批量导入 Sigma 规则"
        description="可一次选择多个 .yml/.yaml 文件（批量导入时每个文件独立解析，单个文件出错不影响其它文件），也可以粘贴 YAML（单段内容可用 --- 分隔多条规则）。字段修饰符支持 contains/startswith/endswith/re/base64/base64offset/windash/大小比较；暂不支持 count/near 聚合、cidr、null 等（对应规则会逐条报错，不会静默忽略）。OR 条件会自动拆分为多条内部规则。单次最多 500 个文件 / 32MB。"
      />

      <Upload
        accept=".yml,.yaml"
        multiple
        fileList={fileList}
        onChange={({ fileList: next }) => {
          // 控制最大文件数，避免误选整个目录
          if (next.length > 500) {
            message.warning('一次最多选择 500 个文件，请分批导入');
            setFileList(next.slice(0, 500));
            return;
          }
          setFileList(next);
        }}
        beforeUpload={() => false}
      >
        <Button icon={<UploadOutlined />}>选择 Sigma YAML 文件（可多选）</Button>
      </Upload>

      <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: '8px 0 4px' }}>
        {docs.length > 0
          ? `已选择 ${docs.length} 个文件，下面是合并预览；直接编辑文本将按单段内容导入（--- 分隔多条文档）：`
          : '也可以直接把 Sigma YAML 内容粘贴到下方（与文件二选一）：'}
      </Typography.Paragraph>
      <Typography.Paragraph>
        <textarea
          value={content}
          onChange={(event) => {
            setContent(event.target.value);
            setTextTouched(true);
            setResult(null);
          }}
          placeholder={'title: 示例规则\nid: 00000000-0000-0000-0000-000000000000\nlogsource:\n  product: windows\ndetection:\n  selection:\n    EventID: 4625\n  condition: selection\nlevel: high'}
          style={{
            width: '100%',
            minHeight: 180,
            fontFamily: 'monospace',
            fontSize: 12,
            padding: 8,
            borderRadius: 6,
            border: '1px solid #434343',
            background: '#1f1f1f',
            color: 'rgba(255,255,255,0.85)',
            resize: 'vertical',
          }}
        />
      </Typography.Paragraph>

      <Space style={{ marginBottom: 12 }}>
        <Switch checked={overwrite} onChange={setOverwrite} />
        <Typography.Text>覆盖已存在的同 ID 自定义规则（内置规则始终不可覆盖）</Typography.Text>
      </Space>

      {result ? (
        <>
          <Descriptions size="small" column={3} bordered style={{ marginBottom: 12 }}>
            <Descriptions.Item label="成功导入">{result.imported}</Descriptions.Item>
            <Descriptions.Item label="跳过">{result.skipped}</Descriptions.Item>
            <Descriptions.Item label="失败">{result.failed}</Descriptions.Item>
          </Descriptions>
          <Table<SigmaImportItem>
            rowKey={(_record, index) => String(index)}
            size="small"
            columns={columns}
            dataSource={result.items}
            pagination={{ pageSize: 20, showSizeChanger: true, showTotal: (n) => `共 ${n} 条结果` }}
            scroll={{ x: 900 }}
          />
        </>
      ) : null}
    </Modal>
  );
}
