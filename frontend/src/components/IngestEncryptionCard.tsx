/**
 * 加密上报（数字信封）管理卡片：
 * 展示服务端 RSA 公钥与指纹、开启/关闭强制加密、密钥轮换、最近四份哈希校验记录。
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Popconfirm,
  Row,
  Space,
  Statistic,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { LockOutlined, ReloadOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import {
  fetchIngestEncryption,
  fetchIngestEnvelopes,
  rotateIngestEncryption,
  toggleIngestEncryption,
} from '../api/endpoints';
import type { IngestEncryptionInfo, IngestEnvelopeRecord } from '../api/types';

const shortHash = (value: string) => (value ? `${value.slice(0, 16)}…` : '-');

/** 渲染加密上报配置卡片。 */
export default function IngestEncryptionCard() {
  const [info, setInfo] = useState<IngestEncryptionInfo | null>(null);
  const [envelopes, setEnvelopes] = useState<IngestEnvelopeRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [rotating, setRotating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [data, records] = await Promise.all([fetchIngestEncryption(), fetchIngestEnvelopes(50)]);
      setInfo(data);
      setEnvelopes(records.items);
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleToggle = async (checked: boolean) => {
    setSaving(true);
    try {
      const result = await toggleIngestEncryption(checked);
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setSaving(false);
    }
  };

  const handleRotate = async () => {
    setRotating(true);
    try {
      const result = await rotateIngestEncryption();
      message.success(result.message);
      await load();
    } catch {
      // 错误提示由 axios 拦截器统一处理
    } finally {
      setRotating(false);
    }
  };

  const copyPublicKey = async () => {
    if (!info) return;
    try {
      await navigator.clipboard.writeText(info.public_key_pem);
      message.success('公钥已复制');
    } catch {
      message.warning('复制失败，请手动选择下方公钥文本复制');
    }
  };

  const columns: ColumnsType<IngestEnvelopeRecord> = [
    { title: '时间', dataIndex: 'received_at', width: 170, render: (v: string) => v?.slice(0, 19).replace('T', ' ') },
    { title: 'Agent', dataIndex: 'agent_id', width: 150, ellipsis: true },
    {
      title: '状态',
      dataIndex: 'status',
      width: 80,
      render: (v: string) => <Tag color={v === 'ok' ? 'green' : 'red'}>{v === 'ok' ? '通过' : '失败'}</Tag>,
    },
    { title: '事件数', dataIndex: 'accepted', width: 80 },
    { title: 'h_plain（加密前）', dataIndex: 'h_plain', width: 130, render: shortHash },
    { title: 'h_cipher（加密后）', dataIndex: 'h_cipher', width: 130, render: shortHash },
    { title: 'h_recv（接收）', dataIndex: 'h_recv', width: 130, render: shortHash },
    { title: 'h_dec（解密后）', dataIndex: 'h_dec', width: 130, render: shortHash },
    {
      title: '比对',
      key: 'match',
      width: 150,
      render: (_: unknown, r: IngestEnvelopeRecord) => (
        <Space size={4}>
          <Tag color={r.cipher_hash_ok ? 'green' : 'red'}>密文{r.cipher_hash_ok ? '一致' : '不一致'}</Tag>
          <Tag color={r.plain_hash_ok ? 'green' : 'red'}>明文{r.plain_hash_ok ? '一致' : '不一致'}</Tag>
        </Space>
      ),
    },
    { title: '错误', dataIndex: 'error', ellipsis: true },
  ];

  return (
    <div>
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="日志加密传输（RSA-OAEP + AES-256-GCM 数字信封）"
        description={
          <div>
            <div>Agent 每次上报生成临时 AES 密钥，用下方服务端公钥封装；服务端私钥只保存在服务器本机，不对外返回。</div>
            <div>完整性：加密前明文哈希 h_plain、加密后密文哈希 h_cipher、接收密文哈希 h_recv、解密后明文哈希 h_dec，两两比对一致才入库。</div>
            <div>开启「强制加密上报」后，明文 /ingest 与 /ingest/raw 返回 426；需先在每台 Agent 的 config.yml 配置公钥。</div>
          </div>
        }
      />

      <Card
        title={
          <Space>
            <LockOutlined />
            加密上报设置
            {info?.enabled ? <Tag color="green">强制加密已开启</Tag> : <Tag>强制加密关闭</Tag>}
          </Space>
        }
        extra={
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading} size="small">
            刷新
          </Button>
        }
        loading={loading && !info}
        style={{ marginBottom: 16 }}
      >
        {info ? (
          <>
            <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
              <Col xs={24} md={8}>
                <Statistic title="算法" value={info.algorithm} valueStyle={{ fontSize: 14 }} />
              </Col>
              <Col xs={24} md={8}>
                <Statistic title="公钥指纹" value={info.kid} valueStyle={{ fontSize: 14 }} />
              </Col>
              <Col xs={24} md={8}>
                <Space direction="vertical">
                  <Typography.Text type="secondary">强制加密上报</Typography.Text>
                  <Switch
                    checked={info.enabled}
                    checkedChildren="已开启"
                    unCheckedChildren="关闭"
                    loading={saving}
                    onChange={handleToggle}
                  />
                </Space>
              </Col>
            </Row>
            <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
              <Col xs={12} md={6}><Statistic title="近 7 天信封总数" value={info.stats.total} /></Col>
              <Col xs={12} md={6}><Statistic title="校验通过" value={info.stats.ok} valueStyle={{ color: '#3f8600' }} /></Col>
              <Col xs={12} md={6}><Statistic title="校验失败" value={info.stats.failed} valueStyle={{ color: info.stats.failed ? '#cf1322' : undefined }} /></Col>
              <Col xs={12} md={6}><Statistic title="入库事件数" value={info.stats.events} /></Col>
            </Row>
            <Typography.Text type="secondary">服务端 RSA 公钥（PEM，复制到 Agent 的 config.yml → server.ingest_public_key 或保存为文件后配置 ingest_public_key_file）</Typography.Text>
            <div style={{ margin: '8px 0' }}>
              <Space style={{ marginBottom: 8 }}>
                <Button size="small" type="primary" onClick={copyPublicKey}>
                  复制公钥
                </Button>
                <Popconfirm
                  title="重新生成密钥对？"
                  description="旧公钥立即失效，所有 Agent 必须更新为新公钥后才能继续加密上报。"
                  onConfirm={handleRotate}
                  okText="确认轮换"
                  cancelText="取消"
                >
                  <Button size="small" danger loading={rotating} icon={<SafetyCertificateOutlined />}>
                    轮换密钥
                  </Button>
                </Popconfirm>
              </Space>
              <Typography.Paragraph copyable code style={{ whiteSpace: 'pre-wrap', maxHeight: 180, overflow: 'auto', marginBottom: 0 }}>
                {info.public_key_pem}
              </Typography.Paragraph>
            </div>
          </>
        ) : null}
      </Card>

      <Card
        title={`最近的加密上报完整性记录（${envelopes.length}）`}
        size="small"
        style={{ marginBottom: 16 }}
      >
        <Table
          rowKey="id"
          size="small"
          columns={columns}
          dataSource={envelopes}
          pagination={false}
          scroll={{ x: 1500 }}
          locale={{ emptyText: '暂无加密上报记录' }}
        />
      </Card>
    </div>
  );
}
