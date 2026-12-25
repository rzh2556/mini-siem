/** 资产表单仅主机名必填，其余属性可由采集或人工后续补齐。 */
import { useEffect, useState } from 'react';
import { AutoComplete, Form, Input, InputNumber, Modal, Select, message } from 'antd';
import { createAsset, fetchUsers, updateAsset } from '../api/endpoints';
import type { AdminUserInfo, Asset, AssetCreatePayload, AssetUpdatePayload } from '../api/types';
import { ASSET_TYPE_OPTIONS, ASSET_STATUS_OPTIONS } from '../api/constants';

interface AssetEditModalProps {
  open: boolean;
  /** 非空表示编辑，null 表示新建 */
  initial: Asset | null;
  onClose: () => void;
  onSaved: () => void;
}

type FormValues = Partial<AssetCreatePayload> & { hostname: string };

export default function AssetEditModal({ open, initial, onClose, onSaved }: AssetEditModalProps) {
  const [form] = Form.useForm<FormValues>();
  const [users, setUsers] = useState<AdminUserInfo[]>([]);
  const isEdit = Boolean(initial);

  // 选择系统账号作为责任人会自动绑定该账号的负责主机范围，也允许手填文本
  useEffect(() => {
    if (!open) return;
    fetchUsers()
      .then((data) => setUsers(data.items))
      .catch(() => undefined);
  }, [open]);

  useEffect(() => {
    if (!open) {
      return;
    }
    if (initial) {
      form.setFieldsValue({
        hostname: initial.hostname,
        display_name: initial.display_name ?? '',
        ip: initial.ip ?? '',
        mac: initial.mac ?? '',
        os: initial.os ?? '',
        asset_type: initial.asset_type,
        importance: initial.importance,
        owner: initial.owner ?? '',
        department: initial.department ?? '',
        tags: initial.tags ?? [],
        status: initial.status,
        note: initial.note ?? '',
      });
    } else {
      form.resetFields();
      form.setFieldsValue({ importance: 3, asset_type: 'unknown', status: 'unknown' });
    }
  }, [open, initial, form]);

  // 不提交空值，避免空串覆盖后端原值
  const handleOk = async () => {
    const values = await form.validateFields();
    const payload: Record<string, unknown> = {};
    Object.entries(values).forEach(([key, value]) => {
      if (value === '' || value === undefined || value === null) {
        return;
      }
      payload[key] = value;
    });

    try {
      if (initial) {
        await updateAsset(initial.id, payload as unknown as AssetUpdatePayload);
        message.success('资产已更新');
      } else {
        await createAsset(payload as unknown as AssetCreatePayload);
        message.success('资产已创建');
      }
      onSaved();
      onClose();
    } catch {
      // 错误（含主机名重复的 409）由 axios 拦截器统一提示
    }
  };

  return (
    <Modal
      open={open}
      title={isEdit ? `编辑资产 · ${initial?.hostname ?? ''}` : '新建资产'}
      okText={isEdit ? '保存' : '创建'}
      cancelText="取消"
      onOk={handleOk}
      onCancel={onClose}
      width={620}
      destroyOnClose
    >
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="hostname"
          label="主机名"
          rules={[{ required: true, message: '请填写主机名' }]}
          extra={isEdit ? '与日志中的 host 字段对应，修改后新的日志才会关联到本资产' : '需与日志中上报的 host 字段完全一致'}
        >
          <Input placeholder="如 web-01" maxLength={255} />
        </Form.Item>

        <Form.Item name="display_name" label="显示名">
          <Input placeholder="便于识别的名称，留空则显示主机名" maxLength={255} />
        </Form.Item>

        <Form.Item name="ip" label="IP 地址">
          <Input placeholder="如 10.0.0.5" maxLength={64} />
        </Form.Item>

        <Form.Item name="asset_type" label="资产类型">
          <Select options={ASSET_TYPE_OPTIONS} placeholder="选择类型" />
        </Form.Item>

        <Form.Item
          name="importance"
          label="重要性"
          extra="1 最低、5 最高；该值会参与后续的风险评分计算"
        >
          <InputNumber min={1} max={5} style={{ width: '100%' }} />
        </Form.Item>

        <Form.Item
          name="owner"
          label="责任人"
          extra="可从系统账号选择（选中后该主机会自动绑定到该账号的负责主机范围）；也可以手填姓名"
        >
          <AutoComplete
            placeholder="选择系统账号，或如 张三"
            allowClear
            maxLength={128}
            options={[
              ...users.map((u) => ({
                value: u.username,
                label: `${u.display_name || u.username}（${u.username} · ${u.role}` +
                  `）`,
              })),
            ]}
            filterOption={(input, option) =>
              String(option?.label ?? '').toLowerCase().includes(input.toLowerCase()) ||
              String(option?.value ?? '').toLowerCase().includes(input.toLowerCase())
            }
          />
        </Form.Item>

        <Form.Item name="department" label="所属部门">
          <Input placeholder="如 运维部" maxLength={128} />
        </Form.Item>

        <Form.Item name="status" label="状态">
          <Select options={ASSET_STATUS_OPTIONS} />
        </Form.Item>

        <Form.Item name="os" label="操作系统">
          <Input placeholder="如 Ubuntu 22.04" maxLength={128} />
        </Form.Item>

        <Form.Item name="mac" label="MAC 地址">
          <Input placeholder="如 00:1A:2B:3C:4D:5E" maxLength={64} />
        </Form.Item>

        <Form.Item name="tags" label="标签">
          <Select mode="tags" placeholder="输入后回车添加，如 核心业务、对外" tokenSeparators={[',']} />
        </Form.Item>

        <Form.Item name="note" label="备注">
          <Input.TextArea rows={2} maxLength={2000} showCount />
        </Form.Item>
      </Form>
    </Modal>
  );
}