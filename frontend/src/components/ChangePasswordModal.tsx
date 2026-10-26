/** 修改密码弹窗：登录后用户自助修改当前账号密码。 */
import { useState } from 'react';
import { Form, Input, Modal, message } from 'antd';
import { saveToken } from '../api/client';
import { changePassword } from '../api/endpoints';

/** 与后端保持一致的密码长度约束 */
const MIN_PASSWORD_LENGTH = 8;

interface ChangePasswordModalProps {
  open: boolean;
  onClose: () => void;
  /** 改密成功后的回调：上层可用它清掉「仍在使用初始密码」的提示 */
  onChanged?: () => void;
}

interface FormValues {
  oldPassword: string;
  newPassword: string;
  confirmPassword: string;
}

/** 渲染修改密码表单弹窗。 */
export default function ChangePasswordModal({
  open,
  onClose,
  onChanged,
}: ChangePasswordModalProps) {
  const [form] = Form.useForm<FormValues>();
  const [submitting, setSubmitting] = useState(false);

  /** 提交修改：成功后先换上新令牌，再关闭弹窗并清空表单。 */
  const handleOk = async () => {
    let values: FormValues;
    try {
      values = await form.validateFields();
    } catch {
      // validateFields 校验失败是 reject 而非业务错误，不接住就会变成 unhandled rejection
      message.warning('请检查表单中标记为红字的必填项');
      return;
    }
    setSubmitting(true);
    try {
      const result = await changePassword({
        old_password: values.oldPassword,
        new_password: values.newPassword,
      });
      // 后端改密会递增 token_version，旧 JWT 立即失效；不换上新令牌的话，
      // 下一个请求就会 401 把用户踢回登录页，看起来像是「改完密码就掉线」
      saveToken(result.access_token);
      message.success('密码修改成功，当前会话已使用新令牌');
      form.resetFields();
      onChanged?.();
      onClose();
    } catch {
      // 其他错误由 axios 拦截器统一提示
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      title="修改登录密码"
      open={open}
      onOk={handleOk}
      onCancel={onClose}
      confirmLoading={submitting}
      okText="确认修改"
      cancelText="取消"
      destroyOnClose
      afterOpenChange={(visible) => {
        if (!visible) {
          form.resetFields();
        }
      }}
    >
      <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
        <Form.Item
          name="oldPassword"
          label="原密码"
          rules={[{ required: true, message: '请输入原密码' }]}
        >
          <Input.Password placeholder="当前密码" autoComplete="current-password" />
        </Form.Item>
        <Form.Item
          name="newPassword"
          label="新密码"
          rules={[
            { required: true, message: '请输入新密码' },
            { min: MIN_PASSWORD_LENGTH, message: `新密码至少 ${MIN_PASSWORD_LENGTH} 位` },
            ({ getFieldValue }) => ({
              validator(_rule, value) {
                if (!value) {
                  return Promise.resolve();
                }
                if (/\s/.test(value)) {
                  return Promise.reject(new Error('新密码不能包含空格'));
                }
                if (getFieldValue('oldPassword') === value) {
                  return Promise.reject(new Error('新密码不能与原密码相同'));
                }
                return Promise.resolve();
              },
            }),
          ]}
        >
          <Input.Password placeholder={`至少 ${MIN_PASSWORD_LENGTH} 位`} autoComplete="new-password" />
        </Form.Item>
        <Form.Item
          name="confirmPassword"
          label="确认新密码"
          dependencies={['newPassword']}
          rules={[
            { required: true, message: '请再次输入新密码' },
            ({ getFieldValue }) => ({
              validator(_rule, value) {
                if (!value || getFieldValue('newPassword') === value) {
                  return Promise.resolve();
                }
                return Promise.reject(new Error('两次输入的新密码不一致'));
              },
            }),
          ]}
        >
          <Input.Password placeholder="再次输入新密码" autoComplete="new-password" />
        </Form.Item>
      </Form>
    </Modal>
  );
}
