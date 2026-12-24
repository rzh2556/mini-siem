/**
 * 后端 API 调用封装的总出口（barrel）。
 *
 * 具体实现按业务域拆分在同目录下的各模块中，这里统一 re-export，
 * 调用方继续 `import { xxx } from '@/api/endpoints'` 即可，无需改动。
 *
 * - stats.ts        仪表盘指标、趋势、攻击地图、风险、预测、异常基线
 * - alerts.ts       告警查询/处置、AI 研判、封禁、告警静默
 * - logs.ts         日志检索、上传、删除、清空
 * - rules.ts        检测规则管理、Sigma 导入
 * - auth.ts         登录、当前用户、改密
 * - admin.ts        运行参数、AI 配置、防火墙、IP 解析、操作审计
 * - assets.ts       资产与忽略列表
 * - tickets.ts      工单
 * - correlation.ts  攻击链与溯源
 * - intel.ts        威胁情报
 * - ops.ts          漏洞、合规、知识库
 * - notify.ts       预警通知、报表、响应编排
 */
export * from './stats';
export * from './alerts';
export * from './logs';
export * from './rules';
export * from './auth';
export * from './admin';
export * from './assets';
export * from './tickets';
export * from './correlation';
export * from './intel';
export * from './ops';
export * from './notify';
export * from './my';

// 供不便引用 helpers 的调用方复用
export { cleanParams } from './helpers';