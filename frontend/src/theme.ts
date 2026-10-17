/**
 * 视觉主题：颜色、圆角、阴影与 Ant Design 主题令牌统一在这里定义。
 *
 * 所有图表、内联样式都应引用这里的调色板，避免同一个颜色散落在多个文件里各自为政。
 */
import { theme } from 'antd';
import type { ThemeConfig } from 'antd';

/** 全局调色板：深色安全运营控制台 */
export const PALETTE = {
  /** 页面底色 */
  bg: '#070b11',
  /** 侧边栏 / 顶栏底色 */
  bgPanel: '#0a1018',
  /** 卡片底色 */
  card: '#111a25',
  /** 卡片内的次级面（表头、输入框） */
  sunken: '#0d151f',
  /** 浮层（下拉、弹窗、提示） */
  elevated: '#131e2b',
  /** 常规描边 */
  border: '#1d2937',
  /** 弱化描边 / 分割线 */
  borderSoft: '#16202c',
  /** 主文字 */
  text: '#e8eef7',
  /** 次级文字 */
  textSecondary: '#8ea0b5',
  /** 三级文字（提示、占位） */
  textTertiary: '#64748b',
  /** 主色（品牌蓝） */
  primary: '#3f8cff',
  primaryHover: '#5b9dff',
  /** 强调色（青） */
  cyan: '#22d3ee',
  /** 强调色（紫），用于 AI 类功能 */
  violet: '#a78bfa',
  success: '#34d399',
  warning: '#fbbf24',
  danger: '#f87171',
  /** 品牌渐变 */
  gradient: 'linear-gradient(135deg, #3f8cff 0%, #22d3ee 100%)',
} as const;

/** 图表通用配色（echarts 用） */
export const CHART = {
  axis: PALETTE.textSecondary,
  split: 'rgba(148, 163, 184, 0.12)',
  tooltipBg: PALETTE.elevated,
  tooltipBorder: '#243444',
  primary: PALETTE.primary,
  cyan: PALETTE.cyan,
  /** 卡片底色，用于饼图描边等需要与背景融合的场景 */
  card: PALETTE.card,
  /** 等级色 */
  severity: {
    critical: '#f87171',
    high: '#fb923c',
    medium: '#fbbf24',
    low: '#38bdf8',
  },
} as const;

/** 统一的字体栈（不依赖外部字体，离线可用） */
const FONT_FAMILY =
  "'Segoe UI Variable Text', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'HarmonyOS Sans SC', 'Microsoft YaHei', 'Helvetica Neue', Arial, sans-serif";

/** 传给 ConfigProvider 的主题配置 */
export const themeConfig: ThemeConfig = {
  algorithm: theme.darkAlgorithm,
  token: {
    colorPrimary: PALETTE.primary,
    colorInfo: PALETTE.primary,
    colorSuccess: PALETTE.success,
    colorWarning: PALETTE.warning,
    colorError: PALETTE.danger,
    colorBgBase: PALETTE.bg,
    colorBgLayout: PALETTE.bg,
    colorBgContainer: PALETTE.card,
    colorBgElevated: PALETTE.elevated,
    colorBgSpotlight: '#1a2634',
    colorBorder: PALETTE.border,
    colorBorderSecondary: PALETTE.borderSoft,
    colorText: PALETTE.text,
    colorTextSecondary: PALETTE.textSecondary,
    colorTextTertiary: PALETTE.textTertiary,
    colorTextQuaternary: '#475569',
    colorLink: '#7fb4ff',
    colorLinkHover: '#a5c9ff',
    fontFamily: FONT_FAMILY,
    fontFamilyCode: "'JetBrains Mono', 'Cascadia Code', Consolas, 'Courier New', monospace",
    fontSize: 14,
    borderRadius: 10,
    borderRadiusLG: 14,
    borderRadiusSM: 8,
    controlHeight: 34,
    wireframe: false,
    boxShadow: '0 1px 2px rgba(0, 0, 0, 0.35)',
    boxShadowSecondary: '0 18px 48px rgba(0, 0, 0, 0.55)',
  },
  components: {
    Layout: {
      bodyBg: PALETTE.bg,
      siderBg: PALETTE.bgPanel,
      headerBg: 'transparent',
      headerHeight: 60,
      headerPadding: '0 24px',
      triggerBg: 'transparent',
    },
    Menu: {
      darkItemBg: 'transparent',
      darkSubMenuItemBg: 'transparent',
      darkPopupBg: PALETTE.elevated,
      darkItemColor: PALETTE.textSecondary,
      darkItemHoverBg: 'rgba(148, 163, 184, 0.08)',
      darkItemHoverColor: PALETTE.text,
      darkItemSelectedBg: 'rgba(63, 140, 255, 0.16)',
      darkItemSelectedColor: '#bcd7ff',
      itemHeight: 40,
      itemBorderRadius: 10,
      itemMarginInline: 10,
      groupTitleColor: '#5b6b7f',
      groupTitleFontSize: 11,
    },
    Card: {
      colorBgContainer: PALETTE.card,
      headerBg: 'transparent',
      headerFontSize: 15,
      headerHeight: 52,
      paddingLG: 20,
      borderRadiusLG: 14,
    },
    Table: {
      headerBg: PALETTE.sunken,
      headerColor: PALETTE.textSecondary,
      headerSplitColor: 'transparent',
      borderColor: PALETTE.borderSoft,
      rowHoverBg: 'rgba(63, 140, 255, 0.07)',
      rowSelectedBg: 'rgba(63, 140, 255, 0.12)',
      cellPaddingBlock: 10,
    },
    Tabs: {
      itemColor: PALETTE.textSecondary,
      itemSelectedColor: '#bcd7ff',
      itemHoverColor: PALETTE.text,
      inkBarColor: PALETTE.primary,
      titleFontSize: 14,
      horizontalItemPadding: '10px 0',
    },
    Button: {
      primaryShadow: '0 8px 20px rgba(63, 140, 255, 0.28)',
      defaultBg: '#16202d',
      defaultBorderColor: '#243444',
      defaultColor: PALETTE.text,
      fontWeight: 500,
    },
    Input: {
      colorBgContainer: PALETTE.sunken,
      activeShadow: '0 0 0 3px rgba(63, 140, 255, 0.16)',
      hoverBorderColor: '#2d4258',
    },
    InputNumber: {
      colorBgContainer: PALETTE.sunken,
    },
    Select: {
      colorBgContainer: PALETTE.sunken,
      optionSelectedBg: 'rgba(63, 140, 255, 0.18)',
      optionSelectedColor: '#bcd7ff',
    },
    Segmented: {
      itemSelectedBg: 'rgba(63, 140, 255, 0.2)',
      itemSelectedColor: '#dbeafe',
      trackBg: PALETTE.sunken,
    },
    Tag: {
      defaultBg: '#16202d',
      defaultColor: PALETTE.textSecondary,
      borderRadiusSM: 6,
    },
    Statistic: {
      contentFontSize: 26,
      titleFontSize: 13,
    },
    Descriptions: {
      labelBg: PALETTE.sunken,
      titleMarginBottom: 12,
    },
    Modal: {
      contentBg: PALETTE.card,
      headerBg: PALETTE.card,
      titleFontSize: 16,
    },
    Drawer: {
      colorBgElevated: PALETTE.bgPanel,
    },
    Tooltip: {
      colorBgSpotlight: '#1a2634',
      colorTextLightSolid: PALETTE.text,
    },
    Popover: {
      colorBgElevated: PALETTE.elevated,
    },
    Dropdown: {
      controlItemBgHover: 'rgba(63, 140, 255, 0.14)',
    },
    Alert: {
      defaultPadding: '10px 14px',
      borderRadiusLG: 12,
    },
    Badge: {
      dotSize: 8,
    },
    Divider: {
      colorSplit: PALETTE.borderSoft,
    },
    Form: {
      labelColor: PALETTE.textSecondary,
      itemMarginBottom: 18,
    },
    Pagination: {
      itemBg: 'transparent',
    },
    Empty: {
      colorTextDisabled: PALETTE.textTertiary,
    },
  },
};
