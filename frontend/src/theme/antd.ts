/**
 * 把调色板翻译成 Ant Design 主题令牌与 ECharts 通用配色。
 *
 * 这里只做「映射」，不做颜色计算：所有颜色都来自 buildPalette 的产物，
 * 保证换肤时 antd 组件、CSS 变量、图表三处同时变色。
 */
import { theme } from 'antd';
import type { ThemeConfig } from 'antd';
import type { Palette, SeverityColors } from './palettes';
import { alpha } from './palettes';

/** 统一的字体栈（不依赖外部字体，离线可用） */
const FONT_FAMILY =
  "'Segoe UI Variable Text', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'HarmonyOS Sans SC', 'Microsoft YaHei', 'Helvetica Neue', Arial, sans-serif";

/** ECharts 需要具体色值（canvas 不认 CSS 变量），统一从这里取 */
export interface ChartPalette {
  axis: string;
  split: string;
  tooltipBg: string;
  tooltipBorder: string;
  primary: string;
  accent: string;
  success: string;
  danger: string;
  warning: string;
  cardBg: string;
  text: string;
  textSecondary: string;
  /** 面积图渐变的两端 */
  areaTop: string;
  areaBottom: string;
  severity: SeverityColors;
  /** 类目系列配色（饼图 / 多系列柱状图） */
  series: string[];
}

/** 生成 antd 主题配置 */
export function buildAntdTheme(palette: Palette): ThemeConfig {
  const dark = palette.mode === 'dark';
  return {
    algorithm: dark ? theme.darkAlgorithm : theme.defaultAlgorithm,
    token: {
      colorPrimary: palette.primary,
      colorInfo: palette.primary,
      colorSuccess: palette.success,
      colorWarning: palette.warning,
      colorError: palette.danger,
      colorBgBase: palette.bg,
      colorBgLayout: palette.bg,
      colorBgContainer: palette.bgCard,
      colorBgElevated: palette.bgElevated,
      colorBgSpotlight: palette.bgElevated,
      colorBorder: palette.border,
      colorBorderSecondary: palette.borderSoft,
      colorText: palette.text,
      colorTextSecondary: palette.textSecondary,
      colorTextTertiary: palette.textTertiary,
      colorTextQuaternary: dark ? alpha(palette.text, 0.32) : alpha(palette.text, 0.4),
      // 实心主色上的文字：主色偏亮时用深墨，偏暗时用白，保证按钮文字够清楚
      colorTextLightSolid: palette.onPrimary,
      colorLink: palette.primary,
      colorLinkHover: palette.primaryHover,
      fontFamily: FONT_FAMILY,
      fontFamilyCode: "'JetBrains Mono', 'Cascadia Code', Consolas, 'Courier New', monospace",
      fontSize: 14,
      borderRadius: 12,
      borderRadiusLG: 16,
      borderRadiusSM: 9,
      controlHeight: 34,
      wireframe: false,
      boxShadow: dark ? '0 1px 2px rgba(0, 0, 0, 0.4)' : '0 1px 2px rgba(15, 23, 42, 0.06)',
      boxShadowSecondary: dark
        ? '0 24px 60px rgba(0, 0, 0, 0.6)'
        : '0 24px 60px rgba(15, 23, 42, 0.14)',
    },
    components: {
      Layout: {
        bodyBg: 'transparent',
        siderBg: 'transparent',
        headerBg: 'transparent',
        headerHeight: 64,
        headerPadding: '0 24px',
        triggerBg: 'transparent',
      },
      Menu: {
        darkItemBg: 'transparent',
        darkSubMenuItemBg: 'transparent',
        darkPopupBg: palette.bgElevated,
        darkItemColor: palette.textSecondary,
        darkItemHoverBg: palette.bgHover,
        darkItemHoverColor: palette.text,
        darkItemSelectedBg: palette.primarySoft,
        darkItemSelectedColor: palette.text,
        itemHeight: 42,
        itemBorderRadius: 12,
        itemMarginInline: 10,
        itemMarginBlock: 4,
        groupTitleColor: palette.textTertiary,
        groupTitleFontSize: 10.5,
      },
      Card: {
        colorBgContainer: palette.bgCard,
        headerBg: 'transparent',
        headerFontSize: 15,
        headerHeight: 54,
        paddingLG: 20,
        borderRadiusLG: 18,
      },
      Table: {
        headerBg: 'transparent',
        headerColor: palette.textTertiary,
        headerSplitColor: 'transparent',
        borderColor: palette.borderSoft,
        rowHoverBg: palette.bgHover,
        rowSelectedBg: palette.primarySoft,
        cellPaddingBlock: 11,
        headerBorderRadius: 0,
      },
      Tabs: {
        itemColor: palette.textSecondary,
        itemSelectedColor: palette.text,
        itemHoverColor: palette.text,
        inkBarColor: palette.primary,
        titleFontSize: 14,
        horizontalItemPadding: '10px 0',
      },
      Button: {
        primaryShadow: `0 10px 26px ${palette.primaryGlow}`,
        defaultBg: dark ? alpha(palette.text, 0.04) : palette.bgCard,
        defaultBorderColor: palette.border,
        defaultColor: palette.text,
        fontWeight: 500,
        contentFontSize: 13.5,
      },
      Input: {
        colorBgContainer: palette.bgSunken,
        activeShadow: `0 0 0 3px ${palette.primarySoft}`,
        hoverBorderColor: palette.borderStrong,
      },
      InputNumber: {
        colorBgContainer: palette.bgSunken,
      },
      Select: {
        colorBgContainer: palette.bgSunken,
        optionSelectedBg: palette.primarySoft,
        optionSelectedColor: palette.text,
      },
      Segmented: {
        itemSelectedBg: palette.primarySoft,
        itemSelectedColor: palette.text,
        trackBg: palette.bgSunken,
      },
      Tag: {
        defaultBg: dark ? alpha(palette.text, 0.05) : palette.bgSunken,
        defaultColor: palette.textSecondary,
        borderRadiusSM: 7,
      },
      Statistic: {
        contentFontSize: 26,
        titleFontSize: 13,
      },
      Descriptions: {
        labelBg: palette.bgSunken,
        titleMarginBottom: 12,
      },
      Modal: {
        contentBg: palette.bgPanel,
        headerBg: palette.bgPanel,
        titleFontSize: 16,
      },
      Drawer: {
        colorBgElevated: palette.bgPanel,
      },
      Tooltip: {
        colorBgSpotlight: palette.bgElevated,
        colorTextLightSolid: palette.text,
      },
      Popover: {
        colorBgElevated: palette.bgElevated,
      },
      Dropdown: {
        controlItemBgHover: palette.primarySoft,
      },
      Alert: {
        defaultPadding: '10px 14px',
        borderRadiusLG: 12,
      },
      Badge: {
        dotSize: 8,
      },
      Divider: {
        colorSplit: palette.borderSoft,
      },
      Form: {
        labelColor: palette.textSecondary,
        itemMarginBottom: 18,
      },
      Pagination: {
        itemBg: 'transparent',
      },
      Empty: {
        colorTextDisabled: palette.textTertiary,
      },
    },
  };
}

/** 生成图表配色 */
export function buildChart(palette: Palette): ChartPalette {
  return {
    axis: palette.chartAxis,
    split: palette.chartSplit,
    tooltipBg: palette.tooltipBg,
    tooltipBorder: palette.tooltipBorder,
    primary: palette.primary,
    accent: palette.accent,
    success: palette.success,
    danger: palette.danger,
    warning: palette.warning,
    cardBg: palette.bgCard,
    text: palette.text,
    textSecondary: palette.textSecondary,
    areaTop: alpha(palette.primary, 0.34),
    areaBottom: alpha(palette.primary, 0.02),
    severity: palette.severity,
    series: [
      palette.primary,
      palette.accent,
      palette.success,
      palette.warning,
      palette.severity.critical,
      palette.severity.low,
    ],
  };
}
