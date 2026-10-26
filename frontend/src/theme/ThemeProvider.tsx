/**
 * 主题运行时：负责「当前配色」的状态、持久化与分发。
 *
 * 换肤同时影响三处：
 * 1. CSS 变量（:root 上的一批 --xxx），global.css 里的所有样式都引用这些变量；
 * 2. antd 令牌（ConfigProvider），保证弹层、表单等组件同步变色；
 * 3. ECharts 配色（通过 context 暴露给图表组件）。
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { App as AntdApp, ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import { buildAntdTheme, buildChart } from './antd';
import type { ChartPalette } from './antd';
import { DEFAULT_PALETTE_ID, PALETTE_SEEDS, buildPalette, findSeed } from './palettes';
import type { Palette } from './palettes';

/** 本地存储键：升版本号可以让旧配色不干扰新设计 */
const STORAGE_KEY = 'siem.theme.v2';

/** 背景纹理 */
export type TextureMode = 'aurora' | 'grid' | 'plain';

/** 用户可调整的主题设置 */
export interface ThemeSettings {
  presetId: string;
  /** 自定义主色，null 表示跟随预设 */
  accent: string | null;
  texture: TextureMode;
}

/** 主题上下文 */
interface ThemeContextValue {
  palette: Palette;
  chart: ChartPalette;
  settings: ThemeSettings;
  setPreset: (id: string) => void;
  setAccent: (hex: string | null) => void;
  setTexture: (texture: TextureMode) => void;
  reset: () => void;
}

const DEFAULT_SETTINGS: ThemeSettings = {
  presetId: DEFAULT_PALETTE_ID,
  accent: null,
  texture: 'aurora',
};

const ThemeContext = createContext<ThemeContextValue | null>(null);

/** 把调色板写进 :root 的 CSS 变量 */
function applyCssVariables(palette: Palette, texture: TextureMode): void {
  const root = document.documentElement;
  const vars: Record<string, string> = {
    '--bg-base': palette.bg,
    '--bg-panel': palette.bgPanel,
    '--bg-card': palette.bgCard,
    '--bg-card-deep': palette.bgCardDeep,
    '--bg-sunken': palette.bgSunken,
    '--bg-elevated': palette.bgElevated,
    '--bg-hover': palette.bgHover,

    '--border-color': palette.border,
    '--border-soft': palette.borderSoft,
    '--border-strong': palette.borderStrong,

    '--text-primary': palette.text,
    '--text-secondary': palette.textSecondary,
    '--text-tertiary': palette.textTertiary,

    '--color-primary': palette.primary,
    '--color-primary-hover': palette.primaryHover,
    '--color-primary-soft': palette.primarySoft,
    '--glow-primary': palette.primaryGlow,
    '--color-accent': palette.accent,
    '--color-accent-soft': palette.accentSoft,
    '--text-on-primary': palette.onPrimary,

    '--color-success': palette.success,
    '--color-warning': palette.warning,
    '--color-danger': palette.danger,

    '--gradient-brand': palette.gradient,
    '--gradient-soft': palette.gradientSoft,

    '--aurora-1': palette.aurora[0],
    '--aurora-2': palette.aurora[1],
    '--aurora-3': palette.aurora[2],

    '--code-bg': palette.codeBg,
    '--code-text': palette.codeText,

    '--chart-axis': palette.chartAxis,
    '--chart-split': palette.chartSplit,
    '--chart-tooltip-bg': palette.tooltipBg,
    '--chart-tooltip-border': palette.tooltipBorder,

    '--severity-critical': palette.severity.critical,
    '--severity-high': palette.severity.high,
    '--severity-medium': palette.severity.medium,
    '--severity-low': palette.severity.low,
  };
  for (const [name, value] of Object.entries(vars)) {
    root.style.setProperty(name, value);
  }
  root.dataset.mode = palette.mode;
  root.dataset.palette = palette.id;
  root.dataset.texture = texture;
  // 让浏览器原生控件（输入框、滚动条、日期选择）也跟随明暗模式
  root.style.colorScheme = palette.mode;
}

/** 读取本地保存的主题设置（结构损坏时回退默认值） */
function loadSettings(): ThemeSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return DEFAULT_SETTINGS;
    }
    const parsed = JSON.parse(raw) as Partial<ThemeSettings>;
    const presetId = PALETTE_SEEDS.some((seed) => seed.id === parsed.presetId)
      ? (parsed.presetId as string)
      : DEFAULT_PALETTE_ID;
    const accent =
      typeof parsed.accent === 'string' && /^#[0-9a-f]{6}$/i.test(parsed.accent)
        ? parsed.accent
        : null;
    const texture: TextureMode =
      parsed.texture === 'grid' || parsed.texture === 'plain' || parsed.texture === 'aurora'
        ? parsed.texture
        : 'aurora';
    return { presetId, accent, texture };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

/**
 * 模块加载时先把保存的配色写进 :root。
 * React 首次渲染之前就完成，浅色主题的用户不会先看到一帧深色。
 */
const INITIAL_SETTINGS = loadSettings();
applyCssVariables(buildPalette(findSeed(INITIAL_SETTINGS.presetId), INITIAL_SETTINGS.accent), INITIAL_SETTINGS.texture);

/** 主题提供者：包裹整个应用（包括登录页） */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<ThemeSettings>(INITIAL_SETTINGS);

  const palette = useMemo(
    () => buildPalette(findSeed(settings.presetId), settings.accent),
    [settings.presetId, settings.accent],
  );
  const chart = useMemo(() => buildChart(palette), [palette]);
  const antdTheme = useMemo(() => buildAntdTheme(palette), [palette]);

  // 首帧之后再写变量：首帧用 CSS 里的兜底值，避免闪烁
  useEffect(() => {
    applyCssVariables(palette, settings.texture);
  }, [palette, settings.texture]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // 隐私模式下 localStorage 可能抛错，主题不持久化不影响使用
    }
  }, [settings]);

  const setPreset = useCallback((id: string) => {
    setSettings((prev) => ({ ...prev, presetId: id }));
  }, []);

  const setAccent = useCallback((hex: string | null) => {
    setSettings((prev) => ({ ...prev, accent: hex }));
  }, []);

  const setTexture = useCallback((texture: TextureMode) => {
    setSettings((prev) => ({ ...prev, texture }));
  }, []);

  const reset = useCallback(() => setSettings(DEFAULT_SETTINGS), []);

  const value = useMemo<ThemeContextValue>(
    () => ({ palette, chart, settings, setPreset, setAccent, setTexture, reset }),
    [palette, chart, settings, setPreset, setAccent, setTexture, reset],
  );

  return (
    <ThemeContext.Provider value={value}>
      <ConfigProvider locale={zhCN} theme={antdTheme}>
        <AntdApp>{children}</AntdApp>
      </ConfigProvider>
    </ThemeContext.Provider>
  );
}

/** 读取当前主题；必须在 ThemeProvider 内部使用 */
export function useTheme(): ThemeContextValue {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme 必须在 ThemeProvider 内部使用');
  }
  return context;
}
