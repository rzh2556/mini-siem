/** 主题同时分发到 :root CSS 变量、antd 令牌与 ECharts 配色。 */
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

export type TextureMode = 'aurora' | 'grid' | 'plain';

export interface ThemeSettings {
  presetId: string;
  /** 自定义主色，null 表示跟随预设 */
  accent: string | null;
  texture: TextureMode;
}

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
  root.style.colorScheme = palette.mode;
}

/** 本地设置无效或损坏时回退默认值。 */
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

// 在 React 首次渲染前应用已保存的配色，避免刷新时先闪出默认深色
const INITIAL_SETTINGS = loadSettings();
applyCssVariables(buildPalette(findSeed(INITIAL_SETTINGS.presetId), INITIAL_SETTINGS.accent), INITIAL_SETTINGS.texture);

/** 须包裹整个应用（包括登录页）。 */
export function ThemeProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<ThemeSettings>(INITIAL_SETTINGS);

  const palette = useMemo(
    () => buildPalette(findSeed(settings.presetId), settings.accent),
    [settings.presetId, settings.accent],
  );
  const chart = useMemo(() => buildChart(palette), [palette]);
  const antdTheme = useMemo(() => buildAntdTheme(palette), [palette]);

  useEffect(() => {
    applyCssVariables(palette, settings.texture);
  }, [palette, settings.texture]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // 隐私模式下 localStorage 可能抛错，主题仍可正常使用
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

/** 必须在 ThemeProvider 内部使用。 */
export function useTheme(): ThemeContextValue {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useTheme 必须在 ThemeProvider 内部使用');
  }
  return context;
}
