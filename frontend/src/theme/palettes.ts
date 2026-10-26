/**
 * 主题调色板：把「一套界面配色」抽象成可计算的数据。
 *
 * 设计思路：
 * 1. 每个预设只声明「表面色调（hue/sat）+ 主色 + 强调色」，其余中性色由 HSL 阶梯推导，
 *    这样新增一套配色只需要几行数据，且各层级明度关系始终一致；
 * 2. 用户自定义主色时，只替换 primary，强调色自动按色环旋转得到，保证不会撞色；
 * 3. 所有颜色统一输出十六进制/ rgba 字符串，既能喂给 CSS 变量，也能喂给 antd 令牌与 ECharts。
 */

/** 主题明暗模式 */
export type ThemeMode = 'dark' | 'light';

/** 严重等级配色（跨主题保持语义一致，只调整明度） */
export interface SeverityColors {
  critical: string;
  high: string;
  medium: string;
  low: string;
}

/** 一套完整的调色板 */
export interface Palette {
  id: string;
  name: string;
  tagline: string;
  mode: ThemeMode;

  bg: string;
  bgPanel: string;
  bgCard: string;
  bgCardDeep: string;
  bgSunken: string;
  bgElevated: string;
  bgHover: string;

  border: string;
  borderSoft: string;
  borderStrong: string;

  text: string;
  textSecondary: string;
  textTertiary: string;

  primary: string;
  primaryHover: string;
  primarySoft: string;
  primaryGlow: string;
  accent: string;
  accentSoft: string;
  /** 压在实心主色/强调色上的文字与图标颜色（浅色主色配深墨，深色主色配白） */
  onPrimary: string;

  success: string;
  warning: string;
  danger: string;

  gradient: string;
  gradientSoft: string;
  /** 背景极光光斑的三层颜色 */
  aurora: [string, string, string];

  codeBg: string;
  codeText: string;

  chartAxis: string;
  chartSplit: string;
  tooltipBg: string;
  tooltipBorder: string;

  severity: SeverityColors;
}

/** 预设的种子数据：只描述「个性」，其余交给 buildPalette 推导 */
export interface PaletteSeed {
  id: string;
  name: string;
  tagline: string;
  mode: ThemeMode;
  /** 表面色调（0-360） */
  hue: number;
  /** 表面饱和度（0-100），越低越接近中性灰 */
  sat: number;
  primary: string;
  accent: string;
}

/** 内置配色预设 */
export const PALETTE_SEEDS: PaletteSeed[] = [
  {
    id: 'nebula',
    name: '星云',
    tagline: '暮紫 · 霓虹',
    mode: 'dark',
    hue: 265,
    sat: 42,
    primary: '#a78bfa',
    accent: '#f472b6',
  },
  {
    id: 'aurora',
    name: '极光',
    tagline: '青碧 · 冷冽',
    mode: 'dark',
    hue: 168,
    sat: 38,
    primary: '#2dd4bf',
    accent: '#a3e635',
  },
  {
    id: 'ember',
    name: '熔岩',
    tagline: '赤铜 · 炽热',
    mode: 'dark',
    hue: 22,
    sat: 40,
    primary: '#fb923c',
    accent: '#f43f5e',
  },
  {
    id: 'obsidian',
    name: '曜石',
    tagline: '石墨 · 流金',
    mode: 'dark',
    hue: 42,
    sat: 10,
    primary: '#e6c26a',
    accent: '#7dd3fc',
  },
  {
    id: 'daylight',
    name: '日光',
    tagline: '瓷白 · 墨绿',
    mode: 'light',
    hue: 40,
    sat: 32,
    primary: '#0f766e',
    accent: '#ea580c',
  },
];

/** 自定义主色的候选色板（覆盖冷暖两端的常用色相） */
export const ACCENT_SWATCHES: Array<{ name: string; value: string }> = [
  { name: '紫罗兰', value: '#a78bfa' },
  { name: '靛青', value: '#818cf8' },
  { name: '天穹蓝', value: '#38bdf8' },
  { name: '青碧', value: '#2dd4bf' },
  { name: '苔绿', value: '#84cc16' },
  { name: '鎏金', value: '#e6c26a' },
  { name: '熔橙', value: '#fb923c' },
  { name: '绯红', value: '#f87171' },
  { name: '品红', value: '#f472b6' },
  { name: '石墨', value: '#94a3b8' },
];

/** 把 0-255 通道钳制到合法区间 */
function clamp(value: number, min = 0, max = 255): number {
  return Math.min(max, Math.max(min, value));
}

/** #rrggbb → [r, g, b] */
export function hexToRgb(hex: string): [number, number, number] {
  const normalized = hex.replace('#', '');
  const full =
    normalized.length === 3
      ? normalized
          .split('')
          .map((char) => char + char)
          .join('')
      : normalized.padEnd(6, '0').slice(0, 6);
  return [
    parseInt(full.slice(0, 2), 16) || 0,
    parseInt(full.slice(2, 4), 16) || 0,
    parseInt(full.slice(4, 6), 16) || 0,
  ];
}

/** [r, g, b] → #rrggbb */
export function rgbToHex(r: number, g: number, b: number): string {
  const toHex = (value: number) => clamp(Math.round(value)).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

/** HSL（h: 0-360，s/l: 0-100）→ #rrggbb */
export function hslToHex(h: number, s: number, l: number): string {
  const hue = ((h % 360) + 360) % 360;
  const sat = Math.min(100, Math.max(0, s)) / 100;
  const light = Math.min(100, Math.max(0, l)) / 100;
  const c = (1 - Math.abs(2 * light - 1)) * sat;
  const x = c * (1 - Math.abs(((hue / 60) % 2) - 1));
  const m = light - c / 2;
  let rgb: [number, number, number];
  if (hue < 60) {
    rgb = [c, x, 0];
  } else if (hue < 120) {
    rgb = [x, c, 0];
  } else if (hue < 180) {
    rgb = [0, c, x];
  } else if (hue < 240) {
    rgb = [0, x, c];
  } else if (hue < 300) {
    rgb = [x, 0, c];
  } else {
    rgb = [c, 0, x];
  }
  return rgbToHex((rgb[0] + m) * 255, (rgb[1] + m) * 255, (rgb[2] + m) * 255);
}

/** 取带透明度的 rgba 字符串 */
export function alpha(hex: string, opacity: number): string {
  const [r, g, b] = hexToRgb(hex);
  return `rgba(${r}, ${g}, ${b}, ${Math.min(1, Math.max(0, opacity)).toFixed(3)})`;
}

/** 按比例把颜色与目标色混合（ratio 为 0-1） */
export function mix(from: string, to: string, ratio: number): string {
  const [r1, g1, b1] = hexToRgb(from);
  const [r2, g2, b2] = hexToRgb(to);
  const t = Math.min(1, Math.max(0, ratio));
  return rgbToHex(r1 + (r2 - r1) * t, g1 + (g2 - g1) * t, b1 + (b2 - b1) * t);
}

/** 调亮（与白色混合） */
export function lighten(hex: string, ratio: number): string {
  return mix(hex, '#ffffff', ratio);
}

/** 调暗（与黑色混合） */
export function darken(hex: string, ratio: number): string {
  return mix(hex, '#000000', ratio);
}

/** WCAG 相对亮度（0~1） */
export function relativeLuminance(hex: string): number {
  const [r, g, b] = hexToRgb(hex).map((value) => {
    const channel = value / 255;
    return channel <= 0.03928 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** WCAG 对比度（1~21），1.0 表示完全相同 */
export function contrastRatio(a: string, b: string): number {
  const [high, low] = [relativeLuminance(a), relativeLuminance(b)].sort((x, y) => y - x);
  return (high + 0.05) / (low + 0.05);
}

/**
 * 把前景色推向白或黑，直到与背景的对比度达到目标值。
 * 主要给「提示文字」「语义色」用：预设只声明色相与明度阶梯，
 * 深浅模式的实际可读性靠这里兜底，避免出现 3:1 以下的灰字。
 */
export function ensureContrast(
  foreground: string,
  background: string,
  target: number,
  prefer: 'lighter' | 'darker',
): string {
  if (contrastRatio(foreground, background) >= target) {
    return foreground;
  }
  let best = foreground;
  let bestRatio = contrastRatio(foreground, background);
  for (let step = 1; step <= 20; step += 1) {
    const candidate = prefer === 'lighter' ? lighten(foreground, step / 20) : darken(foreground, step / 20);
    const ratio = contrastRatio(candidate, background);
    if (ratio > bestRatio) {
      best = candidate;
      bestRatio = ratio;
    }
    if (ratio >= target) {
      return candidate;
    }
  }
  return best;
}

/** 按色环旋转色相，保持饱和度与明度不变 */
export function rotateHue(hex: string, degrees: number): string {
  const [r, g, b] = hexToRgb(hex).map((value) => value / 255) as [number, number, number];
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  const delta = max - min;
  if (delta === 0) {
    return hex;
  }
  const s = delta / (1 - Math.abs(2 * l - 1));
  let hue: number;
  if (max === r) {
    hue = 60 * (((g - b) / delta) % 6);
  } else if (max === g) {
    hue = 60 * ((b - r) / delta + 2);
  } else {
    hue = 60 * ((r - g) / delta + 4);
  }
  return hslToHex(hue + degrees, s * 100, l * 100);
}

/** 判断颜色是否偏亮（用于决定叠加白还是黑） */
export function isLightColor(hex: string): boolean {
  const [r, g, b] = hexToRgb(hex);
  // ITU-R BT.601 亮度权重
  return (r * 299 + g * 587 + b * 114) / 1000 > 150;
}

/**
 * 由种子数据推导出完整调色板。
 * @param seed 预设种子
 * @param accentOverride 用户自定义主色（十六进制），为空表示用预设值
 */
export function buildPalette(seed: PaletteSeed, accentOverride?: string | null): Palette {
  const dark = seed.mode === 'dark';
  const { hue, sat } = seed;
  // 文字类颜色只保留很淡的色调，避免大面积文字发灰发绿
  const textSat = Math.min(sat, 18);

  const primary = accentOverride || seed.primary;
  // 自定义主色时强调色按色环旋转，避免与主色过于接近
  const accent = accentOverride ? rotateHue(accentOverride, 42) : seed.accent;

  const bg = dark ? hslToHex(hue, sat * 0.85, 4.6) : hslToHex(hue, sat * 0.9, 96.5);
  const bgPanel = dark ? hslToHex(hue, sat, 6.4) : hslToHex(hue, sat, 99);
  const bgSunken = dark ? hslToHex(hue, sat, 7.6) : hslToHex(hue, sat, 94.2);
  const bgCard = dark ? hslToHex(hue, sat * 0.95, 9.4) : hslToHex(hue, sat * 0.6, 100);
  const bgCardDeep = dark ? hslToHex(hue, sat, 8.2) : hslToHex(hue, sat * 0.6, 98.4);
  const bgElevated = dark ? hslToHex(hue, sat, 13.6) : hslToHex(hue, sat * 0.5, 100);

  const severity: SeverityColors = dark
    ? {
        critical: hslToHex(354, 82, 64),
        high: hslToHex(22, 92, 63),
        medium: hslToHex(43, 94, 60),
        low: hslToHex(196, 88, 64),
      }
    : {
        critical: hslToHex(354, 72, 48),
        high: hslToHex(22, 84, 46),
        medium: hslToHex(38, 88, 42),
        low: hslToHex(199, 82, 40),
      };

  const palette: Palette = {
    id: seed.id,
    name: seed.name,
    tagline: seed.tagline,
    mode: seed.mode,

    bg,
    bgPanel,
    bgCard,
    bgCardDeep,
    bgSunken,
    bgElevated,
    bgHover: dark ? alpha('#ffffff', 0.05) : alpha('#000000', 0.04),

    border: dark ? hslToHex(hue, sat, 24) : hslToHex(hue, sat * 0.75, 83),
    borderSoft: dark ? hslToHex(hue, sat * 0.9, 16) : hslToHex(hue, sat * 0.7, 90),
    borderStrong: dark ? hslToHex(hue, sat, 30) : hslToHex(hue, sat * 0.8, 74),

    text: dark ? hslToHex(hue, textSat, 96.5) : hslToHex(hue, textSat * 1.6, 12),
    textSecondary: dark ? hslToHex(hue, textSat * 0.8, 68) : hslToHex(hue, textSat, 38),
    textTertiary: dark ? hslToHex(hue, textSat * 0.7, 47) : hslToHex(hue, textSat, 52),

    primary,
    primaryHover: dark ? lighten(primary, 0.16) : darken(primary, 0.12),
    primarySoft: alpha(primary, dark ? 0.16 : 0.1),
    primaryGlow: alpha(primary, dark ? 0.42 : 0.22),
    accent,
    accentSoft: alpha(accent, dark ? 0.16 : 0.1),
    onPrimary: isLightColor(primary) ? hslToHex(hue, Math.min(sat, 26), 11) : '#ffffff',

    success: hslToHex(158, 62, dark ? 56 : 34),
    warning: hslToHex(42, 92, dark ? 60 : 42),
    danger: severity.critical,

    gradient: `linear-gradient(135deg, ${primary} 0%, ${accent} 100%)`,
    gradientSoft: `linear-gradient(135deg, ${alpha(primary, dark ? 0.22 : 0.14)} 0%, ${alpha(
      accent,
      dark ? 0.16 : 0.1,
    )} 100%)`,
    aurora: [
      alpha(primary, dark ? 0.34 : 0.16),
      alpha(accent, dark ? 0.26 : 0.12),
      alpha(rotateHue(accent, 70), dark ? 0.2 : 0.1),
    ],

    codeBg: dark ? hslToHex(hue, sat, 5.6) : hslToHex(hue, sat * 0.8, 95),
    codeText: dark ? hslToHex(190, 78, 72) : hslToHex(196, 62, 30),

    chartAxis: dark ? hslToHex(hue, textSat * 0.8, 68) : hslToHex(hue, textSat, 38),
    chartSplit: alpha(dark ? '#94a3b8' : '#0f172a', dark ? 0.12 : 0.08),
    tooltipBg: bgElevated,
    tooltipBorder: dark ? hslToHex(hue, sat, 24) : hslToHex(hue, sat * 0.7, 84),

    severity,
  };

  // 对比度兜底：预设只管色相与明度阶梯，真正落地时再按 WCAG 把
  // 提示文字与语义色推到可读区间，避免不同预设下出现看不清的灰字/橙字。
  const prefer = dark ? 'lighter' : 'darker';
  const readable = (color: string, target: number) =>
    ensureContrast(ensureContrast(color, palette.bgCard, target, prefer), palette.bg, target, prefer);
  palette.textSecondary = ensureContrast(
    ensureContrast(palette.textSecondary, palette.bgSunken, 5.6, prefer),
    palette.bgElevated,
    4.6,
    prefer,
  );
  palette.textTertiary = ensureContrast(
    ensureContrast(ensureContrast(palette.textTertiary, palette.bgCard, 4.6, prefer), palette.bgSunken, 4.5, prefer),
    palette.bgElevated,
    4.5,
    prefer,
  );
  palette.success = readable(palette.success, 4.5);
  palette.warning = readable(palette.warning, 4.5);
  palette.accent = readable(palette.accent, 4.5);
  palette.danger = readable(palette.danger, 4.5);
  palette.severity = {
    critical: readable(palette.severity.critical, 4.5),
    high: readable(palette.severity.high, 4.5),
    medium: readable(palette.severity.medium, 4.5),
    low: readable(palette.severity.low, 4.5),
  };
  palette.chartAxis = palette.textSecondary;

  return palette;
}

/** 按 id 取预设种子（找不到时回退到第一套） */
export function findSeed(id: string | undefined | null): PaletteSeed {
  return PALETTE_SEEDS.find((seed) => seed.id === id) ?? PALETTE_SEEDS[0];
}

/** 默认主题 id */
export const DEFAULT_PALETTE_ID = 'nebula';
