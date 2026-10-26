/**
 * 主题入口（统一出口）。
 *
 * 具体实现拆在 theme/ 目录下：
 * - palettes.ts：配色预设与颜色推导；
 * - antd.ts：调色板 → antd 令牌 / ECharts 配色；
 * - ThemeProvider.tsx：运行时状态、持久化与 CSS 变量下发。
 *
 * 业务代码请通过 `useTheme()` 读取颜色，不要在这里直接 import 具体调色板，
 * 否则切换主题时不会重新渲染。
 */
export * from './theme/palettes';
export * from './theme/antd';
export { ThemeProvider, useTheme } from './theme/ThemeProvider';
export type { TextureMode, ThemeSettings } from './theme/ThemeProvider';
