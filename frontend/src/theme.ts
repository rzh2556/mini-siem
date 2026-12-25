// 业务代码通过 useTheme() 读取颜色；直接读取调色板不会随主题切换重新渲染
export * from './theme/palettes';
export * from './theme/antd';
export { ThemeProvider, useTheme } from './theme/ThemeProvider';
export type { TextureMode, ThemeSettings } from './theme/ThemeProvider';
