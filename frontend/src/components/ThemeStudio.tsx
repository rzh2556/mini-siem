/**
 * 外观与配色面板：左侧导航之外的「换肤」入口。
 *
 * 三类可调项：
 * 1. 预设配色（5 套，含一套浅色）；
 * 2. 自定义主色（预设色板 + 任意取色），强调色会按色环自动推导；
 * 3. 背景纹理（极光光斑 / 网格 / 纯净）。
 *
 * 设置保存在 localStorage，只影响当前浏览器。
 */
import { useCallback } from 'react';
import { Button, ColorPicker, Drawer, Segmented, Tooltip, Typography } from 'antd';
import {
  BgColorsOutlined,
  CheckOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { ACCENT_SWATCHES, PALETTE_SEEDS } from '../theme';
import type { TextureMode } from '../theme';
import { useTheme } from '../theme';

/** 面板属性 */
interface ThemeStudioProps {
  open: boolean;
  onClose: () => void;
}

/** 纹理选项 */
const TEXTURE_OPTIONS: Array<{ label: string; value: TextureMode }> = [
  { label: '极光', value: 'aurora' },
  { label: '网格', value: 'grid' },
  { label: '纯净', value: 'plain' },
];

/** 渲染配色面板。 */
export default function ThemeStudio({ open, onClose }: ThemeStudioProps) {
  const { palette, settings, setPreset, setAccent, setTexture, reset } = useTheme();

  /** 处理 ColorPicker 变更：清空时回退到预设主色 */
  const handlePickColor = useCallback(
    (value: { toHexString: () => string } | string | null) => {
      if (!value) {
        setAccent(null);
        return;
      }
      setAccent(typeof value === 'string' ? value : value.toHexString());
    },
    [setAccent],
  );

  const activeAccent = settings.accent ?? palette.primary;

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width={392}
      className="theme-studio"
      closeIcon={false}
      title={
        <div className="theme-studio__title">
          <span className="theme-studio__title-icon">
            <BgColorsOutlined />
          </span>
          <div>
            <div className="theme-studio__title-main">外观与配色</div>
            <div className="theme-studio__title-sub">实时预览，设置保存在本机浏览器</div>
          </div>
        </div>
      }
      extra={
        <Tooltip title="恢复默认外观">
          <Button
            type="text"
            size="small"
            icon={<ReloadOutlined />}
            onClick={reset}
            aria-label="恢复默认外观"
          />
        </Tooltip>
      }
    >
      <section className="theme-block">
        <div className="theme-block__head">
          <span className="theme-block__label">预设配色</span>
          <Typography.Text className="theme-block__hint">
            {palette.mode === 'dark' ? '深色' : '浅色'} · {palette.tagline}
          </Typography.Text>
        </div>
        <div className="theme-preset-grid">
          {PALETTE_SEEDS.map((seed) => {
            const selected = settings.presetId === seed.id;
            return (
              <button
                key={seed.id}
                type="button"
                className={`theme-preset${selected ? ' theme-preset--active' : ''}`}
                onClick={() => setPreset(seed.id)}
                aria-pressed={selected}
              >
                <span
                  className="theme-preset__orb"
                  style={{
                    background: `radial-gradient(120% 120% at 20% 15%, ${seed.primary} 0%, ${seed.accent} 100%)`,
                  }}
                >
                  {selected ? <CheckOutlined /> : null}
                </span>
                <span className="theme-preset__text">
                  <span className="theme-preset__name">{seed.name}</span>
                  <span className="theme-preset__tagline">{seed.tagline}</span>
                </span>
                <span className="theme-preset__mode">
                  {seed.mode === 'dark' ? '深色' : '浅色'}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="theme-block">
        <div className="theme-block__head">
          <span className="theme-block__label">主色</span>
          <Typography.Text className="theme-block__hint">
            {settings.accent ? `自定义 ${settings.accent}` : '跟随预设'}
          </Typography.Text>
        </div>
        <div className="theme-swatches">
          {ACCENT_SWATCHES.map((swatch) => {
            const selected =
              settings.accent?.toLowerCase() === swatch.value.toLowerCase() ||
              (!settings.accent && palette.primary.toLowerCase() === swatch.value.toLowerCase());
            return (
              <Tooltip title={swatch.name} key={swatch.value}>
                <button
                  type="button"
                  className={`theme-swatch${selected ? ' theme-swatch--active' : ''}`}
                  style={{ background: swatch.value }}
                  onClick={() => setAccent(swatch.value)}
                  aria-label={swatch.name}
                >
                  {selected ? <CheckOutlined /> : null}
                </button>
              </Tooltip>
            );
          })}
        </div>
        <div className="theme-custom">
          <ColorPicker
            value={activeAccent}
            size="small"
            onChange={(value) => handlePickColor(value)}
            disabledAlpha
            showText
          />
          <Typography.Text className="theme-block__hint">
            也可以取任意颜色，强调色会自动配比
          </Typography.Text>
          {settings.accent ? (
            <Button type="link" size="small" onClick={() => setAccent(null)}>
              跟随预设
            </Button>
          ) : null}
        </div>
      </section>

      <section className="theme-block">
        <div className="theme-block__head">
          <span className="theme-block__label">背景纹理</span>
        </div>
        <Segmented
          block
          options={TEXTURE_OPTIONS}
          value={settings.texture}
          onChange={(value) => setTexture(value as TextureMode)}
        />
      </section>

      <section className="theme-block">
        <div className="theme-block__head">
          <span className="theme-block__label">预览</span>
          <Typography.Text className="theme-block__hint">
            <ThunderboltOutlined /> 三处同步生效：界面 / 组件 / 图表
          </Typography.Text>
        </div>
        <div className="theme-preview">
          <div className="theme-preview__head">
            <span className="theme-preview__title">近 24 小时告警</span>
            <span className="theme-preview__pill">+12.4%</span>
          </div>
          <div className="theme-preview__value">1,284</div>
          <div className="theme-preview__bars" aria-hidden>
            {[38, 52, 44, 68, 58, 82, 74, 92, 66, 78].map((height, index) => (
              <span key={height + index} style={{ height: `${height}%` }} />
            ))}
          </div>
          <div className="theme-preview__row">
            <span className="theme-sev theme-sev--critical">严重</span>
            <span className="theme-sev theme-sev--high">高危</span>
            <span className="theme-sev theme-sev--medium">中危</span>
            <span className="theme-sev theme-sev--low">低危</span>
            <Button type="primary" size="small">
              主要操作
            </Button>
          </div>
        </div>
      </section>
    </Drawer>
  );
}
