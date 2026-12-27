// The app's full colour theme, applied as CSS variables at the root (see app/_layout.tsx).
import type { Theme } from 'expo-router/react-navigation';
import { DarkTheme, DefaultTheme } from 'expo-router/react-navigation';

type Mode = 'light' | 'dark';
const P = {
  light: {
    '--background': '224 40% 5%',
    '--foreground': '210 40% 96%',
    '--card': '224 34% 8%',
    '--card-foreground': '210 40% 96%',
    '--popover': '224 34% 8%',
    '--popover-foreground': '210 40% 96%',
    '--primary': '152 76% 45%',
    '--primary-foreground': '224 40% 5%',
    '--secondary': '223 26% 13%',
    '--secondary-foreground': '210 40% 96%',
    '--muted': '223 26% 13%',
    '--muted-foreground': '215 16% 62%',
    '--accent': '152 55% 11%',
    '--accent-foreground': '152 76% 70%',
    '--border': '222 24% 15%',
    '--input': '222 24% 15%',
    '--ring': '152 76% 45%',
  },
  dark: {
    '--background': '224 40% 5%',
    '--foreground': '210 40% 96%',
    '--card': '224 34% 8%',
    '--card-foreground': '210 40% 96%',
    '--popover': '224 34% 8%',
    '--popover-foreground': '210 40% 96%',
    '--primary': '152 76% 45%',
    '--primary-foreground': '224 40% 5%',
    '--secondary': '223 26% 13%',
    '--secondary-foreground': '210 40% 96%',
    '--muted': '223 26% 13%',
    '--muted-foreground': '215 16% 62%',
    '--accent': '152 55% 11%',
    '--accent-foreground': '152 76% 70%',
    '--border': '222 24% 15%',
    '--input': '222 24% 15%',
    '--ring': '152 76% 45%',
  },
};
export const FORCE_MODE: Mode | null = 'dark';
export const BRAND = P;
/** Hero gradient (top-left → bottom-right) and the accent used for icons. */
export const GRADIENT = ['#059669', '#064E3B', '#022C22'] as const;
export const ACCENT = '#10B981';

export const hslOf = (mode: Mode, key: keyof (typeof P)['light']) => `hsl(${P[mode][key]})`;
export const brandColor = (mode: Mode) => hslOf(mode, '--primary');

export function navTheme(mode: Mode): Theme {
  const base = mode === 'dark' ? DarkTheme : DefaultTheme;
  return {
    ...base,
    colors: {
      ...base.colors,
      background: hslOf(mode, '--background'),
      card: hslOf(mode, '--background'),
      text: hslOf(mode, '--foreground'),
      border: hslOf(mode, '--border'),
      primary: hslOf(mode, '--primary'),
      notification: hslOf(mode, '--primary'),
    },
  };
}
