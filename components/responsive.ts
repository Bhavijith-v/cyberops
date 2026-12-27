import { Platform, useWindowDimensions } from 'react-native';

/** True on a laptop/desktop browser window: show the website layout (sidebar + columns). */
export function useWide() {
  const { width } = useWindowDimensions();
  return Platform.OS === 'web' && width >= 900;
}
