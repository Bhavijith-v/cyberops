import '@/global.css';

import { BRAND, FORCE_MODE, hslOf, navTheme } from '@/lib/brand';
import { PortalHost } from '@rn-primitives/portal';
import { Stack } from 'expo-router';
import { ThemeProvider } from 'expo-router/react-navigation';
import { StatusBar } from 'expo-status-bar';
import { useColorScheme, vars } from 'nativewind';
import * as React from 'react';
import { useWide } from '@/components/responsive';
import { Platform, View } from 'react-native';

export { ErrorBoundary } from 'expo-router';

export default function RootLayout() {
  const { colorScheme, setColorScheme } = useColorScheme();
  React.useEffect(() => {
    if (FORCE_MODE) setColorScheme(FORCE_MODE);
  }, [setColorScheme]);
  const mode = FORCE_MODE ?? (colorScheme === 'dark' ? 'dark' : 'light');
  const web = Platform.OS === 'web';
  const wide = useWide();
  return (
    <ThemeProvider value={navTheme(mode)}>
      {/* Narrow browser: a phone-width column. Wide browser: the full website layout. */}
      <View
        style={[
          vars(BRAND[mode]),
          {
            flex: 1,
            backgroundColor: web ? hslOf(mode, '--muted') : hslOf(mode, '--background'),
          },
        ]}>
        <View
          style={[
            {
              flex: 1,
              width: '100%',
              backgroundColor: hslOf(mode, '--background'),
            },
            web &&
              !wide && {
                maxWidth: 480,
                alignSelf: 'center',
                borderLeftWidth: 1,
                borderRightWidth: 1,
                borderColor: hslOf(mode, '--border'),
              },
          ]}>
          <StatusBar style={mode === 'dark' ? 'light' : 'dark'} />
          <Stack screenOptions={{ headerShown: false }} />
          <PortalHost />
        </View>
      </View>
    </ThemeProvider>
  );
}
