import { useWide } from '@/components/responsive';
import { FORCE_MODE, hslOf } from '@/lib/brand';
import { useColorScheme } from 'nativewind';
import { Platform } from 'react-native';

/** Shared look of the header and tab bar. On a wide browser window the tabs become a sidebar. */
export function useTabOptions() {
  const { colorScheme } = useColorScheme();
  const wide = useWide();
  const mode = FORCE_MODE ?? (colorScheme === 'dark' ? 'dark' : 'light');
  const common = {
    tabBarActiveTintColor: hslOf(mode, '--primary'),
    tabBarInactiveTintColor: hslOf(mode, '--muted-foreground'),
    headerStyle: { backgroundColor: hslOf(mode, '--background') },
    headerShadowVisible: false,
    headerTitleAlign: 'left' as const,
    headerTitleStyle: {
      fontSize: wide ? 26 : 22,
      fontWeight: '800' as const,
      color: hslOf(mode, '--foreground'),
    },
    sceneStyle: { backgroundColor: hslOf(mode, '--background') },
  };
  if (wide)
    return {
      ...common,
      tabBarPosition: 'left' as const,
      tabBarVariant: 'material' as const,
      tabBarLabelPosition: 'beside-icon' as const,
      tabBarActiveBackgroundColor: hslOf(mode, '--accent'),
      tabBarStyle: {
        backgroundColor: hslOf(mode, '--card'),
        borderRightColor: hslOf(mode, '--border'),
        width: 240,
        paddingTop: 16,
      },
      tabBarLabelStyle: { fontSize: 14, fontWeight: '600' as const },
      tabBarItemStyle: {
        borderRadius: 12,
        marginHorizontal: 10,
        marginVertical: 2,
      },
    };
  return {
    ...common,
    tabBarStyle: {
      backgroundColor: hslOf(mode, '--card'),
      borderTopColor: hslOf(mode, '--border'),
      height: Platform.OS === 'web' ? 64 : undefined,
      paddingTop: 6,
    },
    tabBarLabelStyle: { fontSize: 9.5, fontWeight: '600' as const },
    tabBarIconStyle: { marginBottom: -2 },
  };
}
