import { router } from 'expo-router';
import { SettingsIcon } from 'lucide-react-native';
import { Pressable, type ColorValue } from 'react-native';

/** Header button that opens Settings (reminder, backup). */
export function BackupButton({ color }: { color?: ColorValue }) {
  return (
    <Pressable accessibilityLabel="Settings" hitSlop={10} onPress={() => router.push('/backup')} style={{ paddingHorizontal: 16 }}>
      <SettingsIcon color={(color as string) ?? '#888'} size={22} />
    </Pressable>
  );
}
