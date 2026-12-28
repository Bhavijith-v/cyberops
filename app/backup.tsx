import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { ReminderPanel } from '@/components/reminder-panel';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { createBackup, parseBackup, restoreBackup, shareBackup } from '@/lib/backup';
import * as DocumentPicker from 'expo-document-picker';
import { File } from 'expo-file-system';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Alert, View } from 'react-native';

export default function BackupScreen() {
  const [count, setCount] = React.useState<number | null>(null);
  const [last, setLast] = usePersistentState<string | null>('backup.last', null);

  React.useEffect(() => {
    createBackup().then((b) => setCount(Object.keys(b.data).length));
  }, []);

  async function exportNow() {
    try {
      const n = await shareBackup();
      setLast(new Date().toLocaleString());
      setCount(n);
    } catch (e: any) {
      Alert.alert('Backup failed', e?.message ?? String(e));
    }
  }

  async function importNow() {
    try {
      const res = await DocumentPicker.getDocumentAsync({ type: ['application/json', 'text/plain', '*/*'], copyToCacheDirectory: true });
      if (res.canceled || !res.assets?.[0]) return;
      const b = parseBackup(await new File(res.assets[0].uri).text());
      Alert.alert('Restore backup?', `From ${new Date(b.exportedAt).toLocaleString()}.\nThis replaces everything on this phone.`, [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Restore',
          style: 'destructive',
          onPress: async () => {
            const n = await restoreBackup(b);
            setCount(n);
            Alert.alert('Restored ✅', 'Your data is back.');
          },
        },
      ]);
    } catch (e: any) {
      Alert.alert('Restore failed', e?.message ?? String(e));
    }
  }

  return (
    <Page title="Settings">
      <ReminderPanel title="🛡️ CyberOps" body="Study time — one box or one lesson today." hint="A nudge to study every day" initial={{ on: false, hour: 7, minute: 0 }} />
      <SectionTitle>💾 Backup & restore</SectionTitle>
      <Panel>
        <Text className="text-[15px] leading-6">
          Everything is saved only on this phone. Make a backup before deleting or reinstalling the app, and keep the file in Files or iCloud Drive.
        </Text>
        <Text className="text-xs text-muted-foreground">
          {count == null ? 'Checking…' : `${count} saved items`}
          {last ? ` · last backup ${last}` : ''}
        </Text>
        <View className="gap-2">
          <Button onPress={exportNow}>
            <Text>📤 Back up now</Text>
          </Button>
          <Button variant="outline" onPress={importNow}>
            <Text>📥 Restore from file</Text>
          </Button>
        </View>
      </Panel>
    </Page>
  );
}
