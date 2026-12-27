import { Empty, Panel } from '@/components/kit';
import { Page } from '@/components/page';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { type Box } from '@/lib/data';
import { usePersistentState } from '@/lib/storage';
import { searchNotes } from '@/lib/study';
import { router } from 'expo-router';
import { SearchIcon } from 'lucide-react-native';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const TRY = ['SeImpersonate', 'GIF89a', 'getcap', 'wp-config', 'hydra', 'chmod +s', 'id_rsa', 'searchsploit'];

export default function Search() {
  const [boxes] = usePersistentState<Box[]>('boxes', []);
  const [q, setQ] = React.useState('');
  const hits = React.useMemo(() => searchNotes(boxes, q), [boxes, q]);
  return (
    <Page title="Search all notes">
      <Input placeholder="Search commands, tools, CVEs…" value={q} onChangeText={setQ} autoCapitalize="none" autoFocus />
      <View className="flex-row flex-wrap gap-2">
        {TRY.map((t) => (
          <Text key={t} onPress={() => setQ(t)} className="rounded-full border border-border px-3 py-1 text-xs text-muted-foreground">
            {t}
          </Text>
        ))}
      </View>
      {q.trim().length >= 2 && (
        <Text className="text-xs text-muted-foreground">
          {hits.length} machine{hits.length === 1 ? '' : 's'} mention “{q.trim()}”
        </Text>
      )}
      {q.trim().length >= 2 && hits.length === 0 && <Empty icon={SearchIcon} title="No matches" hint="Try a shorter word." />}
      {hits.map(({ box, count, snip }) => (
        <Pressable key={box.id} onPress={() => router.push({ pathname: '/box/[id]', params: { id: box.id } })} className="active:opacity-80">
          <Panel className="gap-1.5">
            <View className="flex-row items-center justify-between">
              <Text className="font-bold">{box.name}</Text>
              <Text className="text-xs text-muted-foreground">
                {box.platform} · {count}×
              </Text>
            </View>
            <Text className="font-mono text-xs leading-5 text-muted-foreground">{snip}</Text>
          </Panel>
        </Pressable>
      ))}
    </Page>
  );
}
