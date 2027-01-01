import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { useEngagements } from '@/lib/ai-state';
import { router } from 'expo-router';
import * as React from 'react';
import { Alert, Platform, Pressable, View } from 'react-native';

/** Engagement mode: keep a separate checklist, notes, evidence and report per client / target. */
export default function Engagements() {
  const { list, active, setActive, add, rename, remove } = useEngagements();
  const [name, setName] = React.useState('');
  const [edit, setEdit] = React.useState<string | null>(null);
  const [editName, setEditName] = React.useState('');

  const del = (id: string, n: string) => {
    const go = () => remove(id);
    if (Platform.OS === 'web') {
      if (confirm(`Remove "${n}" from the list?`)) go();
    } else
      Alert.alert('Remove engagement?', `"${n}" will be removed from the list.`, [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Remove', style: 'destructive', onPress: go },
      ]);
  };

  return (
    <Page title="🎯 Engagements">
      <Panel>
        <Text className="text-[14px] leading-5">
          Each engagement (client or target system) has its own Pass / Fail results, notes, evidence and report. Switch any time — nothing is mixed.
        </Text>
        <View className="flex-row gap-2">
          <View className="flex-1">
            <Input placeholder="New engagement (e.g. Acme chatbot – Jan 2027)" value={name} onChangeText={setName} />
          </View>
          <Button
            onPress={() => {
              add(name);
              setName('');
            }}>
            <Text>Add</Text>
          </Button>
        </View>
      </Panel>

      <SectionTitle>Your engagements</SectionTitle>
      <View className="gap-2">
        {list.map((e) => {
          const on = e.id === active;
          return (
            <View
              key={e.id}
              className={`gap-2 rounded-2xl border p-3.5 ${on ? 'border-primary bg-primary/10' : 'border-border bg-card'}`}>
              {edit === e.id ? (
                <View className="flex-row gap-2">
                  <View className="flex-1">
                    <Input value={editName} onChangeText={setEditName} autoFocus />
                  </View>
                  <Button
                    onPress={() => {
                      rename(e.id, editName.trim() || e.name);
                      setEdit(null);
                    }}>
                    <Text>Save</Text>
                  </Button>
                </View>
              ) : (
                <Pressable onPress={() => setActive(e.id)} className="flex-row items-center gap-3 active:opacity-70">
                  <Text className="text-xl">{on ? '🎯' : '📁'}</Text>
                  <View className="flex-1">
                    <Text className="text-[15px] font-bold">{e.name}</Text>
                    <Text className="text-xs text-muted-foreground">
                      {on ? 'Active' : 'Tap to switch'}
                      {e.created ? ` · created ${e.created}` : ''}
                    </Text>
                  </View>
                </Pressable>
              )}
              <View className="flex-row gap-4 pl-9">
                <Pressable onPress={() => { setEdit(e.id); setEditName(e.name); }}>
                  <Text className="text-xs text-primary">Rename</Text>
                </Pressable>
                {on ? (
                  <Pressable onPress={() => router.push('/ai/report')}>
                    <Text className="text-xs text-primary">Report</Text>
                  </Pressable>
                ) : null}
                {e.id !== 'default' ? (
                  <Pressable onPress={() => del(e.id, e.name)}>
                    <Text className="text-xs text-red-500">Remove</Text>
                  </Pressable>
                ) : null}
              </View>
            </View>
          );
        })}
      </View>
    </Page>
  );
}
