import { Grid, Panel, Screen, SectionTitle } from '@/components/kit';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { CHEATS } from '@/lib/data';
import { usePersistentState } from '@/lib/storage';
import * as Clipboard from 'expo-clipboard';
import * as Haptics from 'expo-haptics';
import { CheckIcon, CopyIcon } from 'lucide-react-native';
import * as React from 'react';
import { Pressable, View } from 'react-native';

export default function Cheats() {
  const [target, setTarget] = usePersistentState('target.ip', '');
  const [lhost, setLhost] = usePersistentState('target.lhost', '');
  const [q, setQ] = React.useState('');
  const [copied, setCopied] = React.useState('');
  const fill = (cmd: string) =>
    cmd.replaceAll('{IP}', target || '{IP}').replaceAll('{LHOST}', lhost || '{LHOST}');
  const query = q.trim().toLowerCase();

  async function copy(cmd: string) {
    await Clipboard.setStringAsync(fill(cmd));
    Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
    setCopied(cmd);
    setTimeout(() => setCopied(''), 1500);
  }

  return (
    <Screen>
      <Panel>
        <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
          Fill commands with
        </Text>
        <View className="flex-row gap-2">
          <Input
            className="flex-1 font-mono"
            placeholder="Target IP"
            value={target}
            onChangeText={setTarget}
            autoCapitalize="none"
            keyboardType="numbers-and-punctuation"
          />
          <Input
            className="flex-1 font-mono"
            placeholder="Your IP"
            value={lhost}
            onChangeText={setLhost}
            autoCapitalize="none"
            keyboardType="numbers-and-punctuation"
          />
        </View>
        <Input placeholder="Search commands…" value={q} onChangeText={setQ} autoCapitalize="none" />
      </Panel>
      <Text className="-mt-2 px-1 text-xs text-muted-foreground">
        Tap to copy. Only for labs and systems you are allowed to test.
      </Text>
      {CHEATS.map((g) => {
        const items = g.items.filter(
          (i) => !query || `${g.group} ${i.title} ${i.cmd}`.toLowerCase().includes(query)
        );
        if (!items.length) return null;
        return (
          <View key={g.group} className="gap-3">
            <SectionTitle>{g.group}</SectionTitle>
            <Grid>
              {items.map((i) => {
                const ok = copied === i.cmd;
                return (
                  <Pressable
                    key={i.cmd}
                    onPress={() => copy(i.cmd)}
                    className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-80">
                    <View className="flex-row items-center justify-between">
                      <Text className="text-sm font-semibold">{i.title}</Text>
                      <View className="flex-row items-center gap-1">
                        {ok ? (
                          <CheckIcon color="#10B981" size={14} />
                        ) : (
                          <CopyIcon color="#64748B" size={14} />
                        )}
                        <Text
                          className={
                            ok
                              ? 'text-xs font-semibold text-primary'
                              : 'text-xs text-muted-foreground'
                          }>
                          {ok ? 'Copied' : 'Copy'}
                        </Text>
                      </View>
                    </View>
                    <View className="rounded-xl bg-background px-3 py-2.5">
                      <Text className="font-mono text-[12.5px] leading-5 text-primary">
                        <Text className="font-mono text-muted-foreground">$ </Text>
                        {fill(i.cmd)}
                      </Text>
                    </View>
                  </Pressable>
                );
              })}
            </Grid>
          </View>
        );
      })}
    </Screen>
  );
}
