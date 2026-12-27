import { Badge, Chip, IconTile, Panel, Screen, SectionTitle } from '@/components/kit';
import { Markdown } from '@/components/markdown';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { Textarea } from '@/components/ui/textarea';
import { type Box, LEVELS, type Status, STATUS } from '@/lib/data';
import { LEVEL_COLOR, OS_LOOK } from '@/lib/look';
import { usePersistentState } from '@/lib/storage';
import { writeupFor } from '@/lib/writeups';
import * as React from 'react';
import { router, Stack, useLocalSearchParams } from 'expo-router';
import { Alert, View } from 'react-native';

const NOTES: { key: keyof Box['notes']; title: string; hint: string }[] = [
  {
    key: 'recon',
    title: 'Recon & enumeration',
    hint: 'Open ports, services, versions, interesting findings…',
  },
  {
    key: 'foothold',
    title: 'Foothold',
    hint: 'How you got in: vulnerability, exploit, credentials…',
  },
  {
    key: 'privesc',
    title: 'Privilege escalation',
    hint: 'How you became root / admin…',
  },
  {
    key: 'lessons',
    title: 'Lessons learned',
    hint: 'What to try earlier next time…',
  },
];

export default function BoxScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const [boxes, setBoxes] = usePersistentState<Box[]>('boxes', []);
  const [open, setOpen] = React.useState(false);
  const [shots, setShots] = React.useState(true);
  const box = boxes.find((b) => b.id === id);
  if (!box)
    return (
      <Screen>
        <Text>Machine not found.</Text>
      </Screen>
    );

  const look = OS_LOOK[box.os];
  const w = writeupFor(box);
  const patch = (fn: (b: Box) => Box) =>
    setBoxes((prev) => prev.map((b) => (b.id === id ? fn(b) : b)));
  const setStatus = (s: Status) =>
    patch((b) => ({
      ...b,
      status: s,
      ownedAt: s === 'owned' ? (b.ownedAt ?? Date.now()) : undefined,
    }));
  const flag = (k: 'user' | 'root') =>
    patch((b) => {
      const next = { ...b, [k]: !b[k] };
      if (next.root && next.status !== 'owned')
        return { ...next, status: 'owned', ownedAt: Date.now() };
      if (next.user && next.status === 'todo') return { ...next, status: 'active' };
      return next;
    });

  return (
    <>
      <Stack.Screen
        options={{
          headerShown: true,
          title: '',
          headerBackTitle: 'Labs',
          headerShadowVisible: false,
        }}
      />
      <Screen>
        <View className="flex-row items-center gap-3">
          <IconTile icon={look.icon} color={look.color} size={56} />
          <View className="flex-1 gap-1">
            <Text className="text-2xl font-extrabold">{box.name}</Text>
            <View className="flex-row gap-1.5">
              <Badge label={box.platform} color={look.color} />
              {box.difficulty && (
                <Badge label={box.difficulty} color={LEVEL_COLOR[box.difficulty]} />
              )}
              {box.tj && <Badge label="TJnull list" color="#10B981" />}
              {w && <Badge label="📖 Write-up" color="#38BDF8" />}
            </View>
          </View>
        </View>

        <Panel>
          <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Status
          </Text>
          <View className="flex-row flex-wrap gap-2">
            {(Object.keys(STATUS) as Status[]).map((s) => (
              <Chip
                key={s}
                label={`${STATUS[s].emoji} ${STATUS[s].label}`}
                active={box.status === s}
                onPress={() => setStatus(s)}
              />
            ))}
          </View>
          <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Flags
          </Text>
          <View className="flex-row gap-2">
            <Chip
              label={`${box.user ? '✓' : '○'}  User`}
              active={box.user}
              onPress={() => flag('user')}
            />
            <Chip
              label={`${box.root ? '✓' : '○'}  Root / Admin`}
              active={box.root}
              onPress={() => flag('root')}
            />
          </View>
          <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Difficulty
          </Text>
          <View className="flex-row gap-2">
            {LEVELS.map((l) => (
              <Chip
                key={l}
                label={l}
                active={box.difficulty === l}
                onPress={() =>
                  patch((b) => ({ ...b, difficulty: b.difficulty === l ? undefined : l }))
                }
              />
            ))}
          </View>
          <Input
            placeholder="Target IP, e.g. 10.10.11.25"
            value={box.ip ?? ''}
            onChangeText={(ip) => patch((b) => ({ ...b, ip }))}
            autoCapitalize="none"
            keyboardType="numbers-and-punctuation"
          />
        </Panel>

        {w && (
          <View className="gap-3">
            <SectionTitle
              right={
                w.date ? (
                  <Text className="text-xs text-muted-foreground">
                    {new Date(`${w.date}T12:00:00`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}
                  </Text>
                ) : undefined
              }>
              📖 My walkthrough
            </SectionTitle>
            <Panel>
              <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                🧭 Attack path
              </Text>
              <Text className="text-sm leading-6">{w.path.replace(/\*\*/g, '')}</Text>
              {!!w.lesson && (
                <>
                  <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                    💡 Lesson
                  </Text>
                  <Text className="text-sm leading-6">{w.lesson.replace(/\*\*|`/g, '')}</Text>
                </>
              )}
              <View className="flex-row gap-2">
                <Button className="flex-1" onPress={() => setOpen((o) => !o)}>
                  <Text>{open ? 'Hide walkthrough' : 'Open full walkthrough'}</Text>
                </Button>
                {open && (
                  <Button variant="outline" onPress={() => setShots((v) => !v)}>
                    <Text>{shots ? '🖼️ Hide images' : '🖼️ Images'}</Text>
                  </Button>
                )}
              </View>
            </Panel>
            {open && (
              <Panel>
                <Markdown source={w.body} images={shots} />
              </Panel>
            )}
          </View>
        )}

        {NOTES.map((n) => (
          <View key={n.key} className="gap-3">
            <SectionTitle>{n.title}</SectionTitle>
            <Textarea
              placeholder={n.hint}
              value={box.notes[n.key] ?? ''}
              onChangeText={(v) => patch((b) => ({ ...b, notes: { ...b.notes, [n.key]: v } }))}
              autoCapitalize="none"
              className="min-h-28 rounded-2xl bg-card font-mono text-sm"
            />
          </View>
        ))}

        <Button
          variant="ghost"
          onPress={() =>
            Alert.alert('Delete this machine?', box.name, [
              { text: 'Cancel', style: 'cancel' },
              {
                text: 'Delete',
                style: 'destructive',
                onPress: () => {
                  router.back();
                  setBoxes((prev) => prev.filter((b) => b.id !== id));
                },
              },
            ])
          }>
          <Text className="text-destructive">Delete machine</Text>
        </Button>
      </Screen>
    </>
  );
}
