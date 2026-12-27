import { Badge, Chip, Grid, Panel, Row, Screen, SectionTitle } from '@/components/kit';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { type Box } from '@/lib/data';
import { OS_LOOK } from '@/lib/look';
import { usePersistentState } from '@/lib/storage';
import { DAY, redoQueue, tagsOf, TECHNIQUES } from '@/lib/study';
import { router } from 'expo-router';
import { LayersIcon, SearchIcon, TimerIcon } from 'lucide-react-native';
import * as React from 'react';
import { View } from 'react-native';

export default function Study() {
  const [boxes, setBoxes] = usePersistentState<Box[]>('boxes', []);
  const [tag, setTag] = React.useState<string | null>(null);
  const open = (b: Box) => router.push({ pathname: '/box/[id]', params: { id: b.id } });
  const owned = boxes.filter((b) => b.status === 'owned');

  // owned per week, last 8 weeks
  const weekStart = (t: number) => {
    const d = new Date(t);
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - ((d.getDay() + 6) % 7));
    return d.getTime();
  };
  const thisWeek = weekStart(Date.now());
  const weeks = Array.from({ length: 8 }, (_, i) => thisWeek - (7 - i) * 7 * DAY);
  const perWeek = weeks.map((w) => owned.filter((b) => b.ownedAt && weekStart(b.ownedAt) === w).length);
  const peak = Math.max(1, ...perWeek);
  const split = (['Linux', 'Windows', 'AD'] as const).map((os) => ({ os, n: owned.filter((b) => b.os === os).length }));

  const tagged = React.useMemo(() => owned.map((b) => ({ b, tags: tagsOf(b) })), [owned]);
  const counts = TECHNIQUES.map((t) => ({ tag: t.tag, n: tagged.filter((x) => x.tags.includes(t.tag)).length })).sort((a, b) => b.n - a.n);
  const weak = counts.filter((c) => c.n <= 2);
  const { due, soon } = redoQueue(boxes);

  return (
    <Screen>
      <Grid cols={3}>
        <Row icon={LayersIcon} color="#10B981" title="Lesson flashcards" subtitle="Recall each attack path" onPress={() => router.push('/flashcards')} chevron />
        <Row icon={TimerIcon} color="#EF4444" title="Exam mock" subtitle="23h45m · 3 machines + AD set" onPress={() => router.push('/exam')} chevron />
        <Row icon={SearchIcon} color="#3B82F6" title="Search all notes" subtitle="e.g. SeImpersonate, GIF89a" onPress={() => router.push('/search')} chevron />
      </Grid>

      <SectionTitle right={<Text className="text-xs text-muted-foreground">{owned.length} owned</Text>}>📊 Progress</SectionTitle>
      <Panel>
        <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Machines owned per week</Text>
        <View className="h-32 flex-row items-end gap-2">
          {perWeek.map((n, i) => (
            <View key={i} className="h-full flex-1 items-center justify-end gap-1">
              <Text className="text-[10px] text-muted-foreground">{n || ''}</Text>
              <View className={`w-full rounded-md ${i === 7 ? 'bg-primary' : 'bg-primary/50'}`} style={{ height: `${Math.max(3, (n / peak) * 75)}%` }} />
              <Text className="text-[9px] text-muted-foreground">
                {new Date(weeks[i]).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}
              </Text>
            </View>
          ))}
        </View>
        <View className="h-3 flex-row overflow-hidden rounded-full bg-muted">
          {split.map((s) => (
            <View key={s.os} style={{ flex: s.n, backgroundColor: OS_LOOK[s.os].color }} />
          ))}
        </View>
        <View className="flex-row gap-4">
          {split.map((s) => (
            <Text key={s.os} className="text-xs" style={{ color: OS_LOOK[s.os].color }}>
              ● {s.os} {s.n}
            </Text>
          ))}
        </View>
        {split[2].n === 0 && <Text className="text-xs text-muted-foreground">⚠️ No AD sets yet. The exam has a 40-point AD set.</Text>}
      </Panel>

      <SectionTitle right={<Text className="text-xs text-muted-foreground">every 30 days</Text>}>🔁 Re-do queue</SectionTitle>
      <Panel>
        <Text className="text-xs leading-5 text-muted-foreground">
          Redo owned machines without looking at your notes, like the exam. Each one comes back 30 days after you own or redo it.
        </Text>
        {due.length === 0 && <Text className="text-sm">✅ Nothing due right now.</Text>}
        {due.slice(0, 6).map(({ box }) => (
          <View key={box.id} className="flex-row items-center gap-2">
            <Text className="flex-1 font-semibold" onPress={() => open(box)}>
              {box.name} <Text className="text-xs text-muted-foreground">{box.platform}</Text>
            </Text>
            <Button size="sm" onPress={() => setBoxes((p) => p.map((x) => (x.id === box.id ? { ...x, redoneAt: Date.now() } : x)))}>
              <Text>Redone ✓</Text>
            </Button>
          </View>
        ))}
        {soon.length > 0 && (
          <Text className="text-xs text-muted-foreground">
            Next up: {soon.slice(0, 4).map((r) => `${r.box.name} (${r.dueIn}d)`).join(' · ')}
          </Text>
        )}
      </Panel>

      <SectionTitle right={<Text className="text-xs text-muted-foreground">from your notes</Text>}>🏷️ Techniques</SectionTitle>
      <Panel>
        <View className="flex-row flex-wrap gap-2">
          {counts.map((c) => (
            <Chip key={c.tag} label={`${c.tag} · ${c.n}`} active={tag === c.tag} onPress={() => setTag(tag === c.tag ? null : c.tag)} />
          ))}
        </View>
        {tag ? (
          <View className="gap-2">
            {tagged.filter((x) => x.tags.includes(tag)).map(({ b }) => (
              <Row key={b.id} icon={OS_LOOK[b.os].icon} color={OS_LOOK[b.os].color} title={b.name} subtitle={`${b.platform} · ${b.os}`} onPress={() => open(b)} chevron />
            ))}
          </View>
        ) : (
          weak.length > 0 && (
            <View className="flex-row flex-wrap items-center gap-1.5">
              <Text className="text-xs text-muted-foreground">Weak spots (≤2 machines):</Text>
              {weak.map((w) => (
                <Badge key={w.tag} label={w.tag} color="#F59E0B" />
              ))}
            </View>
          )
        )}
      </Panel>
    </Screen>
  );
}
