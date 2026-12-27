import { ClockCard } from '@/components/clock-card';
import {
  Grid,
  Bar,
  Badge,
  Empty,
  Hero,
  HeroBar,
  IconTile,
  Row,
  Screen,
  SectionTitle,
  Stat,
} from '@/components/kit';
import { Text } from '@/components/ui/text';
import { type Box, METHOD } from '@/lib/data';
import { LEVEL_COLOR, OS_LOOK } from '@/lib/look';
import { usePersistentState } from '@/lib/storage';
import { TJNULL_TOTAL } from '@/lib/tjnull';
import { WRITEUPS, writeupFor } from '@/lib/writeups';
import * as React from 'react';
import { router } from 'expo-router';
import { BookOpenCheckIcon, FlagIcon, SwordsIcon } from 'lucide-react-native';
import { Pressable, View } from 'react-native';

const EXAM_TARGET = 50; // machines to own before the exam

export default function Home() {
  const [boxes] = usePersistentState<Box[]>('boxes', []);
  const tj = boxes.filter((b) => b.tj);
  const tjOwned = tj.filter((b) => b.status === 'owned').length;
  const [method] = usePersistentState<Record<string, boolean>>('method', {});
  const owned = boxes.filter((b) => b.status === 'owned');
  const active = boxes.filter((b) => b.status === 'active');
  const monthStart = new Date(new Date().getFullYear(), new Date().getMonth(), 1).getTime();
  const thisMonth = owned.filter((b) => (b.ownedAt ?? 0) >= monthStart).length;
  const totalSteps = METHOD.reduce((n, p) => n + p.steps.length, 0);
  const doneSteps = Object.values(method).filter(Boolean).length;
  const byOs = (os: Box['os']) => owned.filter((b) => b.os === os).length;
  const open = (b: Box) => router.push({ pathname: '/box/[id]', params: { id: b.id } });

  return (
    <Screen>
      <Grid>
        <ClockCard />
        <Hero
          eyebrow="Road to OSCP"
          title={
            <View className="flex-row items-baseline gap-2">
              <Text className="text-5xl font-extrabold text-white">{owned.length}</Text>
              <Text className="text-base font-medium text-white/80">
                / {EXAM_TARGET} machines owned
              </Text>
            </View>
          }
          subtitle={`${thisMonth} owned this month · ${Math.max(0, EXAM_TARGET - owned.length)} to go. Try harder.`}
          right={<FlagIcon color="#fff" size={20} />}>
          <HeroBar pct={(owned.length / EXAM_TARGET) * 100} />
        </Hero>
      </Grid>

      <View className="flex-row gap-3">
        {(['Linux', 'Windows', 'AD'] as const).map((os) => (
          <Stat
            key={os}
            icon={OS_LOOK[os].icon}
            color={OS_LOOK[os].color}
            value={byOs(os)}
            label={os === 'AD' ? 'Active Dir.' : os}
          />
        ))}
      </View>

      <SectionTitle
        right={<Text className="text-xs text-muted-foreground">{active.length} active</Text>}>
        In progress
      </SectionTitle>
      {active.length === 0 ? (
        <Empty
          icon={SwordsIcon}
          title="No machine in progress"
          hint="Open Labs, add a machine and start your recon."
        />
      ) : (
        active.map((b) => (
          <Row
            key={b.id}
            icon={OS_LOOK[b.os].icon}
            color={OS_LOOK[b.os].color}
            title={b.name}
            subtitle={`${b.platform} · ${b.user ? 'user ✓' : 'user –'} · ${b.root ? 'root ✓' : 'root –'}`}
            right={
              b.difficulty ? (
                <Badge label={b.difficulty} color={LEVEL_COLOR[b.difficulty]} />
              ) : undefined
            }
            onPress={() => open(b)}
            chevron
          />
        ))
      )}

      <SectionTitle>TJnull OSCP list</SectionTitle>
      <Pressable
        onPress={() => router.navigate('/labs')}
        className="gap-3 rounded-2xl border border-border bg-card p-4 active:opacity-80">
        <View className="flex-row items-center gap-3">
          <IconTile icon={FlagIcon} color="#10B981" />
          <View className="flex-1">
            <Text className="font-semibold">
              {tjOwned} of {tj.length || TJNULL_TOTAL} labs owned
            </Text>
            <Text className="text-xs text-muted-foreground">
              HTB · PG Practice · PG Play · VulnLab — Linux, Windows & AD
            </Text>
          </View>
          <Text className="text-lg text-muted-foreground">›</Text>
        </View>
        <Bar pct={(tjOwned / Math.max(1, tj.length)) * 100} />
      </Pressable>

      <LessonOfTheDay boxes={boxes} />

      <SectionTitle>Methodology</SectionTitle>
      <Pressable
        onPress={() => router.navigate('/method')}
        className="gap-3 rounded-2xl border border-border bg-card p-4 active:opacity-80">
        <View className="flex-row items-center gap-3">
          <IconTile icon={BookOpenCheckIcon} />
          <View className="flex-1">
            <Text className="font-semibold">
              {doneSteps} of {totalSteps} steps mastered
            </Text>
            <Text className="text-xs text-muted-foreground">
              Same order on every machine, until it is automatic
            </Text>
          </View>
          <Text className="text-lg text-muted-foreground">›</Text>
        </View>
        <Bar pct={(doneSteps / totalSteps) * 100} />
      </Pressable>

      <SectionTitle>Recently owned</SectionTitle>
      {owned.length === 0 && (
        <Text className="px-1 text-sm text-muted-foreground">
          Your first owned machine will show here. 🏴
        </Text>
      )}
      {owned
        .sort((a, b) => (b.ownedAt ?? 0) - (a.ownedAt ?? 0))
        .slice(0, 5)
        .map((b) => (
          <Row
            key={b.id}
            icon={FlagIcon}
            color="#10B981"
            title={b.name}
            subtitle={`${b.platform} · ${b.os}${b.difficulty ? ` · ${b.difficulty}` : ''}`}
            onPress={() => open(b)}
            chevron
          />
        ))}
    </Screen>
  );
}

/** One lesson from your own write-ups, a new one each day. */
function LessonOfTheDay({ boxes }: { boxes: Box[] }) {
  const withLesson = WRITEUPS.filter((w) => w.lesson);
  if (!withLesson.length) return null;
  const day = Math.floor(Date.now() / 86400000);
  const w = withLesson[day % withLesson.length];
  const box = boxes.find((b) => writeupFor(b)?.key === w.key);
  return (
    <>
      <SectionTitle>💡 Lesson of the day</SectionTitle>
      <Pressable
        disabled={!box}
        onPress={() => box && router.push({ pathname: '/box/[id]', params: { id: box.id } })}
        className="gap-2 rounded-2xl border border-border bg-card p-4 active:opacity-80">
        <Text className="text-xs font-semibold uppercase tracking-wider text-primary">
          {w.name} · {w.platform} · {w.os}
        </Text>
        <Text className="text-sm leading-6">{w.lesson.replace(/\*\*|`/g, '')}</Text>
        <Text className="text-xs text-muted-foreground">
          {WRITEUPS.length} walkthroughs saved · tap to open this one ›
        </Text>
      </Pressable>
    </>
  );
}
