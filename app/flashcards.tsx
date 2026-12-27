import { Badge, Chip, Panel } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { usePersistentState } from '@/lib/storage';
import { cardOf, DAY } from '@/lib/study';
import { WRITEUPS } from '@/lib/writeups';
import * as React from 'react';
import { View } from 'react-native';

type Card = { level: number; due: number };
const GAPS = [0, 1, 3, 7, 16, 35]; // days per level

export default function Flashcards() {
  const [deck, setDeck] = usePersistentState<Record<string, Card>>('cards', {});
  const [os, setOs] = React.useState<'All' | 'Linux' | 'Windows'>('All');
  const [flip, setFlip] = React.useState(false);
  const [skip, setSkip] = React.useState<string[]>([]);
  const now = Date.now();
  const pool = WRITEUPS.filter((w) => os === 'All' || w.os === os);
  const due = pool.filter((w) => (deck[w.key]?.due ?? 0) <= now && !skip.includes(w.key));
  const w = due[0];
  const learned = pool.filter((x) => (deck[x.key]?.level ?? 0) >= 3).length;

  const grade = (ok: boolean) => {
    if (!w) return;
    const lvl = ok ? Math.min(GAPS.length - 1, (deck[w.key]?.level ?? 0) + 1) : 0;
    setDeck((d) => ({ ...d, [w.key]: { level: lvl, due: ok ? Date.now() + GAPS[lvl] * DAY : Date.now() } }));
    if (!ok) setSkip((s) => [...s, w.key]); // see it again after the others
    setFlip(false);
  };

  const c = w && cardOf(w);
  return (
    <Page title="Lesson flashcards">
      <View className="flex-row flex-wrap items-center gap-2">
        {(['All', 'Linux', 'Windows'] as const).map((o) => (
          <Chip key={o} label={o} active={os === o} onPress={() => { setOs(o); setSkip([]); setFlip(false); }} />
        ))}
        <Badge label={`${due.length} due`} />
        <Badge label={`${learned}/${pool.length} learned`} color="#10B981" />
      </View>
      {!w || !c ? (
        <Panel>
          <Text className="text-lg font-bold">🎉 All caught up</Text>
          <Text className="text-sm text-muted-foreground">Cards come back after 1, 3, 7, 16 and 35 days.</Text>
          {skip.length > 0 && (
            <Button onPress={() => setSkip([])}>
              <Text>Retry the {skip.length} you missed</Text>
            </Button>
          )}
        </Panel>
      ) : (
        <Panel className="min-h-80 justify-between">
          <View className="gap-3">
            <Text className="text-xs font-semibold uppercase tracking-wider text-primary">
              {w.name} · {w.platform} · {w.os}
            </Text>
            <Text className="text-lg font-bold leading-7">{c.front} → ?</Text>
            <Text className="text-xs text-muted-foreground">Say the next steps out loud before you flip.</Text>
            {flip && (
              <View className="gap-3 border-t border-border pt-3">
                <Text className="text-base leading-7 text-primary">→ {c.back}</Text>
                {!!c.lesson && <Text className="text-sm leading-6 text-muted-foreground">💡 {c.lesson}</Text>}
              </View>
            )}
          </View>
          {flip ? (
            <View className="flex-row gap-2">
              <Button variant="outline" className="flex-1" onPress={() => grade(false)}>
                <Text>✗ Missed it</Text>
              </Button>
              <Button className="flex-1" onPress={() => grade(true)}>
                <Text>✓ Got it</Text>
              </Button>
            </View>
          ) : (
            <Button onPress={() => setFlip(true)}>
              <Text>Flip card</Text>
            </Button>
          )}
        </Panel>
      )}
    </Page>
  );
}
