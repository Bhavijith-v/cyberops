import { Badge, Bar, Chip, Grid, Hero, HeroBar, Panel, Screen } from '@/components/kit';
import { Checkbox } from '@/components/ui/checkbox';
import { Text } from '@/components/ui/text';
import { CHAPTERS, LEVEL_COLOR, type Level } from '@/lib/ai-checklist';
import { usePersistentState } from '@/lib/storage';
import { cn } from '@/lib/utils';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const LEVELS: (Level | 0)[] = [0, 1, 2, 3];

/** AI Pentest: AI security checklist, chapter by chapter. */
export default function AiPentest() {
  const [done, setDone] = usePersistentState<Record<string, boolean>>('ai.checks', {});
  const [lvl, setLvl] = React.useState<Level | 0>(0);
  const toggle = (k: string) => setDone((prev) => ({ ...prev, [k]: !prev[k] }));

  const all = CHAPTERS.flatMap((c) => c.sections.flatMap((s) => s.reqs));
  const shown = all.filter((r) => !lvl || r.lvl === lvl);
  const n = shown.filter((r) => done[r.id]).length;
  const pct = shown.length ? (n / shown.length) * 100 : 0;

  return (
    <Screen>
      <Hero
        eyebrow="AI Pentest · checklist"
        title={`${Math.round(pct)}%`}
        subtitle={`${n} of ${shown.length} checks verified. Tick a check once you've tested it on the target AI system.`}>
        <HeroBar pct={pct} />
      </Hero>

      <View className="flex-row flex-wrap gap-2">
        {LEVELS.map((l) => (
          <Chip key={l} label={l ? `L${l}` : 'All levels'} active={lvl === l} onPress={() => setLvl(l)} />
        ))}
      </View>

      {CHAPTERS.map((ch) => (
        <View key={ch.id} className="gap-3">
          <Text className="px-1 text-[17px] font-bold tracking-tight">
            {ch.emoji} {ch.id}: {ch.title}
          </Text>
          <Grid>
            {ch.sections.map((s) => {
              const reqs = s.reqs.filter((r) => !lvl || r.lvl === lvl);
              if (!reqs.length) return null;
              const c = reqs.filter((r) => done[r.id]).length;
              return (
                <Panel key={s.id}>
                  <View className="flex-row items-center gap-3">
                    <View className="rounded-xl bg-accent px-2.5 py-1.5">
                      <Text className="text-xs font-bold text-accent-foreground">{s.id}</Text>
                    </View>
                    <Text className="flex-1 text-base font-bold">{s.title}</Text>
                    <Text className="text-xs font-semibold text-muted-foreground">
                      {c}/{reqs.length}
                    </Text>
                  </View>
                  <Bar pct={(c / reqs.length) * 100} />
                  {reqs.map((r) => (
                    <Pressable
                      key={r.id}
                      onPress={() => toggle(r.id)}
                      className="flex-row items-start gap-3 py-1.5">
                      <View className="pt-0.5">
                        <Checkbox checked={!!done[r.id]} onCheckedChange={() => toggle(r.id)} />
                      </View>
                      <View className="flex-1 gap-1">
                        <View className="flex-row items-center gap-2">
                          <Text className="text-xs font-semibold text-muted-foreground">{r.id}</Text>
                          <Badge label={`L${r.lvl}`} color={LEVEL_COLOR[r.lvl]} />
                        </View>
                        <Text
                          className={cn(
                            'text-[15px] leading-5',
                            done[r.id] && 'text-muted-foreground line-through'
                          )}>
                          {r.text}
                        </Text>
                      </View>
                    </Pressable>
                  ))}
                </Panel>
              );
            })}
          </Grid>
        </View>
      ))}
    </Screen>
  );
}
