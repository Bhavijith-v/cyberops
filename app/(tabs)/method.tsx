import { Bar, Grid, Hero, HeroBar, Panel, Screen } from '@/components/kit';
import { Checkbox } from '@/components/ui/checkbox';
import { Text } from '@/components/ui/text';
import { METHOD } from '@/lib/data';
import { usePersistentState } from '@/lib/storage';
import { cn } from '@/lib/utils';
import { Pressable, View } from 'react-native';

export default function Method() {
  const [done, setDone] = usePersistentState<Record<string, boolean>>('method', {});
  const toggle = (k: string) => setDone((prev) => ({ ...prev, [k]: !prev[k] }));
  const total = METHOD.reduce((n, p) => n + p.steps.length, 0);
  const n = Object.values(done).filter(Boolean).length;
  return (
    <Screen>
      <Hero
        eyebrow="Exam methodology"
        title={`${Math.round((n / total) * 100)}%`}
        subtitle="Follow the same order on every machine. Tick a step once you do it without thinking.">
        <HeroBar pct={(n / total) * 100} />
      </Hero>
      <Grid>
        {METHOD.map((p, idx) => {
          const c = p.steps.filter((s) => done[`${p.phase}|${s}`]).length;
          return (
            <Panel key={p.phase}>
              <View className="flex-row items-center gap-3">
                <View className="size-9 items-center justify-center rounded-xl bg-accent">
                  <Text className="font-bold text-accent-foreground">{idx + 1}</Text>
                </View>
                <Text className="flex-1 text-base font-bold">
                  {p.emoji} {p.phase}
                </Text>
                <Text className="text-xs font-semibold text-muted-foreground">
                  {c}/{p.steps.length}
                </Text>
              </View>
              <Bar pct={(c / p.steps.length) * 100} />
              {p.steps.map((s) => {
                const k = `${p.phase}|${s}`;
                return (
                  <Pressable
                    key={k}
                    onPress={() => toggle(k)}
                    className="flex-row items-center gap-3 py-1.5">
                    <Checkbox checked={!!done[k]} onCheckedChange={() => toggle(k)} />
                    <Text
                      className={cn(
                        'flex-1 text-[15px]',
                        done[k] && 'text-muted-foreground line-through'
                      )}>
                      {s}
                    </Text>
                  </Pressable>
                );
              })}
            </Panel>
          );
        })}
      </Grid>
    </Screen>
  );
}
