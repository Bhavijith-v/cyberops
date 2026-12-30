import { PipelineDiagram, RingLegend, StatusRing, VerdictBar } from '@/components/ai-visuals';
import { Badge, Chip, Grid, Hero, Panel, Screen, SectionTitle } from '@/components/kit';
import { Text } from '@/components/ui/text';
import { CHAPTERS, LEVEL_COLOR, LEVEL_NAME, type Level, type Req, VERDICT } from '@/lib/ai-checklist';
import { useAiState } from '@/lib/ai-state';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const LEVELS: (Level | 0)[] = [0, 1, 2, 3];

/** AI Pentest: AI security verification checklist, chapter by chapter. */
export default function AiPentest() {
  const { verdict } = useAiState();
  const [lvl, setLvl] = React.useState<Level | 0>(0);
  const [open, setOpen] = React.useState<Record<string, boolean>>({});

  const keep = (r: Req) => !lvl || r.lvl === lvl;
  const count = (reqs: Req[]) => {
    const v = reqs.map((r) => verdict(r.id));
    const pass = v.filter((x) => x === 'pass').length;
    const fail = v.filter((x) => x === 'fail').length;
    const na = v.filter((x) => x === 'na').length;
    return { pass, fail, na, open: reqs.length - pass - fail - na, total: reqs.length };
  };
  const shown = CHAPTERS.flatMap((c) => c.sections.flatMap((s) => s.reqs.filter(keep)));
  const t = count(shown);

  return (
    <Screen>
      <Hero
        eyebrow="AI security assessment"
        title="AI Pentest"
        subtitle="Verify each control against the target AI system. Open a control for its explanation, threat model, test procedure and commands.">
        <View className="mt-1 flex-row items-center gap-6">
          <StatusRing {...t} />
          <RingLegend {...t} />
        </View>
      </Hero>

      <View className="gap-2">
        <View className="flex-row flex-wrap gap-2">
          {LEVELS.map((l) => (
            <Chip key={l} label={l ? `Level ${l}` : 'All levels'} active={lvl === l} onPress={() => setLvl(l)} />
          ))}
        </View>
        <Text className="px-1 text-xs leading-4 text-muted-foreground">
          {lvl ? LEVEL_NAME[lvl] : 'L1 baseline · L2 standard · L3 advanced. Higher levels include the lower ones.'}
        </Text>
      </View>

      {CHAPTERS.map((ch) => (
        <View key={ch.id} className="gap-4">
          <SectionTitle>
            {ch.emoji} {ch.id} · {ch.title}
          </SectionTitle>

          <Panel>
            <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Chapter overview</Text>
            <Text className="text-[14.5px] leading-[21px]">{ch.summary}</Text>
            <View className="mt-1 rounded-2xl bg-background p-3">
              <PipelineDiagram stages={ch.pipeline} />
            </View>
          </Panel>

          <Text className="px-1 text-[15px] font-bold">Key risks</Text>
          <Grid>
            {ch.risks.map((r) => (
              <View key={r.title} className="flex-1 flex-row gap-3 rounded-2xl border border-border bg-card p-3.5">
                <View className="size-10 items-center justify-center rounded-xl bg-red-500/15">
                  <Text className="text-lg">{r.emoji}</Text>
                </View>
                <View className="flex-1 gap-0.5">
                  <Text className="text-[14px] font-bold">{r.title}</Text>
                  <Text className="text-[13px] leading-[18px] text-muted-foreground">{r.text}</Text>
                </View>
              </View>
            ))}
          </Grid>

          <Text className="px-1 text-[15px] font-bold">Controls</Text>
          <Grid>
            {ch.sections.map((s) => {
              const reqs = s.reqs.filter(keep);
              if (!reqs.length) return null;
              const c = count(reqs);
              return (
                <Panel key={s.id}>
                  <View className="flex-row items-center gap-3">
                    <View className="rounded-xl bg-accent px-2.5 py-1.5">
                      <Text className="text-xs font-bold text-accent-foreground">{s.id}</Text>
                    </View>
                    <Text className="flex-1 text-base font-bold">{s.title}</Text>
                    <Text className="text-xs font-semibold text-muted-foreground">
                      {c.total - c.open}/{c.total}
                    </Text>
                  </View>
                  <Text className="text-[13px] leading-[18px] text-muted-foreground">{s.summary}</Text>
                  <VerdictBar {...c} />
                  <View className="gap-1">
                    {reqs.map((r) => {
                      const v = verdict(r.id);
                      return (
                        <Pressable
                          key={r.id}
                          onPress={() => router.push({ pathname: '/ai/[id]', params: { id: r.id } })}
                          className="flex-row items-center gap-3 rounded-xl py-2.5 active:opacity-70">
                          <View
                            className="size-8 items-center justify-center rounded-lg"
                            style={{ backgroundColor: v ? VERDICT[v].color + '26' : 'rgba(148,163,184,0.12)' }}>
                            <Text className="text-sm">{v ? VERDICT[v].emoji : '○'}</Text>
                          </View>
                          <View className="flex-1 gap-1">
                            <View className="flex-row items-center gap-2">
                              <Text className="text-xs font-semibold text-muted-foreground">{r.id}</Text>
                              <Badge label={`L${r.lvl}`} color={LEVEL_COLOR[r.lvl]} />
                            </View>
                            <Text className="text-[14.5px] leading-5">{r.text}</Text>
                          </View>
                          <Text className="text-lg text-muted-foreground">›</Text>
                        </Pressable>
                      );
                    })}
                  </View>
                </Panel>
              );
            })}
          </Grid>

          <Text className="px-1 text-[15px] font-bold">🧠 Knowledge check</Text>
          <Grid>
            {ch.quiz.map((q, i) => {
              const k = `${ch.id}-${i}`;
              return (
                <Pressable
                  key={k}
                  onPress={() => setOpen((p) => ({ ...p, [k]: !p[k] }))}
                  className="flex-1 gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-80">
                  <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">
                    Question {i + 1}
                  </Text>
                  <Text className="text-[14.5px] font-semibold leading-5">{q.q}</Text>
                  {open[k] ? (
                    <View className="rounded-xl bg-accent p-3">
                      <Text className="text-[13.5px] leading-5 text-accent-foreground">{q.a}</Text>
                    </View>
                  ) : (
                    <Text className="text-xs text-muted-foreground">Tap to reveal the answer</Text>
                  )}
                </Pressable>
              );
            })}
          </Grid>
        </View>
      ))}

      <Text className="px-2 text-center text-xs leading-4 text-muted-foreground">
        Test only systems you are authorised to assess.
      </Text>
    </Screen>
  );
}
