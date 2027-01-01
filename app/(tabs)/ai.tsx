import { RingLegend, StatusRing } from '@/components/ai-visuals';
import { Hero, Screen, SectionTitle } from '@/components/kit';
import { Text } from '@/components/ui/text';
import { CHAPTERS, type Req, VERDICT } from '@/lib/ai-checklist';
import { useAiState } from '@/lib/ai-state';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, useWindowDimensions, View } from 'react-native';

/** AI Pentest: one tile per chapter; tap a tile to open it. */
export default function AiPentest() {
  const { verdict } = useAiState();
  const { width } = useWindowDimensions();
  const cols = width >= 1000 ? 4 : width >= 700 ? 3 : 2;

  const count = (reqs: Req[]) => {
    const v = reqs.map((r) => verdict(r.id));
    const pass = v.filter((x) => x === 'pass').length;
    const fail = v.filter((x) => x === 'fail').length;
    const na = v.filter((x) => x === 'na').length;
    return { pass, fail, na, open: reqs.length - pass - fail - na, total: reqs.length };
  };
  const all = CHAPTERS.flatMap((c) => c.sections.flatMap((s) => s.reqs));
  const t = count(all);

  return (
    <Screen>
      <Hero
        eyebrow="AI security assessment"
        title="AI Pentest"
        subtitle="Pick a chapter. Each one has an overview, key risks, controls with test steps, and a quiz.">
        <View className="mt-1 flex-row items-center gap-6">
          <StatusRing {...t} />
          <RingLegend {...t} />
        </View>
      </Hero>

      <SectionTitle>📚 Chapters</SectionTitle>
      <View className="flex-row flex-wrap" style={{ gap: 12 }}>
        {CHAPTERS.map((ch) => {
          const reqs = ch.sections.flatMap((s) => s.reqs);
          const c = count(reqs);
          const done = c.total - c.open;
          const pct = c.total ? Math.round((done / c.total) * 100) : 0;
          return (
            <Pressable
              key={ch.id}
              onPress={() => router.push({ pathname: '/ai/chapter/[ch]', params: { ch: ch.id } })}
              style={{ width: `${(100 - (cols - 1) * 3) / cols}%` as any }}
              className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-70">
              <View className="flex-row items-center justify-between">
                <View className="size-11 items-center justify-center rounded-xl bg-primary/15">
                  <Text className="text-2xl">{ch.emoji}</Text>
                </View>
                <Text className="text-xs font-bold text-primary">{ch.id}</Text>
              </View>
              <Text className="text-[14.5px] font-bold leading-5" numberOfLines={2}>
                {ch.title}
              </Text>
              <Text className="text-[11.5px] text-muted-foreground">
                {ch.sections.length} sections · {c.total} controls
              </Text>
              <View className="h-1.5 flex-row overflow-hidden rounded-full bg-muted">
                <View style={{ flex: c.pass, backgroundColor: VERDICT.pass.color }} />
                <View style={{ flex: c.fail, backgroundColor: VERDICT.fail.color }} />
                <View style={{ flex: c.na, backgroundColor: VERDICT.na.color }} />
                <View style={{ flex: c.open }} />
              </View>
              <Text className="text-[11px] font-semibold text-muted-foreground">
                {done}/{c.total} checked · {pct}%
              </Text>
            </Pressable>
          );
        })}
      </View>

      <Text className="px-2 text-center text-xs leading-4 text-muted-foreground">
        Test only systems you are authorised to assess.
      </Text>
    </Screen>
  );
}
