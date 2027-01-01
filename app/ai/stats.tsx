import { RingLegend, StatusRing } from '@/components/ai-visuals';
import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { AUTO_META, autoFor, type AutoLevel } from '@/lib/ai-auto';
import { ALL_REQS, CHAPTERS, VERDICT } from '@/lib/ai-checklist';
import { LEVELS, streak } from '@/lib/ai-ctf';
import { useAiState, useEngagements } from '@/lib/ai-state';
import { usePersistentState } from '@/lib/storage';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const dkey = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

/** Progress dashboard: pass/fail by chapter, automation coverage, CTF progress and streak. */
export default function Stats() {
  const { verdict } = useAiState();
  const { current } = useEngagements();
  const [solved] = usePersistentState<Record<number, string>>('ai.ctf.solved', {});
  const [days] = usePersistentState<string[]>('ai.ctf.days', []);

  const rows = CHAPTERS.map((c) => {
    const reqs = c.sections.flatMap((s) => s.reqs);
    const v = reqs.map((r) => verdict(r.id));
    const pass = v.filter((x) => x === 'pass').length;
    const fail = v.filter((x) => x === 'fail').length;
    const na = v.filter((x) => x === 'na').length;
    return { c, total: reqs.length, pass, fail, na, open: reqs.length - pass - fail - na };
  });
  const t = rows.reduce((a, r) => ({ pass: a.pass + r.pass, fail: a.fail + r.fail, na: a.na + r.na, open: a.open + r.open, total: a.total + r.total }), { pass: 0, fail: 0, na: 0, open: 0, total: 0 });
  const auto = React.useMemo(() => {
    const m: Record<AutoLevel, number> = { full: 0, partial: 0, manual: 0 };
    for (const r of ALL_REQS) m[autoFor(r).level]++;
    return m;
  }, []);
  const set = new Set(days);
  const cal = Array.from({ length: 28 }, (_, i) => {
    const d = new Date();
    d.setDate(d.getDate() - (27 - i));
    return { k: dkey(d), on: set.has(dkey(d)), day: d.getDate() };
  });
  const done = Object.keys(solved).length;

  return (
    <Page title="📊 Progress dashboard">
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">🎯 {current.name}</Text>
        <View className="flex-row items-center gap-6">
          <StatusRing {...t} />
          <RingLegend {...t} />
        </View>
      </Panel>

      <SectionTitle>Results by chapter</SectionTitle>
      <Panel>
        {rows.map((r) => (
          <Pressable key={r.c.id} onPress={() => router.push({ pathname: '/ai/chapter/[ch]', params: { ch: r.c.id } })} className="gap-1 py-1 active:opacity-70">
            <View className="flex-row items-center justify-between">
              <Text className="flex-1 text-[12.5px] font-semibold" numberOfLines={1}>
                {r.c.emoji} {r.c.id} · {r.c.title}
              </Text>
              <Text className="text-[11px] text-muted-foreground">
                {r.total - r.open}/{r.total}
              </Text>
            </View>
            <View className="h-2.5 flex-row overflow-hidden rounded-full bg-muted">
              <View style={{ flex: r.pass, backgroundColor: VERDICT.pass.color }} />
              <View style={{ flex: r.fail, backgroundColor: VERDICT.fail.color }} />
              <View style={{ flex: r.na, backgroundColor: VERDICT.na.color }} />
              <View style={{ flex: r.open }} />
            </View>
          </Pressable>
        ))}
        <View className="mt-1 flex-row flex-wrap gap-3">
          {(['pass', 'fail', 'na'] as const).map((k) => (
            <View key={k} className="flex-row items-center gap-1.5">
              <View style={{ width: 10, height: 10, borderRadius: 3, backgroundColor: VERDICT[k].color }} />
              <Text className="text-[11px] text-muted-foreground">{VERDICT[k].label}</Text>
            </View>
          ))}
        </View>
      </Panel>

      <SectionTitle>🤖 Automation coverage</SectionTitle>
      <Panel>
        {(Object.keys(auto) as AutoLevel[]).map((k) => (
          <View key={k} className="gap-1 py-1">
            <View className="flex-row justify-between">
              <Text className="text-[13px] font-semibold">
                {AUTO_META[k].emoji} {AUTO_META[k].label}
              </Text>
              <Text className="text-[12px] text-muted-foreground">
                {auto[k]} · {Math.round((auto[k] / ALL_REQS.length) * 100)}%
              </Text>
            </View>
            <View className="h-2.5 overflow-hidden rounded-full bg-muted">
              <View style={{ width: `${(auto[k] / ALL_REQS.length) * 100}%`, height: '100%', backgroundColor: AUTO_META[k].color }} />
            </View>
          </View>
        ))}
      </Panel>

      <SectionTitle>🏆 Practice CTF</SectionTitle>
      <Panel>
        <View className="flex-row gap-3">
          {[
            ['🏁', `${done}/${LEVELS.length}`, 'levels'],
            ['🔥', String(streak(days)), 'day streak'],
            ['📅', String(days.length), 'active days'],
          ].map(([e, n, l]) => (
            <View key={l} className="flex-1 items-center rounded-xl bg-background p-2">
              <Text className="text-lg font-bold">
                {e} {n}
              </Text>
              <Text className="text-[11px] text-muted-foreground">{l}</Text>
            </View>
          ))}
        </View>
        <View className="flex-row" style={{ gap: 4 }}>
          {LEVELS.map((l) => (
            <View key={l.n} className="h-2 flex-1 rounded-full" style={{ backgroundColor: solved[l.n] ? '#F59E0B' : 'rgba(148,163,184,0.25)' }} />
          ))}
        </View>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-muted-foreground">Last 4 weeks</Text>
        <View className="flex-row flex-wrap" style={{ gap: 4 }}>
          {cal.map((d) => (
            <View key={d.k} style={{ width: '12.6%', aspectRatio: 1, borderRadius: 6, backgroundColor: d.on ? '#10B981' : 'rgba(148,163,184,0.15)' }} className="items-center justify-center">
              <Text className="text-[10px]" style={{ color: d.on ? '#fff' : undefined }}>
                {d.day}
              </Text>
            </View>
          ))}
        </View>
      </Panel>
    </Page>
  );
}
