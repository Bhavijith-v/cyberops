import { RingLegend, StatusRing } from '@/components/ai-visuals';
import { Hero, Screen, SectionTitle } from '@/components/kit';
import { Text } from '@/components/ui/text';
import { CHAPTERS, type Req, VERDICT } from '@/lib/ai-checklist';
import { useAiState, useEngagements } from '@/lib/ai-state';
import { AiFilterBar, EMPTY_FILTER, filterActive, matchReq, ReqTile } from '@/components/ai-filter-bar';
import { ALL_REQS } from '@/lib/ai-checklist';
import { LEVELS } from '@/lib/ai-ctf';
import { PAYLOAD_COUNT } from '@/lib/ai-payloads';
import { ChapterArt } from '@/components/ai-art';
import { dueCount, type SrsState, today } from '@/lib/ai-srs';
import { INTERVIEW_COUNT } from '@/lib/ai-interview';
import { usePersistentState } from '@/lib/storage';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, useWindowDimensions, View } from 'react-native';

/** AI Pentest: one tile per chapter; tap a tile to open it. */
export default function AiPentest() {
  const { verdict } = useAiState();
  const eng = useEngagements();
  const [flt, setFlt] = React.useState({ ...EMPTY_FILTER });
  const filtering = filterActive(flt);
  const hits = React.useMemo(() => (filtering ? ALL_REQS.filter((r) => matchReq(r, flt, verdict)) : []), [flt, filtering, verdict]);
  const { width } = useWindowDimensions();
  const [srs] = usePersistentState<SrsState>('ai.srs', {});
  const [srsNew] = usePersistentState<Record<string, number>>('ai.srs.new', {});
  const [flags] = usePersistentState<Record<string, string>>('ai.target.found', {});
  const [daily] = usePersistentState<Record<string, { test?: boolean; quiz?: boolean; ctf?: boolean }>>('ai.daily.log', {});
  const due = dueCount(srs, srsNew[today()] ?? 0);
  const dToday = daily[today()];
  const dDone = [dToday?.test, dToday?.quiz, dToday?.ctf].filter(Boolean).length;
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

  const tiles = (list: typeof CHAPTERS) => (
    <View className="flex-row flex-wrap" style={{ gap: 12 }}>
        {list.map((ch) => {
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
              <ChapterArt ch={ch} height={64} />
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
  );
  const std = CHAPTERS.filter((c) => c.id.startsWith('C'));
  const extra = CHAPTERS.filter((c) => c.id.startsWith('X'));
  const TOOLS = [
    { emoji: '📅', title: 'Daily challenge', sub: `${dDone}/3 done today`, to: '/ai/daily' as const, color: '#EF4444' },
    { emoji: '🛍️', title: 'Practice target', sub: `ShopBot · ${Object.keys(flags).length}/10 flags`, to: '/ai/target' as const, color: '#DC2626' },
    { emoji: '🃏', title: 'Flashcards', sub: due ? `${due} cards due` : 'All caught up ✅', to: '/ai/review' as const, color: '#14B8A6' },
    { emoji: '🎤', title: 'Interview Q&A', sub: `${INTERVIEW_COUNT} model answers`, to: '/ai/interview' as const, color: '#A855F7' },
    { emoji: '📄', title: 'Cheat sheets', sub: 'One page per chapter', to: '/ai/cheat/C1' as const, color: '#64748B' },
    { emoji: '🎯', title: 'Engagement', sub: eng.current.name, to: '/ai/engagements' as const, color: '#EC4899' },
    { emoji: '📊', title: 'Dashboard', sub: `${t.total - t.open}/${t.total} checked`, to: '/ai/stats' as const, color: '#0EA5E9' },
    { emoji: '📝', title: 'Report builder', sub: `${t.fail} findings → PDF`, to: '/ai/report' as const, color: '#6366F1' },
    { emoji: '🏆', title: 'Practice CTF', sub: `Beat ${LEVELS.length} AI defences`, to: '/ai/ctf' as const, color: '#F59E0B' },
    { emoji: '🗂️', title: 'Payloads', sub: `${PAYLOAD_COUNT} ready to copy`, to: '/ai/payloads' as const, color: '#8B5CF6' },
    { emoji: '📦', title: 'Automation pack', sub: 'All tests → CI folder', to: '/ai/pack' as const, color: '#10B981' },
    { emoji: '⚖️', title: 'Compliance map', sub: 'OWASP · ATLAS · NIST · EU', to: '/ai/compliance' as const, color: '#F97316' },
  ];

  return (
    <Screen>
      <AiFilterBar f={flt} set={setFlt} count={hits.length} />
      {filtering ? (
        <View className="gap-2">
          <SectionTitle>🔎 Results · {hits.length}</SectionTitle>
          {hits.length ? (
            <View className="flex-row flex-wrap" style={{ gap: 8 }}>
              {hits.slice(0, 150).map((r) => (
                <ReqTile key={r.id} r={r} v={verdict(r.id)} />
              ))}
            </View>
          ) : (
            <Text className="px-1 text-[13px] text-muted-foreground">No test cases match these filters.</Text>
          )}
          {hits.length > 150 ? <Text className="text-center text-xs text-muted-foreground">Showing first 150 — narrow the filters to see more.</Text> : null}
        </View>
      ) : (
        <>
      <Hero
        eyebrow="AI security assessment"
        title="AI Pentest"
        subtitle="Pick a chapter. Each one has an overview, key risks, controls with test steps, and a quiz.">
        <View className="mt-1 flex-row items-center gap-6">
          <StatusRing {...t} />
          <RingLegend {...t} />
        </View>
      </Hero>

      <SectionTitle>🧰 Tools</SectionTitle>
      <View className="flex-row flex-wrap" style={{ gap: 10 }}>
        {TOOLS.map((x) => (
          <Pressable
            key={x.to}
            onPress={() => router.push(x.to)}
            style={{ width: `${(100 - (cols - 1) * 3) / cols}%` as any, borderColor: x.color + '66', backgroundColor: x.color + '14' }}
            className="gap-1 rounded-2xl border p-3.5 active:opacity-70">
            <Text className="text-2xl">{x.emoji}</Text>
            <Text className="text-[14px] font-bold">{x.title}</Text>
            <Text className="text-[11.5px] text-muted-foreground" numberOfLines={1}>
              {x.sub}
            </Text>
          </Pressable>
        ))}
      </View>

      <SectionTitle>📘 Standard · C1–C12</SectionTitle>
      {tiles(std)}

      <SectionTitle>🧪 Extra labs · X1–X13</SectionTitle>
      <Text className="-mt-2 px-1 text-xs leading-4 text-muted-foreground">
        Extra attack labs beyond the standard: agents, supply chain, model theft, privacy, multimodal, cost, jailbreaks, tools, RAG, connectors, voice, coding assistants and fairness.
      </Text>
      {tiles(extra)}

      <Text className="px-2 text-center text-xs leading-4 text-muted-foreground">
        Test only systems you are authorised to assess.
      </Text>
        </>
      )}
    </Screen>
  );
}
