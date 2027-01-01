import { ChapterArt } from '@/components/ai-art';
import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { TV, useTrackState } from '@/lib/track-state';
import { TRACKS } from '@/lib/tracks';
import { router, useLocalSearchParams } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

/** One chapter of a track: overview, key ideas, a tile per test case / lesson, quiz. */
export default function TrackChapter() {
  const { ch: id } = useLocalSearchParams<{ ch: string }>();
  const t = Object.values(TRACKS).find((x) => x.chapters.some((c) => c.id === id));
  const [open, setOpen] = React.useState<Record<number, boolean>>({});
  const { st } = useTrackState(t?.id ?? 'web');
  if (!t) return <Page title="Chapter"><Text>Not found.</Text></Page>;
  const i = t.chapters.findIndex((c) => c.id === id);
  const ch = t.chapters[i];
  const prev = t.chapters[i - 1];
  const next = t.chapters[i + 1];
  const learn = t.kind === 'learn';
  return (
    <Page title={`${ch.emoji} ${ch.id} · ${ch.title}`}>
      <ChapterArt ch={ch} height={130} />
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Chapter overview</Text>
        <Text className="text-[14.5px] leading-[21px]">{ch.summary}</Text>
      </Panel>
      <SectionTitle>{learn ? '💡 Key ideas' : '⚠️ Key risks'}</SectionTitle>
      {ch.keys.map((k) => (
        <View key={k.title} className="flex-row gap-3 rounded-2xl border border-border bg-card p-3">
          <View className="size-10 items-center justify-center rounded-xl bg-primary/15"><Text className="text-lg">{k.emoji}</Text></View>
          <View className="flex-1">
            <Text className="text-[14px] font-bold">{k.title}</Text>
            <Text className="text-[12.5px] leading-[18px] text-muted-foreground">{k.text}</Text>
          </View>
        </View>
      ))}
      <SectionTitle>{learn ? '📖 Lessons' : '🧪 Practical test cases'}</SectionTitle>
      <View className="flex-row flex-wrap" style={{ gap: 8 }}>
        {ch.items.map((it, n) => {
          const v = st[it.id]?.s;
          return (
            <Pressable key={it.id} onPress={() => router.push({ pathname: '/track/item/[id]', params: { id: it.id } })} style={{ width: '48.5%', borderColor: v ? TV[v].color + '99' : undefined }} className="gap-1 rounded-2xl border border-border bg-card p-3 active:opacity-70">
              <View className="flex-row items-center justify-between">
                <Text className="text-[10.5px] font-bold uppercase text-primary">{learn ? '📖 Lesson' : '🧪 Test'} {n + 1}</Text>
                <Text className="text-xs">{v ? TV[v].emoji : '⬜'}</Text>
              </View>
              <Text className="text-[11px] font-semibold text-muted-foreground">{it.id}</Text>
              <Text className="text-[13.5px] font-semibold leading-[18px]" numberOfLines={3}>{it.title}</Text>
              <Text className="text-[11px] text-muted-foreground">
                {[it.cmds?.length ? '💻' : '', it.http ? '🕷️' : '', it.circuit ? '🔌' : '', '🏋️'].filter(Boolean).join(' ')}
              </Text>
            </Pressable>
          );
        })}
      </View>
      <SectionTitle>🧠 Quiz</SectionTitle>
      {ch.quiz.map((q, n) => (
        <Pressable key={n} onPress={() => setOpen((o) => ({ ...o, [n]: !o[n] }))} className="gap-2 rounded-2xl border border-border bg-card p-3 active:opacity-80">
          <Text className="text-[14px] font-semibold">Q{n + 1}. {q.q}</Text>
          {open[n] ? <View className="rounded-xl bg-primary/10 p-2.5"><Text className="text-[13px] leading-5">{q.a}</Text></View> : <Text className="text-xs text-muted-foreground">Tap to reveal</Text>}
        </Pressable>
      ))}
      <View className="flex-row gap-2">
        {prev ? (
          <Pressable onPress={() => router.replace({ pathname: '/track/chapter/[ch]', params: { ch: prev.id } })} className="flex-1 rounded-2xl border border-border bg-card p-3 active:opacity-70">
            <Text className="text-xs text-muted-foreground">‹ Previous</Text>
            <Text className="text-[13px] font-bold" numberOfLines={1}>{prev.emoji} {prev.title}</Text>
          </Pressable>
        ) : <View className="flex-1" />}
        {next ? (
          <Pressable onPress={() => router.replace({ pathname: '/track/chapter/[ch]', params: { ch: next.id } })} className="flex-1 items-end rounded-2xl border border-border bg-card p-3 active:opacity-70">
            <Text className="text-xs text-muted-foreground">Next ›</Text>
            <Text className="text-[13px] font-bold" numberOfLines={1}>{next.emoji} {next.title}</Text>
          </Pressable>
        ) : <View className="flex-1" />}
      </View>
    </Page>
  );
}
