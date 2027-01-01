import { ChapterArt } from '@/components/ai-art';
import { Hero, Screen, SectionTitle } from '@/components/kit';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { TV, useTrackState } from '@/lib/track-state';
import { TRACKS, trackItems, type Track } from '@/lib/tracks';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, useWindowDimensions, View } from 'react-native';

/** Home tab for a learning track: progress, tools, labs and one tile per chapter. */
export function TrackHome({ id }: { id: Track['id'] }) {
  const t = TRACKS[id];
  const { st } = useTrackState(id);
  const [q, setQ] = React.useState('');
  const { width } = useWindowDimensions();
  const cols = width >= 1000 ? 4 : width >= 700 ? 3 : 2;
  const w = `${(100 - (cols - 1) * 3) / cols}%` as any;
  const all = trackItems(t);
  const done = all.filter((i) => st[i.id]?.s).length;
  const fails = all.filter((i) => st[i.id]?.s === 'fail').length;
  const s = q.trim().toLowerCase();
  const hits = s ? all.filter((i) => `${i.id} ${i.title} ${i.plain}`.toLowerCase().includes(s)).slice(0, 60) : [];
  const unit = t.kind === 'learn' ? 'lessons' : 'test cases';

  return (
    <Screen>
      <Input placeholder={`🔎 Search ${all.length} ${unit}…`} value={q} onChangeText={setQ} autoCapitalize="none" />
      {s ? (
        <View className="gap-2">
          <SectionTitle>🔎 Results · {hits.length}</SectionTitle>
          {hits.map((i) => (
            <Pressable key={i.id} onPress={() => router.push({ pathname: '/track/item/[id]', params: { id: i.id } })} className="rounded-xl border border-border bg-card p-3 active:opacity-70">
              <Text className="text-[11px] font-bold text-primary">{i.id} {st[i.id]?.s ? TV[st[i.id]!.s!].emoji : ''}</Text>
              <Text className="text-[14px] font-semibold">{i.title}</Text>
            </Pressable>
          ))}
        </View>
      ) : (
        <>
          <Hero eyebrow={t.kind === 'learn' ? 'Learn step by step' : 'Security assessment'} title={`${t.emoji} ${t.title}`} subtitle={t.intro}>
            <View className="mt-1 gap-1.5">
              <View className="h-2.5 flex-row overflow-hidden rounded-full bg-white/20">
                <View style={{ flex: done, backgroundColor: '#10B981' }} />
                <View style={{ flex: all.length - done }} />
              </View>
              <Text className="text-xs font-semibold text-white/90">
                {done}/{all.length} {unit} {t.kind === 'learn' ? 'learned' : `checked · ${fails} findings`}
              </Text>
            </View>
          </Hero>

          {id === 'elec' ? (
            <>
              <SectionTitle>🧰 Tools</SectionTitle>
              <View className="flex-row flex-wrap" style={{ gap: 10 }}>
                {[
                  { e: '🧮', t: 'Calculators', s: 'Ohm · LED · divider · RC · power' },
                  { e: '🎨', t: 'Resistor colours', s: 'Bands ↔ value' },
                ].map((x) => (
                  <Pressable key={x.t} onPress={() => router.push('/track/elec-tools')} style={{ width: w, borderColor: '#FACC1566', backgroundColor: '#FACC1514' }} className="gap-1 rounded-2xl border p-3.5 active:opacity-70">
                    <Text className="text-2xl">{x.e}</Text>
                    <Text className="text-[14px] font-bold">{x.t}</Text>
                    <Text className="text-[11.5px] text-muted-foreground" numberOfLines={1}>{x.s}</Text>
                  </Pressable>
                ))}
              </View>
            </>
          ) : null}

          <SectionTitle>📚 Chapters</SectionTitle>
          <View className="flex-row flex-wrap" style={{ gap: 12 }}>
            {t.chapters.map((ch) => {
              const n = ch.items.length;
              const d = ch.items.filter((i) => st[i.id]?.s).length;
              const f = ch.items.filter((i) => st[i.id]?.s === 'fail').length;
              return (
                <Pressable key={ch.id} onPress={() => router.push({ pathname: '/track/chapter/[ch]', params: { ch: ch.id } })} style={{ width: w }} className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-70">
                  <ChapterArt ch={ch} height={64} />
                  <Text className="text-[14.5px] font-bold leading-5" numberOfLines={2}>{ch.title}</Text>
                  <Text className="text-[11.5px] text-muted-foreground">{n} {unit}</Text>
                  <View className="h-1.5 flex-row overflow-hidden rounded-full bg-muted">
                    <View style={{ flex: d - f, backgroundColor: '#10B981' }} />
                    <View style={{ flex: f, backgroundColor: '#EF4444' }} />
                    <View style={{ flex: n - d }} />
                  </View>
                  <Text className="text-[11px] font-semibold text-muted-foreground">{d}/{n} · {Math.round((d / n) * 100)}%</Text>
                </Pressable>
              );
            })}
          </View>

          <SectionTitle>🧪 Free practice labs</SectionTitle>
          {t.labs.map((l) => (
            <View key={l.name} className="gap-0.5 rounded-2xl border border-border bg-card p-3">
              <Text className="text-[14px] font-bold">{l.name}</Text>
              <Text className="text-xs text-muted-foreground">{l.what}</Text>
              <Text className="font-mono text-[11.5px] text-primary">{l.how}</Text>
            </View>
          ))}
          {t.kind === 'pentest' ? <Text className="px-2 text-center text-xs text-muted-foreground">Test only systems you are authorised to assess.</Text> : <Text className="px-2 text-center text-xs text-muted-foreground">Low voltage only (≤ 12 V). Never open or work on mains-powered devices while plugged in.</Text>}
        </>
      )}
    </Screen>
  );
}
