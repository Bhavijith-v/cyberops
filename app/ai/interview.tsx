import { Chip, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { INTERVIEW, INTERVIEW_COUNT } from '@/lib/ai-interview';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Pressable, View } from 'react-native';

/** 100 AI pentest interview questions: search, filter by category, tap to reveal, mark as known. */
export default function AiInterview() {
  const [q, setQ] = React.useState('');
  const [cat, setCat] = React.useState('all');
  const [hideKnown, setHideKnown] = React.useState(false);
  const [open, setOpen] = React.useState<Record<string, boolean>>({});
  const [known, setKnown] = usePersistentState<Record<string, boolean>>('ai.iv.known', {});
  const s = q.trim().toLowerCase();
  const k = Object.values(known).filter(Boolean).length;
  let n = 0;
  return (
    <Page title="🎤 AI interview · 100 Q&A">
      <Text className="px-1 text-[13.5px] leading-5 text-muted-foreground">
        Tap a question to see a model answer. Say your answer out loud first, then check. Mark ✅ when you know it.
      </Text>
      <View className="h-2 flex-row overflow-hidden rounded-full bg-muted">
        <View style={{ flex: k, backgroundColor: '#10B981' }} />
        <View style={{ flex: INTERVIEW_COUNT - k }} />
      </View>
      <Text className="px-1 text-xs font-semibold text-muted-foreground">{k}/{INTERVIEW_COUNT} known</Text>
      <Input placeholder="Search questions…" value={q} onChangeText={setQ} autoCapitalize="none" />
      <View className="flex-row flex-wrap gap-2">
        <Chip label="All" active={cat === 'all'} onPress={() => setCat('all')} />
        {INTERVIEW.map((c) => (
          <Chip key={c.id} label={`${c.emoji} ${c.title}`} active={cat === c.id} onPress={() => setCat(c.id)} />
        ))}
        <Chip label={hideKnown ? '🙈 Hiding known' : '👁️ Show known'} active={hideKnown} onPress={() => setHideKnown(!hideKnown)} />
      </View>
      {INTERVIEW.filter((c) => cat === 'all' || c.id === cat).map((c) => {
        const items = c.items
          .map((it, i) => ({ ...it, key: `${c.id}.${i}` }))
          .filter((it) => (!s || (it.q + it.a).toLowerCase().includes(s)) && !(hideKnown && known[it.key]));
        if (!items.length) return null;
        return (
          <View key={c.id} className="gap-2">
            <SectionTitle>{c.emoji} {c.title}</SectionTitle>
            {items.map((it) => {
              n++;
              const o = open[it.key];
              return (
                <Pressable key={it.key} onPress={() => setOpen((x) => ({ ...x, [it.key]: !o }))} className="gap-2 rounded-2xl border border-border bg-card p-3 active:opacity-80" style={known[it.key] ? { borderColor: '#10B98188' } : undefined}>
                  <View className="flex-row items-start gap-2">
                    <Text className="text-[13px] font-bold text-primary">Q{n}</Text>
                    <Text className="flex-1 text-[14px] font-semibold leading-5">{it.q}</Text>
                    <Text className="text-muted-foreground">{o ? '▲' : '▼'}</Text>
                  </View>
                  {o ? (
                    <>
                      <View className="rounded-xl bg-background p-2.5">
                        <Text className="text-[13px] leading-5">{it.a}</Text>
                      </View>
                      <Pressable onPress={() => setKnown((x) => ({ ...x, [it.key]: !x[it.key] }))} className="self-start rounded-full border border-border px-3 py-1">
                        <Text className="text-xs font-semibold">{known[it.key] ? '✅ Known' : '⬜ Mark as known'}</Text>
                      </Pressable>
                    </>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        );
      })}
    </Page>
  );
}
