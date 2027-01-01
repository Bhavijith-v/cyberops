import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { CARDS, type CardState, grade, INTERVALS, queue, type SrsState, today } from '@/lib/ai-srs';
import { usePersistentState } from '@/lib/storage';
import * as Haptics from 'expo-haptics';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const DECKS = [
  { id: 'all', label: '🗃️ All' },
  { id: 'C', label: '📘 C1–C12' },
  { id: 'X', label: '🧪 X1–X13' },
  { id: 'IV', label: '🎤 Interview' },
];

/** Daily flashcard review with spaced repetition (Leitner boxes). */
export default function AiReview() {
  const [st, setSt] = usePersistentState<SrsState>('ai.srs', {});
  const [newLog, setNewLog] = usePersistentState<Record<string, number>>('ai.srs.new', {});
  const [days, setDays] = usePersistentState<string[]>('ai.srs.days', []);
  const [deck, setDeck] = React.useState('all');
  const [flip, setFlip] = React.useState(false);
  const [doneNow, setDoneNow] = React.useState(0);
  const t = today();
  const q = queue(st, deck, newLog[t] ?? 0);
  const card = q[0];

  const rate = (g: 'again' | 'good' | 'easy') => {
    if (!card) return;
    const wasNew = !st[card.id];
    setSt((s) => ({ ...s, [card.id]: grade(s[card.id], g) }));
    if (wasNew) setNewLog((l) => ({ ...l, [t]: (l[t] ?? 0) + 1 }));
    if (!days.includes(t)) setDays((d) => [...d, t]);
    Haptics.selectionAsync().catch(() => {});
    setFlip(false);
    setDoneNow((n) => n + 1);
  };

  const boxes = INTERVALS.map((_, b) => Object.values(st).filter((c: CardState) => c.box === b).length);
  const learned = Object.keys(st).length;
  let streak = 0;
  for (let i = 0; ; i++) {
    const d = new Date(Date.now() - i * 864e5);
    const k = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    if (days.includes(k)) streak++;
    else if (i > 0) break;
  }

  return (
    <Page title="🃏 Flashcard review">
      <Text className="px-1 text-[13.5px] leading-5 text-muted-foreground">
        {CARDS.length} cards from every chapter quiz and the interview set. Cards you know come back later (1 → 2 → 4 → 8 → 16 → 32 days); cards you miss come back today.
      </Text>
      <View className="flex-row gap-2">
        {[
          ['📥', String(q.length), 'due now'],
          ['✅', String(doneNow), 'reviewed'],
          ['📚', `${learned}/${CARDS.length}`, 'started'],
          ['🔥', String(streak), 'day streak'],
        ].map(([e, v, l]) => (
          <View key={l} className="flex-1 items-center rounded-2xl border border-border bg-card py-2.5">
            <Text className="text-lg">{e}</Text>
            <Text className="text-[15px] font-bold">{v}</Text>
            <Text className="text-[10.5px] text-muted-foreground">{l}</Text>
          </View>
        ))}
      </View>
      <View className="flex-row flex-wrap gap-2">
        {DECKS.map((d) => (
          <Chip key={d.id} label={d.label} active={deck === d.id} onPress={() => { setDeck(d.id); setFlip(false); }} />
        ))}
      </View>

      {card ? (
        <>
          <Pressable onPress={() => setFlip(!flip)} className="min-h-56 justify-center gap-3 rounded-3xl border-2 border-primary/40 bg-card p-5 active:opacity-90">
            <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">
              {card.deck === 'IV' ? 'Interview' : card.deck} · {st[card.id] ? `box ${st[card.id].box + 1}` : 'new'}
            </Text>
            <Text className="text-[17px] font-bold leading-6">{card.q}</Text>
            {flip ? (
              <View className="rounded-2xl bg-primary/10 p-3">
                <Text className="text-[14px] leading-5">{card.a}</Text>
              </View>
            ) : (
              <Text className="text-center text-xs text-muted-foreground">Think of the answer, then tap to flip 👆</Text>
            )}
          </Pressable>
          {flip ? (
            <View className="flex-row gap-2">
              {([
                ['again', '🔁 Again', '#EF4444', 'today'],
                ['good', '👍 Good', '#0EA5E9', `${INTERVALS[Math.min(5, (st[card.id]?.box ?? -1) + 1)]}d`],
                ['easy', '🚀 Easy', '#10B981', `${INTERVALS[Math.min(5, (st[card.id]?.box ?? -1) + 2)]}d`],
              ] as const).map(([g, l, c, when]) => (
                <Pressable key={g} onPress={() => rate(g)} style={{ borderColor: c, backgroundColor: c + '18' }} className="flex-1 items-center rounded-2xl border py-3 active:opacity-70">
                  <Text className="font-bold" style={{ color: c }}>{l}</Text>
                  <Text className="text-[10.5px] text-muted-foreground">{when}</Text>
                </Pressable>
              ))}
            </View>
          ) : null}
        </>
      ) : (
        <Panel className="items-center gap-1 py-6">
          <Text className="text-4xl">🎉</Text>
          <Text className="text-[16px] font-bold">All done for today</Text>
          <Text className="text-center text-xs text-muted-foreground">Come back tomorrow — new cards unlock daily ({15} per day).</Text>
        </Panel>
      )}

      <SectionTitle>📦 Boxes</SectionTitle>
      <View className="flex-row gap-1.5">
        {boxes.map((b, i) => (
          <View key={i} className="flex-1 items-center rounded-xl border border-border bg-card py-2">
            <Text className="text-[13px] font-bold">{b}</Text>
            <Text className="text-[10px] text-muted-foreground">{INTERVALS[i]}d</Text>
          </View>
        ))}
      </View>
    </Page>
  );
}
