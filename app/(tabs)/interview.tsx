import { Donut, FigView } from '@/components/interview-figs';
import { Badge, Chip, Hero, HeroBar, Panel, Screen, SectionTitle } from '@/components/kit';
import { Text } from '@/components/ui/text';
import { DAYS, type Card } from '@/lib/interview';
import { FIGS } from '@/lib/interview/figs';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Pressable, ScrollView, View } from 'react-native';

const GREEN = '#22c55e';
const AMBER = '#f59e0b';
const key = (d: number, i: number) => `${d}.${i}`;

/** Interview prep: 10 cyber-security interview questions per day, with model answers. */
export default function Interview() {
  const [known, setKnown] = usePersistentState<Record<string, boolean>>('interview.known', {});
  const doneIn = (d: number) => DAYS[d].cards.filter((_, i) => known[key(d, i)]).length;
  const firstOpen = DAYS.findIndex((_, d) => doneIn(d) < DAYS[d].cards.length);
  const [day, setDay] = React.useState(firstOpen < 0 ? 0 : firstOpen);
  const [open, setOpen] = React.useState<Record<number, boolean>>({});

  const D = DAYS[day];
  const done = doneIn(day);
  const total = DAYS.reduce((s, x) => s + x.cards.length, 0);
  const allDone = Object.values(known).filter(Boolean).length;

  const pick = (d: number) => {
    setDay(d);
    setOpen({});
  };
  const toggle = (i: number) => setKnown({ ...known, [key(day, i)]: !known[key(day, i)] });

  return (
    <Screen>
      <Hero
        eyebrow={`Day ${day + 1} of ${DAYS.length} · ${done}/${D.cards.length} learned`}
        title={<Text className="text-2xl font-extrabold leading-8 text-white">{`${D.emoji} ${D.title}`}</Text>}
        subtitle="10 interview questions a day. Try answering out loud first, then tap to reveal the model answer."
        right={<Donut done={done} total={D.cards.length} />}>
        <HeroBar pct={(done / D.cards.length) * 100} />
        <Text className="text-xs text-white/80">
          Overall: {allDone}/{total} questions learned
        </Text>
      </Hero>

      <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{ gap: 8 }}>
        {DAYS.map((x, d) => {
          const full = doneIn(d) === x.cards.length;
          return <Chip key={d} label={`${full ? '✅' : x.emoji} Day ${d + 1}`} active={d === day} onPress={() => pick(d)} />;
        })}
      </ScrollView>

      {FIGS[day]?.length ? (
        <>
          <SectionTitle>Visual guide</SectionTitle>
          {FIGS[day].map((f, i) => (
            <FigView key={`${day}-${i}`} fig={f} />
          ))}
        </>
      ) : null}

      <SectionTitle right={<Badge label={`${done}/${D.cards.length}`} color={done === D.cards.length ? GREEN : AMBER} />}>
        Today's questions
      </SectionTitle>

      {D.cards.map((c, i) => (
        <QCard
          key={key(day, i)}
          n={i + 1}
          card={c}
          open={!!open[i]}
          known={!!known[key(day, i)]}
          onOpen={() => setOpen({ ...open, [i]: !open[i] })}
          onKnown={() => toggle(i)}
        />
      ))}

      {done === D.cards.length && day < DAYS.length - 1 ? (
        <Pressable onPress={() => pick(day + 1)} className="items-center rounded-2xl bg-primary p-4 active:opacity-80">
          <Text className="font-bold text-primary-foreground">🎉 Day complete — go to Day {day + 2}</Text>
        </Pressable>
      ) : null}
    </Screen>
  );
}

function QCard({
  n,
  card,
  open,
  known,
  onOpen,
  onKnown,
}: {
  n: number;
  card: Card;
  open: boolean;
  known: boolean;
  onOpen: () => void;
  onKnown: () => void;
}) {
  return (
    <Panel className={known ? 'border-green-500/50' : undefined}>
      <Pressable onPress={onOpen} className="flex-row gap-3 active:opacity-70">
        <View
          className="h-7 w-7 items-center justify-center rounded-full"
          style={{ backgroundColor: (known ? GREEN : AMBER) + '33' }}>
          <Text className="text-xs font-bold" style={{ color: known ? GREEN : AMBER }}>
            {known ? '✓' : n}
          </Text>
        </View>
        <View className="flex-1 gap-1">
          <Text className="text-[15px] font-semibold leading-[21px]">{card.q}</Text>
          {!open ? <Text className="text-xs text-primary">Tap to reveal answer ▾</Text> : null}
        </View>
      </Pressable>

      {open ? (
        <View className="gap-3">
          <View className="rounded-xl bg-primary/10 p-3">
            <Text className="mb-1 text-[11px] font-bold uppercase tracking-widest text-primary">💬 Answer</Text>
            <Text className="text-[14.5px] leading-[21px]">{card.a}</Text>
          </View>
          <View className="gap-1.5">
            <Text className="text-[11px] font-bold uppercase tracking-widest text-muted-foreground">⭐ Key points</Text>
            {card.p.map((p, j) => (
              <View key={j} className="flex-row gap-2">
                <Text className="text-primary">•</Text>
                <Text className="flex-1 text-[14px] leading-[20px]">{p}</Text>
              </View>
            ))}
          </View>
          {card.f ? (
            <View className="rounded-xl border border-border p-3">
              <Text className="mb-1 text-[11px] font-bold uppercase tracking-widest text-muted-foreground">
                🔁 Likely follow-up
              </Text>
              <Text className="text-[14px] italic leading-[20px]">{card.f}</Text>
            </View>
          ) : null}
          <Pressable
            onPress={onKnown}
            className="items-center rounded-xl p-3 active:opacity-70"
            style={{ backgroundColor: known ? GREEN + '22' : GREEN }}>
            <Text className="font-bold" style={{ color: known ? GREEN : '#fff' }}>
              {known ? '✓ Learned (tap to undo)' : 'I can answer this ✓'}
            </Text>
          </Pressable>
        </View>
      ) : null}
    </Panel>
  );
}
