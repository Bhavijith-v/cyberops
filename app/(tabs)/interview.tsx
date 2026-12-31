import { Donut, FigView } from '@/components/interview-figs';
import { Badge, Chip, Hero, HeroBar, Panel, Screen, SectionTitle } from '@/components/kit';
import { Text } from '@/components/ui/text';
import { DAYS, janIndex, quizFor, type Card } from '@/lib/interview';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Pressable, ScrollView, View } from 'react-native';

const GREEN = '#22c55e';
const AMBER = '#f59e0b';
const RED = '#ef4444';
const key = (d: number, i: number) => `${d}.${i}`;
type Tab = 'learn' | 'quiz' | 'visual';

/** Interview prep for January: one theme per date, 50 questions, a daily quiz and diagrams. */
export default function Interview() {
  const [known, setKnown] = usePersistentState<Record<string, boolean>>('interview.jan.known', {});
  const [best, setBest] = usePersistentState<Record<number, number>>('interview.jan.quiz', {});
  const today = janIndex();
  const [day, setDay] = React.useState(today ?? 0);
  const [tab, setTab] = React.useState<Tab>('learn');
  const [open, setOpen] = React.useState<Record<number, boolean>>({});
  const [hide, setHide] = React.useState(false);
  const chips = React.useRef<React.ComponentRef<typeof ScrollView>>(null);

  const D = DAYS[day];
  const n = D.cards.length;
  const doneIn = (d: number) => DAYS[d].cards.filter((_, i) => known[key(d, i)]).length;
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
        eyebrow={`Jan ${day + 1}${today === day ? ' · Today' : ''} · Day ${day + 1} of ${DAYS.length}`}
        title={<Text className="text-2xl font-extrabold leading-8 text-white">{`${D.emoji} ${D.title}`}</Text>}
        subtitle={`${n} interview questions. Say your answer out loud, reveal, then test yourself in the quiz.`}
        right={<Donut done={done} total={Math.max(1, n)} />}>
        <HeroBar pct={n ? (done / n) * 100 : 0} />
        <Text className="text-xs text-white/80">
          {done}/{n} learned today · {allDone}/{total} this month
          {best[day] != null ? ` · Best quiz ${best[day]}/10` : ''}
        </Text>
      </Hero>

      <ScrollView
        ref={chips}
        horizontal
        showsHorizontalScrollIndicator={false}
        contentContainerStyle={{ gap: 8 }}
        onLayout={() => chips.current?.scrollTo({ x: Math.max(0, day * 86 - 120), animated: false })}>
        {DAYS.map((x, d) => {
          const full = x.cards.length > 0 && doneIn(d) === x.cards.length;
          return (
            <Chip
              key={d}
              label={`${full ? '✅' : today === d ? '📍' : x.emoji} Jan ${d + 1}`}
              active={d === day}
              onPress={() => pick(d)}
            />
          );
        })}
      </ScrollView>

      <View className="flex-row gap-2">
        {(
          [
            ['learn', `📖 Learn ${n}`],
            ['quiz', '🧠 Quiz'],
            ['visual', `🖼️ Visuals ${D.figs.length}`],
          ] as [Tab, string][]
        ).map(([t, label]) => (
          <Pressable
            key={t}
            onPress={() => setTab(t)}
            className={`flex-1 items-center rounded-xl border p-2.5 active:opacity-70 ${tab === t ? 'border-primary bg-primary/15' : 'border-border bg-card'}`}>
            <Text className={`text-[13px] font-bold ${tab === t ? 'text-primary' : ''}`}>{label}</Text>
          </Pressable>
        ))}
      </View>

      {tab === 'visual' ? (
        D.figs.length ? (
          D.figs.map((f, i) => <FigView key={`${day}-${i}`} fig={f} />)
        ) : (
          <Panel>
            <Text className="text-center text-muted-foreground">Diagrams for this day are coming soon.</Text>
          </Panel>
        )
      ) : null}

      {tab === 'quiz' ? (
        n >= 4 ? (
          <Quiz key={day} day={day} best={best[day]} onScore={(s) => setBest({ ...best, [day]: Math.max(best[day] ?? 0, s) })} />
        ) : (
          <Panel>
            <Text className="text-center text-muted-foreground">The quiz opens once this day has questions.</Text>
          </Panel>
        )
      ) : null}

      {tab === 'learn' ? (
        <>
          {D.figs[0] ? <FigView fig={D.figs[0]} /> : null}
          <SectionTitle
            right={
              <View className="flex-row items-center gap-2">
                <Pressable onPress={() => setHide(!hide)} className="active:opacity-60">
                  <Text className="text-xs text-primary">{hide ? 'Show all' : 'Hide learned'}</Text>
                </Pressable>
                <Badge label={`${done}/${n}`} color={n && done === n ? GREEN : AMBER} />
              </View>
            }>
            Today's questions
          </SectionTitle>
          {n === 0 ? (
            <Panel>
              <Text className="text-center text-muted-foreground">Questions for this day are coming soon.</Text>
            </Panel>
          ) : null}
          {D.cards.map((c, i) =>
            hide && known[key(day, i)] ? null : (
              <React.Fragment key={key(day, i)}>
                {i % 10 === 0 ? (
                  <Text className="mt-1 text-[11px] font-bold uppercase tracking-widest text-muted-foreground">
                    Part {i / 10 + 1} · Q{i + 1}–{Math.min(i + 10, n)}
                  </Text>
                ) : null}
                <QCard
                  n={i + 1}
                  card={c}
                  open={!!open[i]}
                  known={!!known[key(day, i)]}
                  onOpen={() => setOpen({ ...open, [i]: !open[i] })}
                  onKnown={() => toggle(i)}
                />
              </React.Fragment>
            )
          )}
          {n > 0 && done === n ? (
            <Pressable onPress={() => setTab('quiz')} className="items-center rounded-2xl bg-primary p-4 active:opacity-80">
              <Text className="font-bold text-primary-foreground">🎉 All learned — take the quiz</Text>
            </Pressable>
          ) : null}
        </>
      ) : null}
    </Screen>
  );
}

function Quiz({ day, best, onScore }: { day: number; best?: number; onScore: (s: number) => void }) {
  const [round, setRound] = React.useState(0);
  const qs = React.useMemo(() => quizFor(day, round), [day, round]);
  const [picked, setPicked] = React.useState<Record<number, number>>({});
  const answered = Object.keys(picked).length;
  const score = qs.filter((q, i) => picked[i] === q.correct).length;
  const finished = answered === qs.length;

  React.useEffect(() => {
    if (finished) onScore(score);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finished]);

  return (
    <>
      <Panel>
        <View className="flex-row items-center justify-between">
          <Text className="font-bold">🧠 Quiz · round {round + 1}</Text>
          <Badge label={`${score}/${qs.length}${best != null ? ` · best ${best}` : ''}`} color={finished ? (score >= 7 ? GREEN : AMBER) : AMBER} />
        </View>
        <Text className="text-xs text-muted-foreground">Pick the best answer for each question. New questions every round.</Text>
      </Panel>
      {qs.map((q, i) => {
        const p = picked[i];
        return (
          <Panel key={`${round}-${i}`}>
            <Text className="text-[15px] font-semibold leading-[21px]">
              {i + 1}. {q.q}
            </Text>
            {q.options.map((o, j) => {
              const show = p != null;
              const right = j === q.correct;
              const color = show && right ? GREEN : show && j === p ? RED : undefined;
              return (
                <Pressable
                  key={j}
                  disabled={show}
                  onPress={() => setPicked({ ...picked, [i]: j })}
                  className="rounded-xl border p-3 active:opacity-70"
                  style={{ borderColor: color ?? '#33415588', backgroundColor: color ? color + '1f' : undefined }}>
                  <Text className="text-[13.5px] leading-[19px]">
                    {show && right ? '✅ ' : show && j === p ? '❌ ' : `${'ABCD'[j]}. `}
                    {o}
                  </Text>
                </Pressable>
              );
            })}
          </Panel>
        );
      })}
      {finished ? (
        <Pressable
          onPress={() => {
            setRound(round + 1);
            setPicked({});
          }}
          className="items-center rounded-2xl bg-primary p-4 active:opacity-80">
          <Text className="font-bold text-primary-foreground">
            {score >= 9 ? '🏆' : score >= 7 ? '🎉' : '💪'} {score}/{qs.length} — try a new round
          </Text>
        </Pressable>
      ) : null}
    </>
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
