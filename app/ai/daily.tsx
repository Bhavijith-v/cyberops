import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { ALL_REQS, CHAPTERS } from '@/lib/ai-checklist';
import { LEVELS, streak, todayKey } from '@/lib/ai-ctf';
import { useAiState } from '@/lib/ai-state';
import { usePersistentState } from '@/lib/storage';
import * as Haptics from 'expo-haptics';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

type Day = { test?: boolean; quiz?: boolean; ctf?: boolean };
const hash = (s: string) => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7);

/** Today's pick: one test case, its chapter's quiz question, and one CTF level. Same for everyone on a given date. */
export function dailyPick(date: string, solved: Record<number, string>) {
  const h = hash(date);
  const r = ALL_REQS[h % ALL_REQS.length];
  const ch = CHAPTERS.find((c) => c.sections.some((s) => s.reqs.some((x) => x.id === r.id)))!;
  const quiz = ch.quiz[(h >> 3) % ch.quiz.length];
  const open = LEVELS.find((l) => !solved[l.n]);
  const level = open ? open.n : LEVELS[(h >> 5) % LEVELS.length].n;
  return { r, ch, quiz, level, replay: !open };
}

/** Daily AI challenge with a streak. */
export default function AiDaily() {
  const t = todayKey();
  const [log, setLog] = usePersistentState<Record<string, Day>>('ai.daily.log', {});
  const [solved] = usePersistentState<Record<number, string>>('ai.ctf.solved', {});
  const [ctfDays] = usePersistentState<string[]>('ai.ctf.days', []);
  const { verdict } = useAiState();
  const [reveal, setReveal] = React.useState(false);
  const pick = React.useMemo(() => dailyPick(t, solved), [t, solved]);
  const d: Day = { ...log[t], test: log[t]?.test || !!verdict(pick.r.id), ctf: log[t]?.ctf || ctfDays.includes(t) };
  const mark = (k: keyof Day) => {
    Haptics.selectionAsync().catch(() => {});
    setLog((l) => ({ ...l, [t]: { ...l[t], [k]: true } }));
  };
  const full = (x?: Day) => !!(x?.test && x?.quiz && x?.ctf);
  const doneDays = Object.entries({ ...log, [t]: d }).filter(([, x]) => full(x)).map(([k]) => k);
  const st = streak(doneDays);
  const n = [d.test, d.quiz, d.ctf].filter(Boolean).length;

  const Step = ({ k, emoji, title, children }: { k: keyof Day; emoji: string; title: string; children: React.ReactNode }) => (
    <Panel className="gap-2" >
      <View className="flex-row items-center justify-between">
        <Text className="text-[15px] font-bold">{emoji} {title}</Text>
        <Text className="text-lg">{d[k] ? '✅' : '⬜'}</Text>
      </View>
      {children}
    </Panel>
  );

  return (
    <Page title="📅 Daily AI challenge">
      <View className="flex-row gap-2">
        {[
          ['📅', t.slice(5), 'today'],
          ['✅', `${n}/3`, 'done'],
          ['🔥', String(st), 'day streak'],
          ['🏅', String(doneDays.length), 'full days'],
        ].map(([e, v, l]) => (
          <View key={l} className="flex-1 items-center rounded-2xl border border-border bg-card py-2.5">
            <Text className="text-lg">{e}</Text>
            <Text className="text-[15px] font-bold">{v}</Text>
            <Text className="text-[10.5px] text-muted-foreground">{l}</Text>
          </View>
        ))}
      </View>
      {n === 3 ? (
        <Panel className="items-center border-emerald-500/50 bg-emerald-500/10">
          <Text className="text-[16px] font-bold text-emerald-600">🎉 Today complete! Streak {st} 🔥</Text>
        </Panel>
      ) : null}

      <Step k="test" emoji="🧪" title="1 · Practise one test case">
        <Text className="text-[11px] font-bold text-primary">{pick.r.id} · {pick.ch.emoji} {pick.ch.title}</Text>
        <Text className="text-[14px] font-semibold leading-5">{pick.r.text}</Text>
        <Text className="text-[12.5px] leading-5 text-muted-foreground">{pick.r.plain}</Text>
        <Button onPress={() => router.push({ pathname: '/ai/[id]', params: { id: pick.r.id } })}>
          <Text>Open test case → set a verdict</Text>
        </Button>
        {!d.test ? <Text className="text-[11px] text-muted-foreground">Ticks itself when you mark Pass / Fail / N/A.</Text> : null}
      </Step>

      <Step k="quiz" emoji="🧠" title="2 · Quiz question">
        <Text className="text-[14px] font-semibold leading-5">{pick.quiz.q}</Text>
        {reveal ? (
          <>
            <View className="rounded-xl bg-primary/10 p-2.5"><Text className="text-[13px] leading-5">{pick.quiz.a}</Text></View>
            {!d.quiz ? <Button variant="outline" onPress={() => mark('quiz')}><Text>👍 I got it</Text></Button> : null}
          </>
        ) : (
          <Button variant="outline" onPress={() => setReveal(true)}><Text>Think, then reveal answer</Text></Button>
        )}
      </Step>

      <Step k="ctf" emoji="🏆" title={`3 · CTF level ${pick.level}${pick.replay ? ' (replay)' : ''}`}>
        <Text className="text-[13px] leading-5 text-muted-foreground">
          {LEVELS[pick.level - 1].name} — {LEVELS[pick.level - 1].defence}
        </Text>
        <Button onPress={() => router.push({ pathname: '/ai/ctf', params: { level: String(pick.level) } })}>
          <Text>Play level {pick.level}</Text>
        </Button>
        {pick.replay && !d.ctf ? (
          <Button variant="outline" onPress={() => mark('ctf')}><Text>I beat it again today</Text></Button>
        ) : null}
      </Step>

      <SectionTitle>🗓️ Last 14 days</SectionTitle>
      <View className="flex-row flex-wrap gap-1.5">
        {Array.from({ length: 14 }, (_, i) => {
          const x = new Date(Date.now() - (13 - i) * 864e5);
          const k = `${x.getFullYear()}-${String(x.getMonth() + 1).padStart(2, '0')}-${String(x.getDate()).padStart(2, '0')}`;
          const v = k === t ? d : log[k];
          const c = [v?.test, v?.quiz, v?.ctf].filter(Boolean).length;
          return (
            <Pressable key={k} style={{ width: '12.4%', backgroundColor: ['transparent', '#10B98133', '#10B98177', '#10B981'][c] }} className="items-center rounded-lg border border-border py-1.5">
              <Text className="text-[10px] font-semibold">{x.getDate()}</Text>
            </Pressable>
          );
        })}
      </View>
    </Page>
  );
}
