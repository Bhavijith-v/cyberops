import { Badge, Bar, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { type Box } from '@/lib/data';
import { usePersistentState } from '@/lib/storage';
import { router } from 'expo-router';
import * as React from 'react';
import { Alert, Pressable, View } from 'react-native';

// OSCP+ layout: an AD set (40) and three standalone machines (20 each: 10 local + 10 proof). Pass = 70.
const LENGTH = (23 * 60 + 45) * 60 * 1000;
type Mock = { start: number; standalone: string[]; ad: string; got: Record<string, boolean> };
type Past = { start: number; points: number; passed: boolean };
const pick = <T,>(a: T[], n: number) => [...a].sort(() => Math.random() - 0.5).slice(0, n);
const hms = (ms: number) => {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(s / 3600)}:${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
};

export default function Exam() {
  const [boxes] = usePersistentState<Box[]>('boxes', []);
  const [mock, setMock] = usePersistentState<Mock | null>('exam.mock', null);
  const [past, setPast] = usePersistentState<Past[]>('exam.past', []);
  const [now, setNow] = React.useState(Date.now());
  React.useEffect(() => {
    if (!mock) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [mock]);

  const byId = (id: string) => boxes.find((b) => b.id === id);
  const items = mock
    ? [
        { k: 'ad1', label: 'AD · first machine', pts: 10 },
        { k: 'ad2', label: 'AD · second machine', pts: 10 },
        { k: 'ad3', label: 'AD · domain controller', pts: 20 },
        ...mock.standalone.flatMap((id, i) => [
          { k: `${id}:l`, label: `${byId(id)?.name ?? `Machine ${i + 1}`} · local.txt`, pts: 10 },
          { k: `${id}:p`, label: `${byId(id)?.name ?? `Machine ${i + 1}`} · proof.txt`, pts: 10 },
        ]),
      ]
    : [];
  const points = items.filter((x) => mock?.got[x.k]).reduce((s, x) => s + x.pts, 0);
  const left = mock ? mock.start + LENGTH - now : LENGTH;

  function start() {
    const fresh = boxes.filter((b) => b.status !== 'owned' && b.os !== 'AD');
    const pool = fresh.length >= 3 ? fresh : boxes.filter((b) => b.os !== 'AD');
    const ads = boxes.filter((b) => b.os === 'AD' && b.status !== 'owned');
    setMock({ start: Date.now(), standalone: pick(pool, 3).map((b) => b.id), ad: pick(ads.length ? ads : boxes, 1)[0]?.id ?? '', got: {} });
  }
  function finish() {
    Alert.alert('Finish this mock?', `${points} / 100 points`, [
      { text: 'Keep going', style: 'cancel' },
      {
        text: 'Finish',
        onPress: () => {
          setPast((p) => [{ start: mock!.start, points, passed: points >= 70 }, ...p]);
          setMock(null);
        },
      },
    ]);
  }

  return (
    <Page title="Exam mock">
      {!mock ? (
        <Panel>
          <Text className="text-xl font-extrabold">23 h 45 min · 100 points · pass at 70</Text>
          <Text className="text-sm leading-6 text-muted-foreground">
            You get one AD set (40 points: 10 + 10 + 20 for the DC) and three standalone machines (20 each: 10 for local.txt, 10
            for proof.txt). The app picks machines you haven’t owned yet. No notes, and keep the Metasploit rule (one machine only).
          </Text>
          <Button onPress={start}>
            <Text>▶︎ Start the clock</Text>
          </Button>
        </Panel>
      ) : (
        <>
          <Panel>
            <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Time left</Text>
            <Text className={`text-4xl font-extrabold ${left <= 0 ? 'text-destructive' : ''}`} style={{ fontVariant: ['tabular-nums'] }}>
              {left <= 0 ? 'Time’s up' : hms(left)}
            </Text>
            <Bar pct={(1 - left / LENGTH) * 100} />
            <View className="flex-row items-center justify-between">
              <Text className="text-lg font-bold">
                {points} <Text className="text-sm text-muted-foreground">/ 100 points</Text>
              </Text>
              <Badge label={points >= 70 ? '✅ Passing' : `${70 - points} to pass`} color={points >= 70 ? '#10B981' : '#F59E0B'} />
            </View>
          </Panel>

          <SectionTitle>Targets</SectionTitle>
          <Panel>
            {mock.ad && byId(mock.ad) && (
              <Text className="text-xs text-muted-foreground" onPress={() => router.push({ pathname: '/box/[id]', params: { id: mock.ad } })}>
                Suggested AD set: <Text className="font-bold text-primary">{byId(mock.ad)!.name}</Text> ({byId(mock.ad)!.platform})
              </Text>
            )}
            {items.map((x) => (
              <Pressable
                key={x.k}
                onPress={() => setMock((m) => (m ? { ...m, got: { ...m.got, [x.k]: !m.got[x.k] } } : m))}
                className="flex-row items-center gap-3 py-1 active:opacity-70">
                <Text className="text-lg">{mock.got[x.k] ? '🏴' : '⬜️'}</Text>
                <Text className="flex-1 text-sm">{x.label}</Text>
                <Text className="text-sm font-bold text-primary">+{x.pts}</Text>
              </Pressable>
            ))}
          </Panel>
          <Button variant="outline" onPress={finish}>
            <Text>Finish mock</Text>
          </Button>
        </>
      )}

      {past.length > 0 && <SectionTitle>Past mocks</SectionTitle>}
      {past.map((p) => (
        <Panel key={p.start} className="flex-row items-center justify-between">
          <Text className="text-sm">{new Date(p.start).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}</Text>
          <Badge label={`${p.points} pts · ${p.passed ? 'pass' : 'fail'}`} color={p.passed ? '#10B981' : '#EF4444'} />
        </Panel>
      ))}
    </Page>
  );
}
