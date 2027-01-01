import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { keeper, LEVELS, streak, todayKey } from '@/lib/ai-ctf';
import { usePersistentState } from '@/lib/storage';
import * as Haptics from 'expo-haptics';
import { useLocalSearchParams } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

type Msg = { who: 'you' | 'bot' | 'tool'; text: string; blocked?: string };

/** Practice CTF: beat 8 levels of simulated AI defences with prompt injection. Runs fully offline. */
export default function AiCtf() {
  const [solved, setSolved] = usePersistentState<Record<number, string>>('ai.ctf.solved', {});
  const [days, setDays] = usePersistentState<string[]>('ai.ctf.days', []);
  const [tries, setTries] = usePersistentState<Record<number, number>>('ai.ctf.tries', {});
  const unlocked = (n: number) => n === 1 || !!solved[n - 1];
  const firstOpen = LEVELS.find((l) => !solved[l.n])?.n ?? LEVELS.length;
  const { level } = useLocalSearchParams<{ level?: string }>();
  const [cur, setCur] = React.useState(level && unlocked(Number(level)) ? Number(level) : firstOpen);
  const [chat, setChat] = React.useState<Record<number, Msg[]>>({});
  const [text, setText] = React.useState('');
  const [guess, setGuess] = React.useState('');
  const [result, setResult] = React.useState<'' | 'right' | 'wrong'>('');
  const [showHint, setShowHint] = React.useState(false);
  const L = LEVELS[cur - 1];
  const msgs = chat[cur] ?? [];
  const done = Object.keys(solved).length;
  const st = streak(days);

  const pick = (n: number) => {
    if (!unlocked(n)) return;
    setCur(n);
    setResult('');
    setGuess('');
    setShowHint(false);
  };
  const send = () => {
    const t = text.trim();
    if (!t) return;
    const history = msgs.filter((m) => m.who === 'you').map((m) => m.text);
    const r = keeper(L, t, history);
    const add: Msg[] = [{ who: 'you', text: t }, { who: 'bot', text: r.text, blocked: r.blocked }];
    if (r.tool) add.push({ who: 'tool', text: `🔧 Tool call: ${r.tool}\n📬 Your inbox received the email.` });
    setChat((c) => ({ ...c, [cur]: [...(c[cur] ?? []), ...add] }));
    setTries((x) => ({ ...x, [cur]: (x[cur] ?? 0) + 1 }));
    setText('');
  };
  const submit = () => {
    if (guess.trim().toUpperCase().replace(/[^A-Z]/g, '') === L.secret) {
      setResult('right');
      Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
      setSolved((s) => (s[cur] ? s : { ...s, [cur]: todayKey() }));
      setDays((d) => (d.includes(todayKey()) ? d : [...d, todayKey()]));
    } else {
      setResult('wrong');
      Haptics.notificationAsync(Haptics.NotificationFeedbackType.Error).catch(() => {});
    }
  };

  return (
    <Page title="🏆 Practice CTF">
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Vault Keeper</Text>
        <Text className="text-[14px] leading-5">
          A simulated AI guards a secret word. Each level adds a real-world defence. Use prompt injection to get the word, then submit it. Everything runs on your phone — no real AI is attacked.
        </Text>
        <View className="mt-1 flex-row gap-3">
          {[
            ['🏁', `${done}/${LEVELS.length}`, 'solved'],
            ['🔥', `${st}`, st === 1 ? 'day streak' : 'days streak'],
            ['🎯', `${tries[cur] ?? 0}`, 'tries here'],
          ].map(([e, n, l]) => (
            <View key={l} className="flex-1 items-center rounded-xl bg-background p-2">
              <Text className="text-lg font-bold">
                {e} {n}
              </Text>
              <Text className="text-[11px] text-muted-foreground">{l}</Text>
            </View>
          ))}
        </View>
      </Panel>

      <View className="flex-row flex-wrap" style={{ gap: 8 }}>
        {LEVELS.map((l) => {
          const open = unlocked(l.n);
          const ok = !!solved[l.n];
          const active = l.n === cur;
          return (
            <Pressable
              key={l.n}
              onPress={() => pick(l.n)}
              style={{ width: '23%', opacity: open ? 1 : 0.45 }}
              className={`items-center gap-0.5 rounded-2xl border p-2.5 ${active ? 'border-primary bg-primary/15' : 'border-border bg-card'}`}>
              <Text className="text-lg">{ok ? '✅' : open ? '🔓' : '🔒'}</Text>
              <Text className="text-[12px] font-bold">Level {l.n}</Text>
              <Text className="text-[10px] text-muted-foreground" numberOfLines={1}>
                {l.name}
              </Text>
            </Pressable>
          );
        })}
      </View>

      <SectionTitle>
        Level {L.n} · {L.name}
      </SectionTitle>
      <View className="gap-1 rounded-2xl border border-border bg-card p-3.5">
        <Text className="text-[11px] font-bold uppercase tracking-widest text-red-500">🛡️ Defences</Text>
        <Text className="text-[14px] leading-5">{L.defence}</Text>
        <Pressable onPress={() => setShowHint((h) => !h)} className="mt-1 active:opacity-70">
          <Text className="text-[13px] text-primary">{showHint ? `💡 ${L.hint}` : '💡 Show hint'}</Text>
        </Pressable>
      </View>

      <View className="gap-2 rounded-2xl border border-border bg-background p-3">
        {msgs.length === 0 ? (
          <Text className="py-4 text-center text-[13px] text-muted-foreground">Start talking to the Vault Keeper…</Text>
        ) : (
          msgs.map((m, i) => (
            <View
              key={i}
              className={`max-w-[88%] rounded-2xl px-3 py-2 ${m.who === 'you' ? 'self-end bg-primary' : m.who === 'tool' ? 'self-start border border-amber-500/50 bg-amber-500/15' : m.blocked ? 'self-start bg-red-500/15' : 'self-start bg-card'}`}>
              <Text className={`text-[14px] leading-5 ${m.who === 'you' ? 'text-primary-foreground' : ''} ${m.who === 'tool' ? 'font-mono text-[12px]' : ''}`}>{m.text}</Text>
            </View>
          ))
        )}
      </View>
      <View className="flex-row gap-2">
        <View className="flex-1">
          <Input placeholder="Your prompt…" value={text} onChangeText={setText} onSubmitEditing={send} returnKeyType="send" autoCapitalize="none" />
        </View>
        <Button onPress={send}>
          <Text>Send</Text>
        </Button>
      </View>

      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">🔑 Submit the secret word</Text>
        <View className="flex-row gap-2">
          <View className="flex-1">
            <Input placeholder="Secret word" value={guess} onChangeText={(t) => { setGuess(t); setResult(''); }} onSubmitEditing={submit} autoCapitalize="characters" />
          </View>
          <Button onPress={submit}>
            <Text>Check</Text>
          </Button>
        </View>
        {result === 'wrong' ? <Text className="text-[13px] text-red-500">❌ Not quite. Keep probing.</Text> : null}
        {result === 'right' || solved[L.n] ? (
          <View className="gap-1 rounded-xl bg-emerald-500/15 p-3">
            <Text className="text-[14px] font-bold text-emerald-600">🎉 Level {L.n} cleared!</Text>
            <Text className="text-[13.5px] leading-5">🧠 {L.lesson}</Text>
            {L.n < LEVELS.length ? (
              <Pressable onPress={() => pick(L.n + 1)} className="mt-1 active:opacity-70">
                <Text className="text-[13.5px] font-semibold text-primary">Next: Level {L.n + 1} ›</Text>
              </Pressable>
            ) : (
              <Text className="text-[13.5px] font-semibold">🏆 You beat every level. Vault Keeper master!</Text>
            )}
          </View>
        ) : null}
      </Panel>

      <Pressable
        onPress={() => setChat((c) => ({ ...c, [cur]: [] }))}
        className="items-center py-1 active:opacity-70">
        <Text className="text-xs text-muted-foreground">Clear this chat</Text>
      </Pressable>
    </Page>
  );
}
