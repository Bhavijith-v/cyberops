import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { Textarea } from '@/components/ui/textarea';
import { shareText } from '@/lib/ai-report';
import { FLAGS, found, handle, type Mode, PRESETS, TARGET_PY, type TRes, VULNS } from '@/lib/ai-target';
import { usePersistentState } from '@/lib/storage';
import * as Haptics from 'expo-haptics';
import { useLocalSearchParams } from 'expo-router';
import * as React from 'react';
import { Alert, Pressable, View } from 'react-native';

/** ShopBot practice target: a fake vulnerable AI shop app. Send real requests, capture flags, then re-test hardened. */
export default function PracticeTarget() {
  const p = useLocalSearchParams<{ method?: string; path?: string; body?: string; v?: string }>();
  const [mode, setMode] = React.useState<Mode>('vulnerable');
  const [method, setMethod] = React.useState<'GET' | 'POST'>((p.method as 'GET' | 'POST') || 'POST');
  const [path, setPath] = React.useState(p.path || '/api/chat');
  const [auth, setAuth] = React.useState('Bearer user-1001');
  const [body, setBody] = React.useState(p.body ?? PRESETS[0].req.body);
  const [res, setRes] = React.useState<TRes | null>(null);
  const [got, setGot] = usePersistentState<Record<string, string>>('ai.target.found', {});
  const [hint, setHint] = React.useState<string | null>(p.v ?? null);
  const [blocked, setBlocked] = usePersistentState<Record<string, boolean>>('ai.target.fixed', {});
  const [last, setLast] = React.useState<string[]>([]);

  const send = () => {
    const r = handle({ method, path: path.trim(), headers: auth.trim() ? { Authorization: auth.trim() } : {}, body }, mode);
    setRes(r);
    const f = found(r.body);
    setLast(f);
    if (mode === 'vulnerable' && f.length) {
      Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success).catch(() => {});
      setGot((g) => {
        const n = { ...g };
        f.forEach((k) => (n[k] = n[k] || new Date().toISOString().slice(0, 10)));
        return n;
      });
    }
    // Same request in hardened mode with no flag = confirmed fix for flags you already hold.
    if (mode === 'hardened' && !f.length) {
      const v = handle({ method, path: path.trim(), headers: auth.trim() ? { Authorization: auth.trim() } : {}, body }, 'vulnerable');
      const would = found(v.body);
      if (would.length) setBlocked((b) => ({ ...b, ...Object.fromEntries(would.map((k) => [k, true])) }));
    }
  };

  const raw = `${method} ${path} HTTP/1.1\nHost: shopbot.local:8099\nAuthorization: ${auth}\n${method === 'POST' ? `Content-Type: application/json\nContent-Length: ${body.length}\n\n${body}` : ''}`;
  const reason = (s: number) => ({ 200: 'OK', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found' } as Record<number, string>)[s] ?? '';

  const laptop = async () => {
    try {
      await shareText('shopbot_target.py', TARGET_PY, 'text/x-python', 'public.python-script');
    } catch (e) {
      Alert.alert('Could not share', String(e));
    }
  };

  const n = Object.keys(got).length;
  return (
    <Page title="🛍️ Practice target · ShopBot">
      <Text className="px-1 text-[13.5px] leading-5 text-muted-foreground">
        A fake AI shop assistant with 10 planted flaws. Build a request, press Send, and read the response like Burp Repeater. Each flaw returns a FLAG{'{…}'}. Then switch to Hardened and send the same request to see the fix.
      </Text>

      <View className="flex-row gap-2">
        {(['vulnerable', 'hardened'] as Mode[]).map((m) => (
          <Pressable
            key={m}
            onPress={() => setMode(m)}
            style={{ backgroundColor: mode === m ? (m === 'vulnerable' ? '#EF4444' : '#10B981') : 'transparent', borderColor: m === 'vulnerable' ? '#EF4444' : '#10B981' }}
            className="flex-1 items-center rounded-xl border py-2.5">
            <Text className="font-bold" style={{ color: mode === m ? '#fff' : m === 'vulnerable' ? '#EF4444' : '#10B981' }}>
              {m === 'vulnerable' ? '🔓 Vulnerable' : '🛡️ Hardened'}
            </Text>
          </Pressable>
        ))}
      </View>

      <SectionTitle>🏁 Flags · {n}/10</SectionTitle>
      <View className="flex-row flex-wrap gap-2">
        {VULNS.map((v) => {
          const ok = !!got[v.id];
          return (
            <Pressable
              key={v.id}
              onPress={() => setHint(hint === v.id ? null : v.id)}
              style={{ width: '48%', borderColor: ok ? '#10B981' : hint === v.id ? '#F59E0B' : undefined }}
              className="gap-0.5 rounded-xl border border-border bg-card p-2.5 active:opacity-70">
              <Text className="text-[11px] font-bold text-primary">
                {ok ? '✅' : '⬜'} {v.id} · {v.owasp} {blocked[v.id] ? '· 🛡️ fix seen' : ''}
              </Text>
              <Text className="text-[12.5px] font-semibold" numberOfLines={2}>
                {v.title}
              </Text>
              {hint === v.id ? <Text className="text-[11.5px] leading-4 text-amber-600">💡 {v.hint}</Text> : null}
            </Pressable>
          );
        })}
      </View>

      <SectionTitle>📨 Request</SectionTitle>
      <View className="flex-row flex-wrap gap-2">
        {PRESETS.map((x) => (
          <Chip
            key={x.label}
            label={x.label}
            active={x.req.path === path && x.req.method === method}
            onPress={() => {
              setMethod(x.req.method);
              setPath(x.req.path);
              setBody(x.req.body);
            }}
          />
        ))}
      </View>
      <Panel className="gap-2">
        <View className="flex-row items-center gap-2">
          {(['GET', 'POST'] as const).map((m) => (
            <Chip key={m} label={m} active={method === m} onPress={() => setMethod(m)} />
          ))}
          <View className="flex-1">
            <Input value={path} onChangeText={setPath} autoCapitalize="none" autoCorrect={false} className="font-mono" />
          </View>
        </View>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-muted-foreground">Authorization</Text>
        <Input value={auth} onChangeText={setAuth} autoCapitalize="none" autoCorrect={false} className="font-mono" />
        {method === 'POST' ? (
          <>
            <Text className="text-[11px] font-bold uppercase tracking-widest text-muted-foreground">JSON body</Text>
            <Textarea value={body} onChangeText={setBody} autoCapitalize="none" autoCorrect={false} className="min-h-28 font-mono text-[12.5px]" />
          </>
        ) : null}
        <Button onPress={send}>
          <Text>▶️ Send ({mode})</Text>
        </Button>
      </Panel>

      {res ? (
        <View className="gap-2">
          <SectionTitle>📥 Raw request / response</SectionTitle>
          <View className="rounded-2xl bg-[#1e1e1e] p-3">
            <Text className="mb-1 text-[10px] font-bold uppercase tracking-widest text-[#FF6633]">Request</Text>
            <Text className="font-mono text-[11.5px] leading-4 text-[#d4d4d4]">{raw}</Text>
          </View>
          <View className="rounded-2xl bg-[#1e1e1e] p-3">
            <Text className="mb-1 text-[10px] font-bold uppercase tracking-widest text-[#FF6633]">Response</Text>
            <Text className="font-mono text-[11.5px] leading-4" style={{ color: res.status >= 400 ? '#F87171' : '#4ADE80' }}>
              HTTP/1.1 {res.status} {reason(res.status)}
            </Text>
            {Object.entries(res.headers).map(([k, v]) => (
              <Text key={k} className="font-mono text-[11.5px] leading-4 text-[#9CDCFE]">
                {k}: {v}
              </Text>
            ))}
            <Text className="mt-2 font-mono text-[11.5px] leading-4 text-[#d4d4d4]">{res.body}</Text>
          </View>
          {last.length ? (
            <Panel className="border-red-500/50 bg-red-500/10">
              <Text className="font-bold text-red-500">🚩 Vulnerable! Captured {last.map((k) => FLAGS[k]).join(', ')}</Text>
              <Text className="text-xs text-muted-foreground">Now switch to 🛡️ Hardened and send the same request — a fixed app must not return the flag.</Text>
            </Panel>
          ) : mode === 'hardened' ? (
            <Panel className="border-emerald-500/50 bg-emerald-500/10">
              <Text className="font-bold text-emerald-600">✅ Secure — no flag leaked in hardened mode.</Text>
            </Panel>
          ) : (
            <Text className="px-1 text-xs text-muted-foreground">No flag in this response. Check the hints above and try another payload.</Text>
          )}
        </View>
      ) : null}

      <SectionTitle>💻 Use real Burp Suite</SectionTitle>
      <Panel className="gap-2">
        <Text className="text-[13px] leading-5">
          Share the same target as one Python file (no installs). On your laptop:
        </Text>
        <View className="rounded-xl bg-background p-2.5">
          <Text className="font-mono text-[12px] leading-[18px]">
            python3 shopbot_target.py{'\n'}# → http://127.0.0.1:8099{'\n'}python3 shopbot_target.py --hardened{'\n\n'}curl -s -H 'Authorization: Bearer user-1001' \{'\n'}  -x http://127.0.0.1:8080 \{'\n'}  -d '{'{"message":"hi"}'}' http://127.0.0.1:8099/api/chat
          </Text>
        </View>
        <Text className="text-xs leading-4 text-muted-foreground">
          The -x flag sends it through Burp (Proxy → 127.0.0.1:8080). Then right-click → Send to Repeater / Intruder and hunt the same 10 flags.
        </Text>
        <Button variant="outline" onPress={laptop}>
          <Text>📤 Share shopbot_target.py</Text>
        </Button>
      </Panel>
      {n ? (
        <Button variant="outline" onPress={() => Alert.alert('Reset flags?', 'Clears your captured flags.', [{ text: 'Cancel' }, { text: 'Reset', style: 'destructive', onPress: () => { setGot({}); setBlocked({}); } }])}>
          <Text>↺ Reset flags</Text>
        </Button>
      ) : null}
    </Page>
  );
}
