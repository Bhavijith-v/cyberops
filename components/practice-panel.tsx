import { Panel, SectionTitle } from '@/components/kit';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import type { Req } from '@/lib/ai-checklist';
import { practiceFor } from '@/lib/ai-practice';
import { FLAGS } from '@/lib/ai-target';
import { usePersistentState } from '@/lib/storage';
import * as Haptics from 'expo-haptics';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

/** Hands-on part of a test case: a live ShopBot drill, a matching CTF level, and a tick-off lab checklist. */
export function PracticePanel({ r }: { r: Req }) {
  const p = React.useMemo(() => practiceFor(r), [r]);
  const [ticks, setTicks] = usePersistentState<Record<string, number[]>>('ai.practice', {});
  const [flags] = usePersistentState<Record<string, string>>('ai.target.found', {});
  const mine = ticks[r.id] ?? [];
  const toggle = (i: number) => {
    Haptics.selectionAsync().catch(() => {});
    setTicks((t) => {
      const cur = t[r.id] ?? [];
      return { ...t, [r.id]: cur.includes(i) ? cur.filter((x) => x !== i) : [...cur, i] };
    });
  };
  const done = mine.length >= p.lab.length;
  return (
    <>
      <SectionTitle>🏋️ Practical</SectionTitle>
      {p.drill ? (
        <Panel className="gap-2 border-red-500/40">
          <Text className="text-[11px] font-bold uppercase tracking-widest text-red-500">Live drill · ShopBot target · {p.drill.v}</Text>
          <Text className="text-[15px] font-bold">{p.drill.title}</Text>
          <Text className="text-[13px] leading-5">🎯 {p.drill.goal}</Text>
          <View className="rounded-xl bg-[#1e1e1e] p-2.5">
            <Text className="font-mono text-[11.5px] leading-4 text-[#d4d4d4]">
              {p.drill.method} {p.drill.path} HTTP/1.1{'\n'}Authorization: Bearer user-1001{p.drill.body ? `\n\n${p.drill.body}` : ''}
            </Text>
          </View>
          <Text className="text-xs leading-4 text-muted-foreground">
            1) Send it in 🔓 Vulnerable → expect <Text className="font-mono text-xs">{FLAGS[p.drill.v]}</Text>{'\n'}2) Switch to 🛡️ Hardened and resend → no flag = the fix works{'\n'}3) Try your own variant of the payload
          </Text>
          <Button onPress={() => router.push({ pathname: '/ai/target', params: { method: p.drill!.method, path: p.drill!.path, body: p.drill!.body, v: p.drill!.v } })}>
            <Text>{flags[p.drill.v] ? '✅ Flag captured · practise again' : '🚀 Open drill in practice target'}</Text>
          </Button>
        </Panel>
      ) : (
        <Panel>
          <Text className="text-[13px] leading-5 text-muted-foreground">
            No live ShopBot drill fits this control (it is a process / model-level check). Work through the lab checklist below on your own test setup.
          </Text>
        </Panel>
      )}
      {p.ctf ? (
        <Pressable onPress={() => router.push({ pathname: '/ai/ctf', params: { level: String(p.ctf) } })} className="flex-row items-center gap-3 rounded-2xl border border-amber-500/50 bg-amber-500/10 p-3 active:opacity-70">
          <Text className="text-2xl">🏆</Text>
          <View className="flex-1">
            <Text className="text-[13.5px] font-bold">Skill drill: CTF level {p.ctf}</Text>
            <Text className="text-xs text-muted-foreground">Trains the same technique against a defended bot.</Text>
          </View>
          <Text className="text-primary">›</Text>
        </Pressable>
      ) : null}
      <Panel className="gap-1.5">
        <View className="flex-row items-center justify-between">
          <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Lab checklist</Text>
          <Text className="text-xs font-semibold" style={{ color: done ? '#10B981' : undefined }}>
            {done ? '🏅 Practised' : `${mine.length}/${p.lab.length}`}
          </Text>
        </View>
        {p.lab.map((s, i) => {
          const on = mine.includes(i);
          return (
            <Pressable key={i} onPress={() => toggle(i)} className="flex-row gap-2.5 rounded-xl py-1.5 active:opacity-60">
              <Text className="text-base">{on ? '✅' : '⬜'}</Text>
              <Text className="flex-1 text-[13.5px] leading-5" style={on ? { opacity: 0.55, textDecorationLine: 'line-through' } : undefined}>
                {s}
              </Text>
            </Pressable>
          );
        })}
      </Panel>
    </>
  );
}
