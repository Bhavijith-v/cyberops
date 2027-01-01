import { BurpView } from '@/components/burp-view';
import { CircuitView } from '@/components/circuit';
import { Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { Textarea } from '@/components/ui/textarea';
import type { BurpView as BV, HttpMsg } from '@/lib/ai-burp';
import { TV, type TVerdict, useTrackState } from '@/lib/track-state';
import { findItem, type Http } from '@/lib/tracks';
import * as Clipboard from 'expo-clipboard';
import * as Haptics from 'expo-haptics';
import { router, useLocalSearchParams } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const msg = (raw: string, seed: number): HttpMsg => {
  const lines = raw.split('\n');
  return { status: lines[0], lines, bytes: raw.length, ms: 120 + (seed % 700) };
};
const toBurp = (h: Http, seed: number): BV => ({
  tool: h.tool ?? 'Repeater',
  host: (h.req.match(/^Host:\s*(.+)$/m)?.[1] ?? 'app.example').trim(),
  req: msg(h.req, seed),
  vuln: msg(h.vuln, seed + 311),
  secure: msg(h.secure, seed + 97),
  grep: h.grep,
});

type Part = 'learn' | 'steps' | 'cmds' | 'burp' | 'practice' | 'verdict' | 'notes';

/** One test case (pentest tracks) or lesson (electronics), split into focused parts. */
export default function TrackItem() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const f = findItem(id);
  const { st, patch } = useTrackState(f?.t.id ?? 'web');
  const [part, setPart] = React.useState<Part | 'all'>('learn');
  const [copied, setCopied] = React.useState('');
  if (!f) return <Page title="Not found"><Text>Not found.</Text></Page>;
  const { t, ch, item: it } = f;
  const learn = t.kind === 'learn';
  const s = st[it.id] ?? {};
  const ticks = s.ticks ?? [];
  const seed = [...it.id].reduce((a, c) => a * 31 + c.charCodeAt(0), 7) >>> 0;
  const all = t.chapters.flatMap((c) => c.items);
  const idx = all.findIndex((x) => x.id === it.id);
  const nextItem = all[idx + 1];

  const PARTS: { k: Part; e: string; label: string; c: string; has: boolean }[] = [
    { k: 'learn', e: '📖', label: 'Learn', c: '#6366F1', has: true },
    { k: 'steps', e: learn ? '🧭' : '🔍', label: learn ? 'How it works' : 'Steps', c: '#0EA5E9', has: true },
    { k: 'cmds', e: '💻', label: learn ? 'Code' : 'Commands', c: '#14B8A6', has: !!it.cmds?.length },
    { k: 'burp', e: '🕷️', label: 'Burp', c: '#F97316', has: !!it.http },
    { k: 'practice', e: '🏋️', label: 'Practical', c: '#DC2626', has: true },
    { k: 'verdict', e: learn ? '🎓' : '🎯', label: learn ? 'Done' : 'Pass / Fail', c: '#F59E0B', has: true },
    { k: 'notes', e: '📝', label: 'Notes', c: '#EC4899', has: true },
  ];
  const parts = PARTS.filter((p) => p.has);
  const show = (k: Part) => part === 'all' || part === k;
  const copy = async (x: string) => {
    await Clipboard.setStringAsync(x);
    Haptics.selectionAsync().catch(() => {});
    setCopied(x);
  };
  const setV = (v: TVerdict) => {
    Haptics.selectionAsync().catch(() => {});
    patch(it.id, { s: s.s === v ? undefined : v });
  };
  const tick = (i: number) => patch(it.id, { ticks: ticks.includes(i) ? ticks.filter((x) => x !== i) : [...ticks, i] });
  const pi = parts.findIndex((p) => p.k === part);

  return (
    <Page title={`${it.id} · ${it.title}`}>
      <Pressable onPress={() => router.push({ pathname: '/track/chapter/[ch]', params: { ch: ch.id } })}>
        <Text className="px-1 text-xs font-semibold text-primary">{t.emoji} {t.title} › {ch.emoji} {ch.title}</Text>
      </Pressable>
      <Text className="px-1 text-[19px] font-bold leading-6">{it.title}</Text>
      {s.s ? <Text className="px-1 text-xs font-bold" style={{ color: TV[s.s].color }}>{TV[s.s].emoji} {TV[s.s].label}</Text> : null}

      <View className="flex-row flex-wrap gap-2">
        {parts.map((p) => (
          <Pressable key={p.k} onPress={() => setPart(p.k)} style={{ width: '31.5%', borderColor: p.c + (part === p.k ? 'ff' : '55'), backgroundColor: p.c + (part === p.k ? '30' : '10') }} className="items-center gap-0.5 rounded-xl border py-2 active:opacity-70">
            <Text className="text-lg">{p.e}</Text>
            <Text className="text-[11.5px] font-semibold">{p.label}</Text>
          </Pressable>
        ))}
      </View>
      <Pressable onPress={() => setPart('all')} className="items-center py-1"><Text className="text-xs text-primary">{part === 'all' ? 'Showing everything' : '📜 Show everything'}</Text></Pressable>

      {show('learn') && (
        <>
          {it.circuit ? <CircuitView c={it.circuit} /> : null}
          <Panel>
            <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">📖 What this means</Text>
            <Text className="text-[15px] leading-[22px]">{it.plain}</Text>
          </Panel>
          <Panel>
            <Text className="text-[11px] font-bold uppercase tracking-widest text-red-500">{learn ? '🌍 Where you meet it' : '⚠️ Why it matters'}</Text>
            <Text className="text-[14px] leading-[21px]">{it.why}</Text>
          </Panel>
          {it.formula ? (
            <View className="items-center rounded-2xl border border-amber-400/50 bg-amber-400/10 p-4">
              <Text className="text-[11px] font-bold uppercase tracking-widest text-amber-600">Key formula</Text>
              <Text className="mt-1 text-center font-mono text-[17px] font-bold">{it.formula}</Text>
            </View>
          ) : null}
          {it.example ? (
            <Panel>
              <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">✏️ Worked example</Text>
              <Text className="text-[14px] leading-[21px]">{it.example}</Text>
            </Panel>
          ) : null}
        </>
      )}

      {show('steps') && (
        <>
          <SectionTitle>{learn ? '🧭 How it works' : '🔍 Test steps'}</SectionTitle>
          <Panel>
            {it.steps.map((x, n) => (
              <View key={n} className="flex-row gap-3 pb-2">
                <View className="size-7 items-center justify-center rounded-full bg-primary"><Text className="text-xs font-bold text-primary-foreground">{n + 1}</Text></View>
                <Text className="flex-1 pt-1 text-[14px] leading-5">{x}</Text>
              </View>
            ))}
          </Panel>
        </>
      )}

      {show('cmds') && it.cmds?.length ? (
        <>
          <SectionTitle>{learn ? '💻 Code & output' : '💻 Commands & output'}</SectionTitle>
          {it.cmds.map((c) => (
            <View key={c.cmd} className="gap-1.5">
              <Text className="px-1 text-[12.5px] font-semibold">{c.label}</Text>
              <Pressable onPress={() => copy(c.cmd)} className="rounded-xl bg-[#0B1220] p-3 active:opacity-80">
                <Text className="font-mono text-[11.5px] leading-4 text-[#A5F3FC]">{learn && c.cmd.includes('\n') ? c.cmd : `$ ${c.cmd}`}</Text>
                <Text className="mt-1 text-right text-[10px] text-slate-400">{copied === c.cmd ? '✅ copied' : 'tap to copy'}</Text>
              </Pressable>
              <View className="rounded-xl border border-emerald-500/30 bg-[#05130D] p-3">
                <Text className="mb-1 text-[10px] font-bold uppercase tracking-widest text-emerald-400">▶️ Example output</Text>
                <Text className="font-mono text-[11.5px] leading-4 text-[#D1FAE5]">{c.out}</Text>
              </View>
            </View>
          ))}
        </>
      ) : null}

      {show('burp') && it.http ? (
        <>
          <SectionTitle>🕷️ Burp Suite · {it.http.tool ?? 'Repeater'}</SectionTitle>
          <BurpView v={toBurp(it.http, seed)} />
          <Text className="px-1 text-[11px] text-muted-foreground">Sample traffic for learning. Toggle Vulnerable / Secure to compare responses.</Text>
        </>
      ) : null}

      {show('practice') && (
        <>
          <SectionTitle>🏋️ Practical</SectionTitle>
          {it.parts?.length ? (
            <Panel>
              <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">🧰 You need</Text>
              <Text className="text-[13.5px] leading-5">{it.parts.join(' · ')}</Text>
            </Panel>
          ) : null}
          <Panel className="gap-1">
            <View className="flex-row items-center justify-between">
              <Text className="text-[11px] font-bold uppercase tracking-widest text-red-500">{learn ? 'Experiment' : 'Hands-on lab'}</Text>
              <Text className="text-xs font-semibold" style={{ color: ticks.length >= it.practice.length ? '#10B981' : undefined }}>
                {ticks.length >= it.practice.length ? '🏅 Practised' : `${ticks.length}/${it.practice.length}`}
              </Text>
            </View>
            {it.practice.map((x, n) => {
              const on = ticks.includes(n);
              return (
                <Pressable key={n} onPress={() => tick(n)} className="flex-row gap-2.5 py-1.5 active:opacity-60">
                  <Text className="text-base">{on ? '✅' : '⬜'}</Text>
                  <Text className="flex-1 text-[13.5px] leading-5" style={on ? { opacity: 0.55, textDecorationLine: 'line-through' } : undefined}>{x}</Text>
                </Pressable>
              );
            })}
          </Panel>
        </>
      )}

      {show('verdict') && (
        <>
          <SectionTitle>{learn ? '🎓 Mark as learned' : '🎯 Pass / Fail'}</SectionTitle>
          {!learn ? (
            <>
              {it.pass ? <Panel className="border-emerald-500/40"><Text className="text-[11px] font-bold uppercase tracking-widest text-emerald-600">✅ Secure when</Text><Text className="text-[14px] leading-5">{it.pass}</Text></Panel> : null}
              {it.fail && it.fail !== '—' ? <Panel className="border-red-500/40"><Text className="text-[11px] font-bold uppercase tracking-widest text-red-500">❌ Vulnerable when</Text><Text className="text-[14px] leading-5">{it.fail}</Text></Panel> : null}
              {it.fix ? <Panel><Text className="text-[11px] font-bold uppercase tracking-widest text-primary">🛠️ Fix</Text><Text className="text-[14px] leading-5">{it.fix}</Text></Panel> : null}
            </>
          ) : null}
          <View className="flex-row gap-2">
            {(learn ? (['done'] as TVerdict[]) : (['pass', 'fail', 'na'] as TVerdict[])).map((v) => (
              <Pressable key={v} onPress={() => setV(v)} style={{ borderColor: TV[v].color, backgroundColor: s.s === v ? TV[v].color : 'transparent' }} className="flex-1 items-center rounded-xl border py-3 active:opacity-70">
                <Text className="font-bold" style={{ color: s.s === v ? '#fff' : TV[v].color }}>{TV[v].emoji} {TV[v].label}</Text>
              </Pressable>
            ))}
          </View>
        </>
      )}

      {show('notes') && (
        <>
          <SectionTitle>📝 Notes</SectionTitle>
          <Textarea placeholder={learn ? 'What did you measure? What surprised you?' : 'Evidence, payloads, affected URLs…'} value={s.note ?? ''} onChangeText={(x) => patch(it.id, { note: x })} className="min-h-28" />
        </>
      )}

      {part !== 'all' && pi < parts.length - 1 ? (
        <Pressable onPress={() => setPart(parts[pi + 1].k)} className="items-center rounded-2xl bg-primary py-3 active:opacity-80">
          <Text className="font-bold text-primary-foreground">Next: {parts[pi + 1].e} {parts[pi + 1].label} ›</Text>
        </Pressable>
      ) : nextItem ? (
        <Pressable onPress={() => router.replace({ pathname: '/track/item/[id]', params: { id: nextItem.id } })} className="items-center rounded-2xl border border-border bg-card py-3 active:opacity-80">
          <Text className="font-bold">Next {learn ? 'lesson' : 'test case'}: {nextItem.id} ›</Text>
        </Pressable>
      ) : null}
    </Page>
  );
}
