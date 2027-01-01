import { Badge } from '@/components/kit';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { AUTO_META, autoFor, type AutoLevel } from '@/lib/ai-auto';
import { burpFor } from '@/lib/ai-burp';
import { LEVEL_COLOR, type Level, type Req, VERDICT, type Verdict } from '@/lib/ai-checklist';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

export type AiFilter = {
  q: string;
  status: 'all' | 'open' | Verdict;
  lvl: 0 | Level;
  auto: 'all' | AutoLevel;
  burp: boolean;
  scope: 'all' | 'std' | 'extra';
};
export const EMPTY_FILTER: AiFilter = { q: '', status: 'all', lvl: 0, auto: 'all', burp: false, scope: 'all' };
export const filterActive = (f: AiFilter, withScope = true) =>
  !!f.q.trim() || f.status !== 'all' || f.lvl !== 0 || f.auto !== 'all' || f.burp || (withScope && f.scope !== 'all');

export function matchReq(r: Req, f: AiFilter, verdict: (id: string) => Verdict | undefined) {
  const v = verdict(r.id);
  if (f.status === 'open' && v) return false;
  if (f.status !== 'all' && f.status !== 'open' && v !== f.status) return false;
  if (f.lvl && r.lvl !== f.lvl) return false;
  if (f.scope === 'std' && !r.id.startsWith('C')) return false;
  if (f.scope === 'extra' && !r.id.startsWith('X')) return false;
  if (f.auto !== 'all' && autoFor(r).level !== f.auto) return false;
  if (f.burp && !burpFor(r)) return false;
  const q = f.q.trim().toLowerCase();
  if (q && !`${r.id} ${r.text} ${r.plain} ${r.risk.vector}`.toLowerCase().includes(q)) return false;
  return true;
}

function Pill({ label, on, color = '#6366F1', onPress }: { label: string; on: boolean; color?: string; onPress: () => void }) {
  return (
    <Pressable
      onPress={onPress}
      style={{ borderColor: on ? color : 'rgba(148,163,184,0.3)', backgroundColor: on ? color + '22' : 'transparent' }}
      className="rounded-full border px-3 py-1.5 active:opacity-70">
      <Text style={{ fontSize: 12, fontWeight: on ? '700' : '500', color: on ? color : undefined }}>{label}</Text>
    </Pressable>
  );
}

function Row({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <View className="gap-1.5">
      <Text className="text-[10.5px] font-bold uppercase tracking-widest text-muted-foreground">{title}</Text>
      <View className="flex-row flex-wrap" style={{ gap: 6 }}>
        {children}
      </View>
    </View>
  );
}

/** Search + filter chips for AI pentest test cases. */
export function AiFilterBar({ f, set, showScope = true, count }: { f: AiFilter; set: (f: AiFilter) => void; showScope?: boolean; count?: number }) {
  const [open, setOpen] = React.useState(false);
  const active = filterActive(f, showScope);
  const up = (p: Partial<AiFilter>) => set({ ...f, ...p });
  return (
    <View className="gap-2 rounded-2xl border border-border bg-card p-3">
      <View className="flex-row items-center gap-2">
        <View className="flex-1">
          <Input placeholder="🔎 Search test cases (e.g. injection, C2.1, token)" value={f.q} onChangeText={(q) => up({ q })} autoCapitalize="none" />
        </View>
        <Pressable onPress={() => setOpen((o) => !o)} className="rounded-xl border border-border px-3 py-2.5 active:opacity-70" style={active ? { borderColor: '#6366F1', backgroundColor: '#6366F122' } : undefined}>
          <Text className="text-[13px] font-semibold">⚙️ {open ? 'Hide' : 'Filters'}</Text>
        </Pressable>
      </View>
      {open ? (
        <View className="gap-2.5">
          <Row title="Status">
            <Pill label="All" on={f.status === 'all'} onPress={() => up({ status: 'all' })} />
            <Pill label="○ Open" on={f.status === 'open'} color="#64748B" onPress={() => up({ status: 'open' })} />
            {(['pass', 'fail', 'na'] as Verdict[]).map((v) => (
              <Pill key={v} label={`${VERDICT[v].emoji} ${VERDICT[v].label}`} on={f.status === v} color={VERDICT[v].color} onPress={() => up({ status: v })} />
            ))}
          </Row>
          <Row title="Level">
            <Pill label="All" on={!f.lvl} onPress={() => up({ lvl: 0 })} />
            {([1, 2, 3] as Level[]).map((l) => (
              <Pill key={l} label={`L${l}`} on={f.lvl === l} color={LEVEL_COLOR[l]} onPress={() => up({ lvl: l })} />
            ))}
          </Row>
          <Row title="Automation">
            <Pill label="All" on={f.auto === 'all'} onPress={() => up({ auto: 'all' })} />
            {(['full', 'partial', 'manual'] as AutoLevel[]).map((a) => (
              <Pill key={a} label={`${AUTO_META[a].emoji} ${a}`} on={f.auto === a} color={AUTO_META[a].color} onPress={() => up({ auto: a })} />
            ))}
          </Row>
          <Row title="More">
            <Pill label="🕷️ Has Burp test" on={f.burp} color="#F97316" onPress={() => up({ burp: !f.burp })} />
            {showScope ? (
              <>
                <Pill label="📘 Standard C1–C12" on={f.scope === 'std'} onPress={() => up({ scope: f.scope === 'std' ? 'all' : 'std' })} />
                <Pill label="🧪 Extra X1–X13" on={f.scope === 'extra'} onPress={() => up({ scope: f.scope === 'extra' ? 'all' : 'extra' })} />
              </>
            ) : null}
          </Row>
        </View>
      ) : null}
      {active ? (
        <View className="flex-row items-center justify-between">
          <Text className="text-xs text-muted-foreground">{count ?? 0} matching test cases</Text>
          <Pressable onPress={() => set({ ...EMPTY_FILTER })} className="active:opacity-70">
            <Text className="text-xs font-semibold text-primary">✕ Clear filters</Text>
          </Pressable>
        </View>
      ) : null}
    </View>
  );
}

/** A compact tile for one test case (used in filtered results). */
export function ReqTile({ r, v, n }: { r: Req; v?: Verdict; n?: number }) {
  const a = autoFor(r);
  return (
    <Pressable
      onPress={() => router.push({ pathname: '/ai/[id]', params: { id: r.id } })}
      style={{ width: '48.5%', borderColor: v ? VERDICT[v].color + '88' : 'rgba(148,163,184,0.25)' }}
      className="gap-1.5 rounded-2xl border bg-card p-3 active:opacity-70">
      <View className="flex-row items-center justify-between">
        <Text className="text-[11px] font-bold text-primary">🧪 {n ? `Test ${n}` : r.id.split('.')[0]}</Text>
        <Text className="text-sm">{v ? VERDICT[v].emoji : '○'}</Text>
      </View>
      <View className="flex-row items-center gap-1.5">
        <Text className="text-[11px] font-semibold text-muted-foreground">{r.id}</Text>
        <Badge label={`L${r.lvl}`} color={LEVEL_COLOR[r.lvl]} />
      </View>
      <Text className="text-[13px] font-semibold leading-[18px]" numberOfLines={4}>
        {r.text}
      </Text>
      <View className="mt-auto flex-row flex-wrap gap-1">
        {r.script ? <Text className="text-[11px]">🧪</Text> : null}
        {burpFor(r) ? <Text className="text-[11px]">🕷️</Text> : null}
        <Text className="text-[10.5px] font-semibold" style={{ color: AUTO_META[a.level].color }}>
          {AUTO_META[a.level].emoji} {a.level}
        </Text>
      </View>
    </Pressable>
  );
}
