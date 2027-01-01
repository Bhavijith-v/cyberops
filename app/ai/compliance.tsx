import { Badge, Chip, Panel } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { CHAPTERS } from '@/lib/ai-checklist';
import { FRAMEWORKS, MAP, OWASP } from '@/lib/ai-compliance';
import { router } from 'expo-router';
import * as React from 'react';
import { Pressable, View } from 'react-native';

type F = keyof typeof FRAMEWORKS;
const COLOR: Record<F, string> = { owasp: '#EF4444', atlas: '#6366F1', nist: '#0EA5E9', euai: '#F59E0B' };

/** Compliance map: each chapter linked to OWASP LLM Top 10, MITRE ATLAS, NIST AI RMF and the EU AI Act. */
export default function Compliance() {
  const [f, setF] = React.useState<F | 'all'>('all');
  const [owasp, setOwasp] = React.useState<string | null>(null);
  const list = CHAPTERS.filter((c) => MAP[c.id] && (!owasp || MAP[c.id].owasp.includes(owasp)));
  const keys = (f === 'all' ? Object.keys(FRAMEWORKS) : [f]) as F[];

  return (
    <Page title="⚖️ Compliance map">
      <Text className="px-1 text-[13px] leading-5 text-muted-foreground">
        Where each chapter fits in the main AI security frameworks — handy for reports. Reference mapping; check the current framework text for audits.
      </Text>
      <View className="flex-row flex-wrap gap-2">
        <Chip label="All frameworks" active={f === 'all'} onPress={() => setF('all')} />
        {(Object.keys(FRAMEWORKS) as F[]).map((k) => (
          <Chip key={k} label={`${FRAMEWORKS[k].emoji} ${FRAMEWORKS[k].name}`} active={f === k} onPress={() => setF(k)} />
        ))}
      </View>

      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">🛡️ OWASP LLM Top 10 — tap to filter</Text>
        <View className="flex-row flex-wrap" style={{ gap: 6 }}>
          {Object.entries(OWASP).map(([k, v]) => {
            const n = CHAPTERS.filter((c) => MAP[c.id]?.owasp.includes(k)).length;
            const on = owasp === k;
            return (
              <Pressable
                key={k}
                onPress={() => setOwasp(on ? null : k)}
                style={{ width: '48.5%', borderColor: on ? COLOR.owasp : 'rgba(148,163,184,0.25)', backgroundColor: on ? COLOR.owasp + '22' : undefined }}
                className="rounded-xl border p-2 active:opacity-70">
                <Text className="text-[11px] font-bold" style={{ color: COLOR.owasp }}>
                  {k} · {n} ch.
                </Text>
                <Text className="text-[12px] leading-4" numberOfLines={2}>
                  {v}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </Panel>

      <View className="gap-2.5">
        {list.map((c) => {
          const m = MAP[c.id];
          return (
            <Pressable
              key={c.id}
              onPress={() => router.push({ pathname: '/ai/chapter/[ch]', params: { ch: c.id } })}
              className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-70">
              <Text className="text-[14.5px] font-bold">
                {c.emoji} {c.id} · {c.title}
              </Text>
              {keys.map((k) => (
                <View key={k} className="gap-1">
                  <Text className="text-[10.5px] font-bold uppercase tracking-widest" style={{ color: COLOR[k] }}>
                    {FRAMEWORKS[k].emoji} {FRAMEWORKS[k].name}
                  </Text>
                  <View className="flex-row flex-wrap gap-1.5">
                    {m[k].map((x) => (
                      <Badge key={x} label={k === 'owasp' ? `${x} ${OWASP[x]}` : x} color={COLOR[k]} />
                    ))}
                  </View>
                </View>
              ))}
            </Pressable>
          );
        })}
      </View>
    </Page>
  );
}
