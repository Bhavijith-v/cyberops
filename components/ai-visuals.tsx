// Graphics for the AI Pentest tab: status ring, data-pipeline diagram, attack flow.
import { Text } from '@/components/ui/text';
import { ACCENT } from '@/lib/brand';
import { type Stage, VERDICT } from '@/lib/ai-checklist';
import * as React from 'react';
import { View } from 'react-native';
import Svg, { Circle, Defs, G, Line, Marker, Path, Rect, Text as SvgText } from 'react-native-svg';

/** Donut showing pass / fail / N/A / open counts. */
export function StatusRing({
  pass,
  fail,
  na,
  total,
  size = 112,
}: {
  pass: number;
  fail: number;
  na: number;
  total: number;
  size?: number;
}) {
  const r = 42;
  const C = 2 * Math.PI * r;
  const segs = [
    { n: pass, c: VERDICT.pass.color },
    { n: fail, c: VERDICT.fail.color },
    { n: na, c: '#94A3B8' },
  ];
  let off = 0;
  const done = pass + fail + na;
  return (
    <View style={{ width: size, height: size }}>
      <Svg width={size} height={size} viewBox="0 0 100 100">
        <Circle cx={50} cy={50} r={r} stroke="rgba(255,255,255,0.22)" strokeWidth={10} fill="none" />
          {segs.map((s, i) => {
            if (!s.n || !total) return null;
            const len = (s.n / total) * C;
            const el = (
              <Circle
                key={i}
                cx={50}
                cy={50}
                r={r}
                stroke={s.c}
                strokeWidth={10}
                fill="none"
                strokeDasharray={`${len} ${C - len}`}
                strokeDashoffset={C / 4 - off}
              />
            );
            off += len;
            return el;
          })}
      </Svg>
      <View className="absolute inset-0 items-center justify-center">
        <Text className="text-2xl font-extrabold text-white">
          {total ? Math.round((done / total) * 100) : 0}%
        </Text>
        <Text className="text-[10px] font-semibold uppercase tracking-widest text-white/75">assessed</Text>
      </View>
    </View>
  );
}

export function RingLegend({ pass, fail, na, open }: { pass: number; fail: number; na: number; open: number }) {
  const items = [
    { l: 'Pass', n: pass, c: VERDICT.pass.color },
    { l: 'Fail', n: fail, c: VERDICT.fail.color },
    { l: 'N/A', n: na, c: '#94A3B8' },
    { l: 'Open', n: open, c: 'rgba(255,255,255,0.35)' },
  ];
  return (
    <View className="gap-1.5">
      {items.map((i) => (
        <View key={i.l} className="flex-row items-center gap-2">
          <View style={{ width: 10, height: 10, borderRadius: 3, backgroundColor: i.c }} />
          <Text className="w-10 text-[13px] text-white/85">{i.l}</Text>
          <Text className="text-[13px] font-bold text-white">{i.n}</Text>
        </View>
      ))}
    </View>
  );
}

const STAGES: { key: Stage | 'model'; emoji: string; title: string; tag: string; attack: string }[] = [
  { key: 'sources', emoji: '🗄️', title: 'Data sources', tag: 'C1.1', attack: 'Tamper' },
  { key: 'labels', emoji: '🏷️', title: 'Labeling', tag: 'C1.2', attack: 'Flip labels' },
  { key: 'quality', emoji: '🛡️', title: 'Quality gate', tag: 'C1.3', attack: 'Poison' },
  { key: 'model', emoji: '🧠', title: 'Model', tag: 'Output', attack: '' },
];

/** The training-data pipeline, with the attack on each stage. `focus` highlights one stage. */
export function PipelineDiagram({ focus }: { focus?: Stage }) {
  const W = 340;
  const boxW = 72;
  const gap = (W - boxW * 4) / 3;
  const y = 70;
  const h = 62;
  return (
    <Svg width="100%" height={undefined} viewBox={`0 0 ${W} 150`} style={{ aspectRatio: W / 150 }}>
      <Defs>
        <Marker id="ar" viewBox="0 0 10 10" refX={8} refY={5} markerWidth={6} markerHeight={6} orient="auto">
          <Path d="M0,0 L10,5 L0,10 z" fill={ACCENT} />
        </Marker>
        <Marker id="ar-red" viewBox="0 0 10 10" refX={8} refY={5} markerWidth={6} markerHeight={6} orient="auto">
          <Path d="M0,0 L10,5 L0,10 z" fill="#EF4444" />
        </Marker>
      </Defs>
      {STAGES.map((s, i) => {
        const x = i * (boxW + gap);
        const on = !focus || focus === s.key;
        const isModel = s.key === 'model';
        return (
          <G key={s.key} opacity={on || isModel ? 1 : 0.38}>
            {s.attack ? (
              <>
                <SvgText x={x + boxW / 2} y={14} fontSize={13} textAnchor="middle">
                  🦹
                </SvgText>
                <SvgText x={x + boxW / 2} y={30} fontSize={9} fontWeight="700" fill="#F87171" textAnchor="middle">
                  {s.attack}
                </SvgText>
                <Line
                  x1={x + boxW / 2}
                  y1={35}
                  x2={x + boxW / 2}
                  y2={y - 3}
                  stroke="#EF4444"
                  strokeWidth={1.5}
                  strokeDasharray="3 3"
                  markerEnd="url(#ar-red)"
                />
              </>
            ) : null}
            <Rect
              x={x}
              y={y}
              width={boxW}
              height={h}
              rx={12}
              fill={isModel ? ACCENT : focus === s.key ? '#064E3B' : '#0F1A2E'}
              stroke={focus === s.key ? ACCENT : '#1E2A44'}
              strokeWidth={focus === s.key ? 2 : 1}
            />
            <SvgText x={x + boxW / 2} y={y + 22} fontSize={16} textAnchor="middle">
              {s.emoji}
            </SvgText>
            <SvgText
              x={x + boxW / 2}
              y={y + 39}
              fontSize={9}
              fontWeight="700"
              fill={isModel ? '#022C22' : '#E2E8F0'}
              textAnchor="middle">
              {s.title}
            </SvgText>
            <SvgText
              x={x + boxW / 2}
              y={y + 52}
              fontSize={8.5}
              fontWeight="600"
              fill={isModel ? '#064E3B' : '#6EE7B7'}
              textAnchor="middle">
              {s.tag}
            </SvgText>
            {i < 3 && (
              <Line
                x1={x + boxW + 2}
                y1={y + h / 2}
                x2={x + boxW + gap - 3}
                y2={y + h / 2}
                stroke={ACCENT}
                strokeWidth={2}
                markerEnd="url(#ar)"
              />
            )}
          </G>
        );
      })}
      <SvgText x={W / 2} y={146} fontSize={8.5} fill="#94A3B8" textAnchor="middle">
        Data flows left to right · each control blocks the attack above it
      </SvgText>
    </Svg>
  );
}

/** Threat model as three linked cards: actor → vector → impact. */
export function AttackFlow({ actor, vector, impact }: { actor: string; vector: string; impact: string }) {
  const steps = [
    { e: '🦹', t: 'Threat actor', v: actor, c: '#F59E0B' },
    { e: '🎯', t: 'Attack vector', v: vector, c: '#F97316' },
    { e: '💥', t: 'Impact', v: impact, c: '#EF4444' },
  ];
  return (
    <View className="gap-0">
      {steps.map((s, i) => (
        <View key={s.t}>
          <View
            className="flex-row items-center gap-3 rounded-2xl border p-3"
            style={{ borderColor: s.c + '55', backgroundColor: s.c + '14' }}>
            <View
              className="size-10 items-center justify-center rounded-xl"
              style={{ backgroundColor: s.c + '26' }}>
              <Text className="text-lg">{s.e}</Text>
            </View>
            <View className="flex-1">
              <Text style={{ color: s.c }} className="text-[11px] font-bold uppercase tracking-widest">
                {s.t}
              </Text>
              <Text className="text-[14px] font-semibold leading-5">{s.v}</Text>
            </View>
          </View>
          {i < steps.length - 1 && (
            <View className="items-center py-0.5">
              <Text className="text-muted-foreground">↓</Text>
            </View>
          )}
        </View>
      ))}
    </View>
  );
}

/** A small horizontal bar split by verdict, for one section. */
export function VerdictBar({ pass, fail, na, total }: { pass: number; fail: number; na: number; total: number }) {
  const w = (n: number) => `${total ? (n / total) * 100 : 0}%` as const;
  return (
    <View className="h-2 flex-row overflow-hidden rounded-full bg-muted">
      <View style={{ width: w(pass), backgroundColor: VERDICT.pass.color }} />
      <View style={{ width: w(fail), backgroundColor: VERDICT.fail.color }} />
      <View style={{ width: w(na), backgroundColor: '#64748B' }} />
    </View>
  );
}
