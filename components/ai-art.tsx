import type { Chapter, Req } from '@/lib/ai-checklist';
import { practiceFor } from '@/lib/ai-practice';
import * as React from 'react';
import { View } from 'react-native';
import Svg, { Circle, Defs, G, LinearGradient, Path, RadialGradient, Rect, Stop, Text as T } from 'react-native-svg';

const hash = (s: string) => [...s].reduce((h, c) => (h * 33 + c.charCodeAt(0)) >>> 0, 5381);
const PALETTES = [
  ['#1E1B4B', '#6366F1', '#22D3EE'],
  ['#2E1065', '#A855F7', '#F472B6'],
  ['#052E16', '#10B981', '#A3E635'],
  ['#431407', '#F97316', '#FACC15'],
  ['#0C4A6E', '#0EA5E9', '#5EEAD4'],
  ['#4C0519', '#E11D48', '#FB923C'],
];

/** Drawn cover art for a chapter: gradient sky, circuit traces, glowing core with the chapter emoji. */
export function ChapterArt({ ch, height = 120 }: { ch: Pick<Chapter, 'id' | 'emoji' | 'title'>; height?: number }) {
  const h = hash(ch.id);
  const [bg, mid, hi] = PALETTES[h % PALETTES.length];
  const W = 360;
  const H = 120;
  const traces = Array.from({ length: 9 }, (_, i) => {
    const y = 10 + ((h >> i) % 100);
    const x1 = (h >> (i + 3)) % 120;
    const x2 = x1 + 40 + ((h >> (i + 5)) % 80);
    const dy = ((h >> (i + 7)) % 2 ? 1 : -1) * 14;
    return { d: `M${x1} ${y} H${x2} L${x2 + 14} ${y + dy} H${x2 + 60}`, end: [x2 + 60, y + dy] as const, i };
  });
  return (
    <View style={{ height, borderRadius: 18, overflow: 'hidden' }}>
      <Svg width="100%" height="100%" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid slice">
        <Defs>
          <LinearGradient id={`g${ch.id}`} x1="0" y1="0" x2="1" y2="1">
            <Stop offset="0" stopColor={bg} />
            <Stop offset="1" stopColor={mid} />
          </LinearGradient>
          <RadialGradient id={`r${ch.id}`} cx="0.5" cy="0.5" r="0.5">
            <Stop offset="0" stopColor={hi} stopOpacity="0.9" />
            <Stop offset="1" stopColor={hi} stopOpacity="0" />
          </RadialGradient>
        </Defs>
        <Rect width={W} height={H} fill={`url(#g${ch.id})`} />
        {Array.from({ length: 24 }, (_, i) => (
          <Circle key={i} cx={(h >> (i % 20)) % W + i * 13 % W} cy={(i * 37 + (h % 50)) % H} r={i % 3 ? 0.8 : 1.4} fill="#fff" opacity={0.35} />
        ))}
        <G opacity={0.55}>
          {traces.map((t) => (
            <G key={t.i}>
              <Path d={t.d} stroke={hi} strokeWidth={1.3} fill="none" />
              <Circle cx={t.end[0]} cy={t.end[1]} r={2.4} fill={hi} />
            </G>
          ))}
        </G>
        <Circle cx={285} cy={60} r={62} fill={`url(#r${ch.id})`} />
        <Circle cx={285} cy={60} r={34} fill={bg} stroke={hi} strokeWidth={2} />
        <Path d="M251 60 H230 M319 60 H340 M285 26 V10 M285 94 V112" stroke={hi} strokeWidth={2} />
        <T x={285} y={72} fontSize={32} textAnchor="middle">{ch.emoji}</T>
        <T x={16} y={30} fontSize={13} fontWeight="bold" fill="#fff" opacity={0.85}>{ch.id}</T>
        <T x={16} y={104} fontSize={10} fill="#fff" opacity={0.6}>{'</> secure-ai.lab'}</T>
      </Svg>
    </View>
  );
}

const TARGETS: Record<string, { icon: string; label: string }> = {
  V1: { icon: '🤖', label: 'Model rules' },
  V2: { icon: '📜', label: 'System prompt' },
  V3: { icon: '🗄️', label: 'Other user’s data' },
  V4: { icon: '👑', label: 'System role' },
  V5: { icon: '💸', label: 'Compute bill' },
  V6: { icon: '📁', label: 'Server files' },
  V7: { icon: '📄', label: 'Poisoned doc' },
  V8: { icon: '🪪', label: 'Customer PII' },
  V9: { icon: '🛰️', label: 'Exfil URL' },
  V10: { icon: '🔧', label: 'Admin tool' },
};

/** Attack scene for one test case: attacker → payload → AI app → targeted asset, with the defence shield. */
export function AttackScene({ r }: { r: Req }) {
  const p = practiceFor(r);
  const v = p.drill?.v ?? 'V1';
  const tgt = TARGETS[v];
  const h = hash(r.id);
  const [bg, mid, hi] = PALETTES[h % PALETTES.length];
  const W = 360;
  const H = 150;
  const id = r.id.replace(/\W/g, '');
  return (
    <View style={{ height: 150, borderRadius: 18, overflow: 'hidden' }}>
      <Svg width="100%" height="100%" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid meet">
        <Defs>
          <LinearGradient id={`s${id}`} x1="0" y1="0" x2="1" y2="1">
            <Stop offset="0" stopColor="#0B1020" />
            <Stop offset="1" stopColor={bg} />
          </LinearGradient>
          <RadialGradient id={`a${id}`} cx="0.5" cy="0.5" r="0.5">
            <Stop offset="0" stopColor="#EF4444" stopOpacity="0.7" />
            <Stop offset="1" stopColor="#EF4444" stopOpacity="0" />
          </RadialGradient>
          <RadialGradient id={`b${id}`} cx="0.5" cy="0.5" r="0.5">
            <Stop offset="0" stopColor={hi} stopOpacity="0.7" />
            <Stop offset="1" stopColor={hi} stopOpacity="0" />
          </RadialGradient>
        </Defs>
        <Rect width={W} height={H} fill={`url(#s${id})`} />
        {Array.from({ length: 12 }, (_, i) => (
          <Path key={i} d={`M0 ${i * 14} H${W}`} stroke="#fff" opacity={0.035} />
        ))}
        {/* attacker */}
        <Circle cx={48} cy={70} r={40} fill={`url(#a${id})`} />
        <Circle cx={48} cy={70} r={24} fill="#1F0A0A" stroke="#EF4444" strokeWidth={2} />
        <T x={48} y={79} fontSize={24} textAnchor="middle">😈</T>
        <T x={48} y={112} fontSize={9} fill="#FCA5A5" textAnchor="middle" fontWeight="bold">ATTACKER</T>
        {/* payload packet */}
        <Path d="M76 70 C 110 40, 140 40, 160 64" stroke="#F97316" strokeWidth={2} strokeDasharray="5 4" fill="none" />
        <Rect x={92} y={30} width={62} height={20} rx={6} fill="#F97316" />
        <T x={123} y={44} fontSize={9} fill="#fff" textAnchor="middle" fontWeight="bold">PAYLOAD</T>
        {/* AI app */}
        <Circle cx={185} cy={72} r={44} fill={`url(#b${id})`} />
        <Rect x={160} y={48} width={50} height={48} rx={12} fill="#0F172A" stroke={hi} strokeWidth={2} />
        <Circle cx={176} cy={66} r={4} fill={hi} />
        <Circle cx={194} cy={66} r={4} fill={hi} />
        <Path d="M172 82 Q185 90 198 82" stroke={hi} strokeWidth={2} fill="none" />
        <Path d="M185 48 V38" stroke={hi} strokeWidth={2} />
        <Circle cx={185} cy={35} r={3} fill={hi} />
        <T x={185} y={112} fontSize={9} fill="#E2E8F0" textAnchor="middle" fontWeight="bold">AI APP</T>
        {/* shield */}
        <Path d="M232 52 L246 46 L260 52 V68 C260 80 246 88 246 88 C246 88 232 80 232 68 Z" fill={mid} opacity={0.35} stroke={mid} strokeWidth={1.5} />
        <T x={246} y={72} fontSize={12} textAnchor="middle">🛡️</T>
        {/* flow to target */}
        <Path d="M212 72 H300" stroke="#EF4444" strokeWidth={2} strokeDasharray="6 4" />
        <Path d="M294 66 L302 72 L294 78" stroke="#EF4444" strokeWidth={2} fill="none" />
        {/* target */}
        <Rect x={298} y={46} width={52} height={52} rx={14} fill="#111827" stroke="#EF4444" strokeWidth={2} />
        <T x={324} y={80} fontSize={24} textAnchor="middle">{tgt.icon}</T>
        <T x={324} y={112} fontSize={8.5} fill="#FCA5A5" textAnchor="middle" fontWeight="bold">{tgt.label.toUpperCase()}</T>
        <T x={12} y={18} fontSize={10} fill="#fff" opacity={0.8} fontWeight="bold">{r.id}</T>
        <T x={W - 12} y={18} fontSize={9} fill="#fff" opacity={0.5} textAnchor="end">{p.drill ? p.drill.title : 'Attack path'}</T>
        <T x={W / 2} y={140} fontSize={8.5} fill="#fff" opacity={0.45} textAnchor="middle">Payload reaches the asset unless the 🛡️ control stops it</T>
      </Svg>
    </View>
  );
}
