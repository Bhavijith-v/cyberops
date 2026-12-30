// Diagrams for the Interview tab: one or two visual guides per day, built from small SVG primitives.
import { Text } from '@/components/ui/text';
import * as React from 'react';
import { View } from 'react-native';
import Svg, { Circle, G, Line, Path, Rect, Text as SvgText } from 'react-native-svg';

const PAL = ['#22c55e', '#38bdf8', '#a78bfa', '#f59e0b', '#f472b6', '#f87171', '#2dd4bf', '#facc15'];
const INK = '#e2e8f0';
const DIM = '#94a3b8';
const W = 340;

export type Fig =
  | { t: 'flow'; title: string; steps: string[] }
  | { t: 'seq'; title: string; actors: string[]; msgs: [number, number, string][] }
  | { t: 'cycle'; title: string; steps: string[]; center: string }
  | { t: 'tri'; title: string; corners: [string, string, string]; center: string; notes?: [string, string, string] }
  | { t: 'pyr'; title: string; levels: string[]; down?: boolean; side?: [string, string] }
  | { t: 'stack'; title: string; rows: [string, string][]; colors?: string[] }
  | { t: 'matrix'; title: string }
  | { t: 'perm'; title: string };

// ---------- helpers ----------
function Lines({ x, y, s, size: size0 = 10, color = INK, weight = '600', anchor = 'middle' as const, maxW }: { x: number; y: number; s: string; size?: number; color?: string; weight?: string; anchor?: 'middle' | 'start' | 'end'; maxW?: number }) {
  const ls = s.split('\n');
  const longest = Math.max(...ls.map((l) => l.length));
  const size = maxW ? Math.min(size0, maxW / (longest * 0.6)) : size0;
  const y0 = y - ((ls.length - 1) * (size + 2)) / 2;
  return (
    <>
      {ls.map((l, i) => (
        <SvgText key={i} x={x} y={y0 + i * (size + 2) + size * 0.35} fontSize={size} fill={color} fontWeight={weight} textAnchor={anchor}>
          {l}
        </SvgText>
      ))}
    </>
  );
}

function Arrow({ x1, y1, x2, y2, color = DIM, dash }: { x1: number; y1: number; x2: number; y2: number; color?: string; dash?: boolean }) {
  const a = Math.atan2(y2 - y1, x2 - x1);
  const h = 6;
  const p = `M${x2},${y2} L${x2 - h * Math.cos(a - 0.45)},${y2 - h * Math.sin(a - 0.45)} L${x2 - h * Math.cos(a + 0.45)},${y2 - h * Math.sin(a + 0.45)} Z`;
  return (
    <G>
      <Line x1={x1} y1={y1} x2={x2} y2={y2} stroke={color} strokeWidth={1.6} strokeDasharray={dash ? '4 3' : undefined} />
      <Path d={p} fill={color} />
    </G>
  );
}

function Box({ x, y, w, h, c, label, size = 10 }: { x: number; y: number; w: number; h: number; c: string; label: string; size?: number }) {
  return (
    <G>
      <Rect x={x} y={y} width={w} height={h} rx={9} fill={c + '26'} stroke={c} strokeWidth={1.4} />
      <Lines x={x + w / 2} y={y + h / 2} s={label} size={size} maxW={w - 8} />
    </G>
  );
}

function Frame({ h, children }: { h: number; children: React.ReactNode }) {
  return (
    <View style={{ width: '100%', aspectRatio: W / h }}>
      <Svg width="100%" height="100%" viewBox={`0 0 ${W} ${h}`}>
        {children}
      </Svg>
    </View>
  );
}

// ---------- primitives ----------
function Flow({ steps }: { steps: string[] }) {
  const cols = 3, bw = 92, bh = 42, gx = (W - cols * bw) / (cols + 1), gy = 26;
  const pos = steps.map((_, i) => {
    const r = Math.floor(i / cols), k = i % cols;
    const col = r % 2 === 0 ? k : cols - 1 - k;
    return { x: gx + col * (bw + gx), y: 8 + r * (bh + gy) };
  });
  const rows = Math.ceil(steps.length / cols);
  return (
    <Frame h={16 + rows * bh + (rows - 1) * gy}>
      {pos.slice(1).map((p, i) => {
        const a = pos[i];
        if (a.y === p.y) {
          const right = p.x > a.x;
          return <Arrow key={i} x1={right ? a.x + bw : a.x} y1={a.y + bh / 2} x2={right ? p.x - 2 : p.x + bw + 2} y2={p.y + bh / 2} />;
        }
        return <Arrow key={i} x1={a.x + bw / 2} y1={a.y + bh} x2={p.x + bw / 2} y2={p.y - 2} />;
      })}
      {steps.map((s, i) => (
        <G key={i}>
          <Box x={pos[i].x} y={pos[i].y} w={bw} h={bh} c={PAL[i % PAL.length]} label={s} />
          <Circle cx={pos[i].x + 6} cy={pos[i].y + 6} r={8} fill={PAL[i % PAL.length]} />
          <SvgText x={pos[i].x + 6} y={pos[i].y + 9.5} fontSize={9} fontWeight="800" fill="#0b1020" textAnchor="middle">
            {i + 1}
          </SvgText>
        </G>
      ))}
    </Frame>
  );
}

function Seq({ actors, msgs }: { actors: string[]; msgs: [number, number, string][] }) {
  const n = actors.length, bw = 84, top = 8, bh = 30, step = 34;
  const xs = actors.map((_, i) => (W / n) * (i + 0.5));
  const h = top + bh + 16 + msgs.length * step;
  return (
    <Frame h={h}>
      {xs.map((x, i) => (
        <G key={i}>
          <Line x1={x} y1={top + bh} x2={x} y2={h - 4} stroke={DIM} strokeWidth={1} strokeDasharray="3 3" />
          <Box x={x - bw / 2} y={top} w={bw} h={bh} c={PAL[(i + 1) % PAL.length]} label={actors[i]} />
        </G>
      ))}
      {msgs.map(([f, t, l], i) => {
        const y = top + bh + 22 + i * step;
        const c = PAL[(f + 1) % PAL.length];
        const x1 = xs[f], x2 = xs[t];
        const dir = x2 > x1 ? 1 : -1;
        return (
          <G key={i}>
            <Arrow x1={x1 + dir * 3} y1={y} x2={x2 - dir * 3} y2={y} color={c} />
            {(() => {
              const t = `${i + 1}. ${l}`;
              const fs = Math.min(9.5, (Math.abs(x2 - x1) + 40) / (t.length * 0.58));
              const tw = t.length * fs * 0.56 + 8;
              return (
                <G>
                  <Rect x={(x1 + x2) / 2 - tw / 2} y={y - 6 - fs} width={tw} height={fs + 4} rx={3} fill="#0b1220" />
                  <SvgText x={(x1 + x2) / 2} y={y - 5} fontSize={fs} fill={INK} fontWeight="600" textAnchor="middle">
                    {t}
                  </SvgText>
                </G>
              );
            })()}
          </G>
        );
      })}
    </Frame>
  );
}

function Cycle({ steps, center }: { steps: string[]; center: string }) {
  const h = 250, cx = W / 2, cy = h / 2, R = 92, bw = 88, bh = 30;
  const pts = steps.map((_, i) => {
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / steps.length;
    return { x: cx + R * 1.35 * Math.cos(a), y: cy + R * Math.sin(a), a };
  });
  return (
    <Frame h={h}>
      <Circle cx={cx} cy={cy} r={R * 0.72} fill="none" stroke={DIM} strokeWidth={1} strokeDasharray="4 4" />
      {pts.map((p, i) => {
        const q = pts[(i + 1) % pts.length];
        const ma = (p.a + (i === pts.length - 1 ? p.a + 2 * Math.PI : q.a)) / 2;
        const mx = cx + R * 0.72 * Math.cos(ma), my = cy + R * 0.72 * Math.sin(ma);
        return <Circle key={'d' + i} cx={mx} cy={my} r={3} fill={DIM} />;
      })}
      <Lines x={cx} y={cy} s={center} size={12} weight="800" color="#22c55e" />
      {pts.map((p, i) => (
        <Box key={i} x={p.x - bw / 2} y={p.y - bh / 2} w={bw} h={bh} c={PAL[i % PAL.length]} label={`${i + 1}. ${steps[i]}`} size={9.5} />
      ))}
    </Frame>
  );
}

function Tri({ corners, center, notes }: { corners: [string, string, string]; center: string; notes?: [string, string, string] }) {
  const h = 230;
  const P = [
    { x: W / 2, y: 40 },
    { x: 60, y: 180 },
    { x: W - 60, y: 180 },
  ];
  return (
    <Frame h={h}>
      <Path d={`M${P[0].x},${P[0].y} L${P[1].x},${P[1].y} L${P[2].x},${P[2].y} Z`} fill="#22c55e14" stroke="#22c55e" strokeWidth={1.6} />
      <Lines x={W / 2} y={130} s={center} size={12} weight="800" color="#22c55e" />
      {P.map((p, i) => (
        <G key={i}>
          <Circle cx={p.x} cy={p.y} r={26} fill="#0b1220" />
          <Circle cx={p.x} cy={p.y} r={26} fill={PAL[i + 1] + '30'} stroke={PAL[i + 1]} strokeWidth={1.6} />
          <Lines x={p.x} y={p.y} s={corners[i]} size={9.5} weight="800" />
          {notes ? <Lines x={p.x} y={i === 0 ? p.y - 34 : p.y + 38} s={notes[i]} size={9} color={DIM} weight="500" /> : null}
        </G>
      ))}
    </Frame>
  );
}

function Pyr({ levels, down, side }: { levels: string[]; down?: boolean; side?: [string, string] }) {
  const n = levels.length, lh = 30, h = n * lh + 16, top = 8, minW = 70, maxW = W - 90;
  const wAt = (i: number) => minW + ((maxW - minW) * i) / n;
  return (
    <Frame h={h}>
      {levels.map((l, i) => {
        const k = down ? n - i : i;
        const k2 = down ? n - i - 1 : i + 1;
        const w1 = wAt(k), w2 = wAt(k2), y = top + i * lh, cx = (W - 50) / 2 + 4;
        return (
          <G key={i}>
            <Path d={`M${cx - w1 / 2},${y} L${cx + w1 / 2},${y} L${cx + w2 / 2},${y + lh - 2} L${cx - w2 / 2},${y + lh - 2} Z`} fill={PAL[i % PAL.length] + '30'} stroke={PAL[i % PAL.length]} strokeWidth={1.3} />
            <Lines x={cx} y={y + lh / 2 - 1} s={l} size={9.5} />
          </G>
        );
      })}
      {side ? (
        <G>
          <Arrow x1={W - 26} y1={h - 10} x2={W - 26} y2={12} color="#f87171" />
          <Lines x={W - 26} y={6} s={side[0]} size={8} color={DIM} anchor="middle" />
          <SvgText x={W - 14} y={h / 2} fontSize={8.5} fill={DIM} textAnchor="middle" transform={`rotate(-90 ${W - 14} ${h / 2})`}>
            {side[1]}
          </SvgText>
        </G>
      ) : null}
    </Frame>
  );
}

function Stack({ rows, colors }: { rows: [string, string][]; colors?: string[] }) {
  const rh = 26, h = rows.length * (rh + 4) + 8, lw = 112;
  return (
    <Frame h={h}>
      {rows.map(([a, b], i) => {
        const y = 4 + i * (rh + 4), c = colors?.[i] ?? PAL[i % PAL.length];
        return (
          <G key={i}>
            <Rect x={6} y={y} width={W - 12} height={rh} rx={7} fill={c + '18'} stroke={c + '88'} strokeWidth={1} />
            <Rect x={6} y={y} width={lw} height={rh} rx={7} fill={c + '40'} />
            <Lines x={6 + lw / 2} y={y + rh / 2} s={a} size={9.5} weight="800" maxW={lw - 8} />
            <Lines x={lw + 14} y={y + rh / 2} s={b} size={9} color={INK} weight="500" anchor="start" maxW={W - lw - 26} />
          </G>
        );
      })}
    </Frame>
  );
}

function Matrix() {
  const n = 3, cs = 64, x0 = 52, y0 = 10, h = y0 + n * cs + 40;
  const col = (r: number, c: number) => ['#22c55e', '#facc15', '#f59e0b', '#f87171'][Math.min(3, Math.floor((r + c) / 1.4))];
  const lab = ['Low', 'Med', 'High'];
  return (
    <Frame h={h}>
      {Array.from({ length: n }).map((_, r) =>
        Array.from({ length: n }).map((_, c) => {
          const lr = n - 1 - r; // likelihood row (top = high)
          const score = (lr + 1) * (c + 1);
          return (
            <G key={`${r}${c}`}>
              <Rect x={x0 + c * cs} y={y0 + r * cs} width={cs - 4} height={cs - 4} rx={8} fill={col(lr, c) + '55'} stroke={col(lr, c)} />
              <SvgText x={x0 + c * cs + cs / 2 - 2} y={y0 + r * cs + cs / 2 + 2} fontSize={14} fontWeight="800" fill={INK} textAnchor="middle">
                {score}
              </SvgText>
            </G>
          );
        }),
      )}
      {lab.map((l, i) => (
        <G key={l}>
          <SvgText x={x0 - 8} y={y0 + (n - 1 - i) * cs + cs / 2} fontSize={9} fill={DIM} textAnchor="end">
            {l}
          </SvgText>
          <SvgText x={x0 + i * cs + cs / 2 - 2} y={y0 + n * cs + 12} fontSize={9} fill={DIM} textAnchor="middle">
            {l}
          </SvgText>
        </G>
      ))}
      <SvgText x={x0 + (n * cs) / 2} y={h - 6} fontSize={10} fontWeight="700" fill={INK} textAnchor="middle">
        Impact →
      </SvgText>
      <SvgText x={14} y={y0 + (n * cs) / 2} fontSize={10} fontWeight="700" fill={INK} textAnchor="middle" transform={`rotate(-90 14 ${y0 + (n * cs) / 2})`}>
        Likelihood →
      </SvgText>
      <Lines x={(x0 + n * cs + W) / 2} y={y0 + 40} s={'Risk =\nlikelihood\n× impact'} size={9.5} color="#22c55e" weight="800" />
      <Lines x={(x0 + n * cs + W) / 2} y={y0 + 130} s={'Treat:\nmitigate\ntransfer\navoid\naccept'} size={9} color={DIM} weight="500" />
    </Frame>
  );
}

function Perm() {
  const cells = ['-', 'r', 'w', 'x', 'r', '-', 'x', 'r', '-', 'x'];
  const grp = ['type', 'owner', 'owner', 'owner', 'group', 'group', 'group', 'others', 'others', 'others'];
  const cw = 28, x0 = (W - cells.length * cw) / 2, h = 170;
  const gc: Record<string, string> = { type: DIM, owner: '#22c55e', group: '#38bdf8', others: '#f59e0b' };
  return (
    <Frame h={h}>
      {cells.map((c, i) => (
        <G key={i}>
          <Rect x={x0 + i * cw} y={14} width={cw - 3} height={34} rx={6} fill={gc[grp[i]] + '30'} stroke={gc[grp[i]]} />
          <SvgText x={x0 + i * cw + cw / 2 - 1.5} y={37} fontSize={16} fontWeight="800" fill={INK} textAnchor="middle">
            {c}
          </SvgText>
        </G>
      ))}
      {[
        ['owner', 1, '7 = 4+2+1'],
        ['group', 4, '5 = 4+0+1'],
        ['others', 7, '5 = 4+0+1'],
      ].map(([g, s, t]) => {
        const x = x0 + (s as number) * cw + (cw * 3) / 2 - 1.5;
        return (
          <G key={g as string}>
            <Lines x={x} y={64} s={g as string} size={10} color={gc[g as string]} weight="800" />
            <Lines x={x} y={82} s={t as string} size={9.5} />
          </G>
        );
      })}
      <Lines x={W / 2} y={112} s={'chmod 755 file  →  -rwxr-xr-x'} size={11} color="#22c55e" weight="800" />
      <Lines x={W / 2} y={140} s={'r = 4   w = 2   x = 1      SUID = 4xxx   SGID = 2xxx   sticky = 1xxx'} size={9} color={DIM} weight="500" />
    </Frame>
  );
}

export function FigView({ fig }: { fig: Fig }) {
  return (
    <View className="gap-2 rounded-2xl border border-border bg-card p-3">
      <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">📊 {fig.title}</Text>
      {fig.t === 'flow' ? <Flow steps={fig.steps} /> : null}
      {fig.t === 'seq' ? <Seq actors={fig.actors} msgs={fig.msgs} /> : null}
      {fig.t === 'cycle' ? <Cycle steps={fig.steps} center={fig.center} /> : null}
      {fig.t === 'tri' ? <Tri corners={fig.corners} center={fig.center} notes={fig.notes} /> : null}
      {fig.t === 'pyr' ? <Pyr levels={fig.levels} down={fig.down} side={fig.side} /> : null}
      {fig.t === 'stack' ? <Stack rows={fig.rows} colors={fig.colors} /> : null}
      {fig.t === 'matrix' ? <Matrix /> : null}
      {fig.t === 'perm' ? <Perm /> : null}
    </View>
  );
}

/** Progress donut for the hero. */
export function Donut({ done, total, size = 92 }: { done: number; total: number; size?: number }) {
  const r = 40, C = 2 * Math.PI * r, len = total ? (done / total) * C : 0;
  return (
    <View style={{ width: size, height: size }}>
      <Svg width={size} height={size} viewBox="0 0 100 100">
        <Circle cx={50} cy={50} r={r} stroke="rgba(255,255,255,0.22)" strokeWidth={10} fill="none" />
        {len > 0 ? <Circle cx={50} cy={50} r={r} stroke="#fff" strokeWidth={10} fill="none" strokeLinecap="round" strokeDasharray={`${len} ${C - len}`} strokeDashoffset={C / 4} /> : null}
      </Svg>
      <View className="absolute inset-0 items-center justify-center">
        <Text className="text-xl font-extrabold text-white">
          {done}/{total}
        </Text>
        <Text className="text-[9px] font-semibold uppercase tracking-widest text-white/75">learned</Text>
      </View>
    </View>
  );
}
