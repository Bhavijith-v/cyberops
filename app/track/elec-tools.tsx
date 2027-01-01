import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import * as React from 'react';
import { Pressable, View } from 'react-native';
import Svg, { Line, Rect } from 'react-native-svg';

const COLORS = [
  { n: 'Black', c: '#111111' }, { n: 'Brown', c: '#7B3F00' }, { n: 'Red', c: '#DC2626' }, { n: 'Orange', c: '#F97316' },
  { n: 'Yellow', c: '#FACC15' }, { n: 'Green', c: '#16A34A' }, { n: 'Blue', c: '#2563EB' }, { n: 'Violet', c: '#7C3AED' },
  { n: 'Grey', c: '#9CA3AF' }, { n: 'White', c: '#F8FAFC' },
];
const TOL = [{ n: 'Gold ±5%', c: '#D4AF37' }, { n: 'Silver ±10%', c: '#C0C0C0' }, { n: 'Brown ±1%', c: '#7B3F00' }];

const num = (s: string) => {
  const m = s.trim().toLowerCase().match(/^([\d.]+)\s*([kmuµn]?)/);
  if (!m) return NaN;
  const mult: Record<string, number> = { '': 1, k: 1e3, m: 1e6, u: 1e-6, µ: 1e-6, n: 1e-9 };
  return parseFloat(m[1]) * (mult[m[2]] ?? 1);
};
const fmt = (v: number, unit: string) => {
  if (!isFinite(v)) return '—';
  const a = Math.abs(v);
  const [d, p] = a >= 1e6 ? [1e6, 'M'] : a >= 1e3 ? [1e3, 'k'] : a >= 1 || a === 0 ? [1, ''] : a >= 1e-3 ? [1e-3, 'm'] : [1e-6, 'µ'];
  return `${+(v / d).toFixed(3)} ${p}${unit}`;
};
const E12 = [10, 12, 15, 18, 22, 27, 33, 39, 47, 56, 68, 82];
const nextStd = (r: number) => {
  if (!isFinite(r) || r <= 0) return NaN;
  const dec = Math.pow(10, Math.floor(Math.log10(r)) - 1);
  const hit = E12.map((x) => x * dec).concat(100 * dec).find((x) => x >= r - 1e-9);
  return hit ?? r;
};

function Field({ label, v, set, hint }: { label: string; v: string; set: (s: string) => void; hint?: string }) {
  return (
    <View className="flex-1 gap-1">
      <Text className="text-[11px] font-bold text-muted-foreground">{label}</Text>
      <Input value={v} onChangeText={set} keyboardType="numbers-and-punctuation" autoCapitalize="none" placeholder={hint} />
    </View>
  );
}
const Out = ({ label, v }: { label: string; v: string }) => (
  <View className="flex-row items-center justify-between rounded-xl bg-primary/10 px-3 py-2">
    <Text className="text-[13px] font-semibold">{label}</Text>
    <Text className="font-mono text-[15px] font-bold text-primary">{v}</Text>
  </View>
);

/** Electronics helpers: Ohm's law, LED resistor, divider, RC, power and the resistor colour code. */
export default function ElecTools() {
  const [tab, setTab] = React.useState<'ohm' | 'led' | 'div' | 'rc' | 'color'>('ohm');
  const [V, setV] = React.useState('5');
  const [I, setI] = React.useState('');
  const [R, setR] = React.useState('1k');
  const [vs, setVs] = React.useState('5');
  const [vf, setVf] = React.useState('2');
  const [ma, setMa] = React.useState('15');
  const [vin, setVin] = React.useState('5');
  const [r1, setR1] = React.useState('10k');
  const [r2, setR2] = React.useState('20k');
  const [rr, setRr] = React.useState('10k');
  const [cc, setCc] = React.useState('100u');
  const [bands, setBands] = React.useState([1, 0, 2, 0]);

  const v = num(V), i = num(I) / 1000, r = num(R);
  let oV = v, oI = i, oR = r;
  if (!V.trim()) oV = i * r;
  else if (!I.trim()) oI = v / r;
  else if (!R.trim()) oR = v / i;
  const ledR = (num(vs) - num(vf)) / (num(ma) / 1000);
  const vout = (num(vin) * num(r2)) / (num(r1) + num(r2));
  const tau = num(rr) * num(cc);
  const value = (bands[0] * 10 + bands[1]) * Math.pow(10, bands[2]);

  return (
    <Page title="⚡ Electronics tools">
      <View className="flex-row flex-wrap gap-2">
        {([['ohm', '🧮 Ohm’s law'], ['led', '💡 LED resistor'], ['div', '➗ Divider'], ['rc', '⏱️ RC time'], ['color', '🎨 Colour code']] as const).map(([k, l]) => (
          <Chip key={k} label={l} active={tab === k} onPress={() => setTab(k)} />
        ))}
      </View>

      {tab === 'ohm' && (
        <Panel className="gap-3">
          <Text className="text-[13px] text-muted-foreground">Fill any two, leave one empty. Units: V, mA, Ω (1k = 1000).</Text>
          <View className="flex-row gap-2">
            <Field label="Voltage (V)" v={V} set={setV} />
            <Field label="Current (mA)" v={I} set={setI} />
            <Field label="Resistance (Ω)" v={R} set={setR} />
          </View>
          <Out label="Voltage" v={fmt(oV, 'V')} />
          <Out label="Current" v={fmt(oI, 'A')} />
          <Out label="Resistance" v={fmt(oR, 'Ω')} />
          <Out label="Power  P = V × I" v={fmt(oV * oI, 'W')} />
          <Text className="text-xs text-muted-foreground">Pick a resistor rated at least 2× this power.</Text>
        </Panel>
      )}

      {tab === 'led' && (
        <Panel className="gap-3">
          <View className="flex-row gap-2">
            <Field label="Supply (V)" v={vs} set={setVs} />
            <Field label="LED Vf (V)" v={vf} set={setVf} hint="red 2, blue 3" />
            <Field label="Current (mA)" v={ma} set={setMa} />
          </View>
          <Out label="Exact resistor" v={fmt(ledR, 'Ω')} />
          <Out label="Next standard (E12)" v={fmt(nextStd(ledR), 'Ω')} />
          <Out label="Resistor power" v={fmt((num(vs) - num(vf)) * (num(ma) / 1000), 'W')} />
        </Panel>
      )}

      {tab === 'div' && (
        <Panel className="gap-3">
          <View className="flex-row gap-2">
            <Field label="Vin (V)" v={vin} set={setVin} />
            <Field label="R1 top (Ω)" v={r1} set={setR1} />
            <Field label="R2 bottom (Ω)" v={r2} set={setR2} />
          </View>
          <Out label="Vout" v={fmt(vout, 'V')} />
          <Out label="Divider current" v={fmt(num(vin) / (num(r1) + num(r2)), 'A')} />
        </Panel>
      )}

      {tab === 'rc' && (
        <Panel className="gap-3">
          <View className="flex-row gap-2">
            <Field label="R (Ω)" v={rr} set={setRr} />
            <Field label="C (F: 100u, 10n)" v={cc} set={setCc} />
          </View>
          <Out label="τ = R × C" v={fmt(tau, 's')} />
          <Out label="≈ full (5τ)" v={fmt(5 * tau, 's')} />
          <Out label="Cut-off f = 1/(2πRC)" v={fmt(1 / (2 * Math.PI * tau), 'Hz')} />
        </Panel>
      )}

      {tab === 'color' && (
        <>
          <View className="items-center rounded-2xl bg-[#0F172A] py-4">
            <Svg width={300} height={90} viewBox="0 0 300 90">
              <Line x1={0} y1={45} x2={300} y2={45} stroke="#CBD5E1" strokeWidth={4} />
              <Rect x={60} y={18} width={180} height={54} rx={24} fill="#E7C9A0" />
              {[0, 1, 2].map((b) => (
                <Rect key={b} x={88 + b * 30} y={18} width={14} height={54} fill={COLORS[bands[b]].c} />
              ))}
              <Rect x={200} y={18} width={14} height={54} fill={TOL[bands[3]].c} />
            </Svg>
            <Text className="mt-2 font-mono text-[22px] font-bold text-amber-300">{fmt(value, 'Ω')}</Text>
            <Text className="text-xs text-slate-400">{TOL[bands[3]].n}</Text>
          </View>
          {['1st digit', '2nd digit', 'Multiplier (zeros)'].map((label, b) => (
            <View key={label} className="gap-1.5">
              <SectionTitle>{label}</SectionTitle>
              <View className="flex-row flex-wrap gap-1.5">
                {COLORS.slice(0, b === 2 ? 7 : 10).map((c, n) => (
                  <Pressable key={c.n} onPress={() => setBands((x) => x.map((y, k) => (k === b ? n : y)))} style={{ backgroundColor: c.c, borderWidth: bands[b] === n ? 3 : 1, borderColor: bands[b] === n ? '#6366F1' : '#64748B' }} className="h-10 w-[18%] items-center justify-center rounded-lg">
                    <Text style={{ color: n === 0 || n === 1 || n === 7 || n === 6 ? '#fff' : '#111', fontSize: 11, fontWeight: '700' }}>{n}</Text>
                  </Pressable>
                ))}
              </View>
            </View>
          ))}
          <SectionTitle>Tolerance</SectionTitle>
          <View className="flex-row gap-2">
            {TOL.map((t, n) => (
              <Chip key={t.n} label={t.n} active={bands[3] === n} onPress={() => setBands((x) => [x[0], x[1], x[2], n])} />
            ))}
          </View>
        </>
      )}
    </Page>
  );
}
