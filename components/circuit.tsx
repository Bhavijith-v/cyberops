import type { Circuit } from '@/lib/tracks/types';
import * as React from 'react';
import { View } from 'react-native';
import Svg, { Circle, G, Line, Path, Polygon, Rect, Text as T } from 'react-native-svg';

const W = '#E2E8F0';
const A = '#FACC15';
const sw = 2;

/** Horizontal resistor centred at (x, y), 40 wide. */
const RH = ({ x, y, label }: { x: number; y: number; label?: string }) => (
  <G>
    <Path d={`M${x - 20} ${y} l5 -7 l6 14 l6 -14 l6 14 l6 -14 l6 14 l5 -7`} stroke={A} strokeWidth={sw} fill="none" />
    {label ? <T x={x} y={y - 12} fill={A} fontSize={10} textAnchor="middle">{label}</T> : null}
  </G>
);
/** Vertical resistor centred at (x, y), 40 tall. */
const RV = ({ x, y, label }: { x: number; y: number; label?: string }) => (
  <G>
    <Path d={`M${x} ${y - 20} l-7 5 l14 6 l-14 6 l14 6 l-14 6 l14 6 l-7 5`} stroke={A} strokeWidth={sw} fill="none" />
    {label ? <T x={x + 12} y={y + 4} fill={A} fontSize={10}>{label}</T> : null}
  </G>
);
/** Vertical battery with + on top at (x, y). */
const Bat = ({ x, y, label = '9V' }: { x: number; y: number; label?: string }) => (
  <G>
    <Line x1={x - 14} y1={y - 4} x2={x + 14} y2={y - 4} stroke={W} strokeWidth={sw} />
    <Line x1={x - 7} y1={y + 4} x2={x + 7} y2={y + 4} stroke={W} strokeWidth={4} />
    <T x={x - 24} y={y - 8} fill="#F87171" fontSize={12}>+</T>
    <T x={x - 38} y={y + 8} fill={W} fontSize={10}>{label}</T>
  </G>
);
const L = ({ d }: { d: string }) => <Path d={d} stroke={W} strokeWidth={sw} fill="none" />;
const Led = ({ x, y }: { x: number; y: number }) => (
  <G>
    <Polygon points={`${x - 10},${y - 9} ${x - 10},${y + 9} ${x + 6},${y}`} fill="#EF4444" />
    <Line x1={x + 6} y1={y - 9} x2={x + 6} y2={y + 9} stroke="#EF4444" strokeWidth={sw} />
    <Path d={`M${x} ${y - 12} l8 -8 M${x + 6} ${y - 10} l8 -8`} stroke="#FCA5A5" strokeWidth={1.5} />
    <Circle cx={x} cy={y} r={20} fill="#EF4444" opacity={0.12} />
  </G>
);
const Dot = ({ x, y }: { x: number; y: number }) => <Circle cx={x} cy={y} r={3} fill={W} />;
const Gnd = ({ x, y }: { x: number; y: number }) => (
  <G>
    <Line x1={x} y1={y} x2={x} y2={y + 6} stroke={W} strokeWidth={sw} />
    <Line x1={x - 10} y1={y + 6} x2={x + 10} y2={y + 6} stroke={W} strokeWidth={sw} />
    <Line x1={x - 6} y1={y + 10} x2={x + 6} y2={y + 10} stroke={W} strokeWidth={sw} />
    <Line x1={x - 2} y1={y + 14} x2={x + 2} y2={y + 14} stroke={W} strokeWidth={sw} />
  </G>
);

function Body({ c }: { c: Circuit }) {
  switch (c) {
    case 'ohm':
      return (
        <G>
          <L d="M60 40 H260 V140 H60 V95 M60 85 V40" />
          <Bat x={60} y={90} />
          <RV x={260} y={90} label="R" />
          <Rect x={250} y={68} width={20} height={44} fill="#0F172A" />
          <RV x={260} y={90} label="R" />
          <Path d="M150 30 l12 0 l-4 -4 M162 30 l-4 4" stroke="#22D3EE" strokeWidth={1.5} />
          <T x={140} y={26} fill="#22D3EE" fontSize={10} textAnchor="end">I</T>
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">V = I × R</T>
        </G>
      );
    case 'series':
      return (
        <G>
          <L d="M60 40 H110 M150 40 H190 M230 40 H260 V140 H60 V95 M60 85 V40" />
          <Bat x={60} y={90} />
          <RH x={130} y={40} label="R1" />
          <RH x={210} y={40} label="R2" />
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">Rt = R1 + R2</T>
        </G>
      );
    case 'parallel':
      return (
        <G>
          <L d="M60 40 H260 M60 140 H260 M60 40 V85 M60 95 V140 M180 40 V70 M180 110 V140 M260 40 V70 M260 110 V140" />
          <Bat x={60} y={90} />
          <RV x={180} y={90} label="R1" />
          <RV x={260} y={90} label="R2" />
          <Dot x={180} y={40} />
          <Dot x={180} y={140} />
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">1/Rt = 1/R1 + 1/R2</T>
        </G>
      );
    case 'divider':
      return (
        <G>
          <L d="M60 30 H200 V45 M200 85 V95 M200 135 V150 H60 V95 M60 85 V30 M200 90 H270" />
          <Bat x={60} y={90} label="Vin" />
          <RV x={200} y={65} label="R1" />
          <RV x={200} y={115} label="R2" />
          <Dot x={200} y={90} />
          <Circle cx={276} cy={90} r={5} stroke="#22D3EE" strokeWidth={2} fill="none" />
          <T x={276} y={76} fill="#22D3EE" fontSize={10} textAnchor="middle">Vout</T>
          <T x={160} y={172} fill={W} fontSize={11} textAnchor="middle">Vout = Vin × R2/(R1+R2)</T>
        </G>
      );
    case 'led':
      return (
        <G>
          <L d="M60 40 H120 M160 40 H260 V80 M260 100 V140 H60 V95 M60 85 V40" />
          <Bat x={60} y={90} label="5V" />
          <RH x={140} y={40} label="220Ω" />
          <G transform="rotate(90 260 90)">
            <Led x={260} y={90} />
          </G>
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">R = (Vs − Vled) / I</T>
        </G>
      );
    case 'rc':
      return (
        <G>
          <L d="M60 40 H120 M160 40 H260 V84 M260 96 V140 H60 V95 M60 85 V40" />
          <Bat x={60} y={90} label="5V" />
          <RH x={140} y={40} label="R" />
          <Line x1={245} y1={84} x2={275} y2={84} stroke="#22D3EE" strokeWidth={3} />
          <Line x1={245} y1={96} x2={275} y2={96} stroke="#22D3EE" strokeWidth={3} />
          <T x={284} y={94} fill="#22D3EE" fontSize={10}>C</T>
          <Path d="M90 120 Q120 70 200 62" stroke="#22D3EE" strokeWidth={1.2} fill="none" opacity={0.6} />
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">τ = R × C</T>
        </G>
      );
    case 'bjt':
      return (
        <G>
          <L d="M230 20 V40 M230 112 V140 M60 90 H110 M150 90 H205" />
          <T x={238} y={22} fill="#F87171" fontSize={10}>+V</T>
          <Rect x={218} y={40} width={24} height={28} rx={4} stroke="#22D3EE" strokeWidth={2} fill="none" />
          <T x={250} y={58} fill="#22D3EE" fontSize={10}>LOAD</T>
          <L d="M230 68 V76" />
          <Circle cx={222} cy={94} r={22} stroke={W} strokeWidth={sw} fill="none" />
          <Line x1={208} y1={80} x2={208} y2={108} stroke={W} strokeWidth={3} />
          <L d="M208 86 L230 76 M208 102 L230 112" />
          <Polygon points="224,106 231,113 221,112" fill={W} />
          <RH x={130} y={90} label="1kΩ" />
          <T x={40} y={94} fill={A} fontSize={10}>PIN</T>
          <Gnd x={230} y={140} />
          <T x={160} y={175} fill={W} fontSize={11} textAnchor="middle">small Ib → big Ic</T>
        </G>
      );
    case 'pullup':
      return (
        <G>
          <L d="M160 20 V45 M160 85 V110 M160 110 H250 M160 110 V125 M160 145 V155" />
          <T x={168} y={24} fill="#F87171" fontSize={10}>5V</T>
          <RV x={160} y={65} label="10kΩ" />
          <Dot x={160} y={110} />
          <Circle cx={256} cy={110} r={5} stroke="#22D3EE" strokeWidth={2} fill="none" />
          <T x={256} y={98} fill="#22D3EE" fontSize={10} textAnchor="middle">INPUT</T>
          <Line x1={160} y1={125} x2={174} y2={140} stroke={W} strokeWidth={sw} />
          <Circle cx={160} cy={125} r={2.5} fill={W} />
          <Circle cx={160} cy={145} r={2.5} fill={W} />
          <T x={120} y={140} fill={W} fontSize={10}>button</T>
          <Gnd x={160} y={155} />
        </G>
      );
    case 'uart':
      return (
        <G>
          <Rect x={30} y={40} width={90} height={100} rx={8} stroke="#22D3EE" strokeWidth={2} fill="#0B1220" />
          <Rect x={200} y={40} width={90} height={100} rx={8} stroke={A} strokeWidth={2} fill="#0B1220" />
          <T x={75} y={58} fill="#22D3EE" fontSize={10} textAnchor="middle">USB-TTL</T>
          <T x={245} y={58} fill={A} fontSize={10} textAnchor="middle">DEVICE</T>
          {[['TX', 'RX', 75], ['RX', 'TX', 100], ['GND', 'GND', 125]].map(([a, b, y]) => (
            <G key={String(y)}>
              <T x={112} y={Number(y) + 4} fill={W} fontSize={9} textAnchor="end">{a}</T>
              <T x={208} y={Number(y) + 4} fill={W} fontSize={9}>{b}</T>
            </G>
          ))}
          <Path d="M120 75 C160 75 160 100 200 100" stroke="#4ADE80" strokeWidth={2} fill="none" />
          <Path d="M120 100 C160 100 160 75 200 75" stroke="#F87171" strokeWidth={2} fill="none" />
          <L d="M120 125 H200" />
          <T x={160} y={165} fill={W} fontSize={11} textAnchor="middle">TX → RX, RX → TX, GND ↔ GND</T>
        </G>
      );
  }
}

/** Dark schematic drawing for an electronics lesson. */
export function CircuitView({ c }: { c: Circuit }) {
  return (
    <View style={{ borderRadius: 16, overflow: 'hidden', backgroundColor: '#0F172A' }}>
      <Svg width="100%" height={190} viewBox="0 0 320 185">
        {Array.from({ length: 16 }, (_, i) => (
          <Line key={'v' + i} x1={i * 20} y1={0} x2={i * 20} y2={185} stroke="#1E293B" strokeWidth={1} />
        ))}
        {Array.from({ length: 10 }, (_, i) => (
          <Line key={'h' + i} x1={0} y1={i * 20} x2={320} y2={i * 20} stroke="#1E293B" strokeWidth={1} />
        ))}
        <Body c={c} />
      </Svg>
    </View>
  );
}
