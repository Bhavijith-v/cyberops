import { Text } from '@/components/ui/text';
import type { BurpView as View_, HttpMsg } from '@/lib/ai-burp';
import * as React from 'react';
import { Pressable, ScrollView, View } from 'react-native';

const BG = '#1E1F22';
const PANEL = '#2B2D30';
const LINE = '#3C3F41';
const ORANGE = '#FF6633';
const DIM = '#8C8F94';
const MONO = { fontFamily: 'Menlo', fontSize: 11, lineHeight: 16 } as const;

function Colored({ line, i, isReq }: { line: string; i: number; isReq: boolean }) {
  let body: React.ReactNode = <Text style={{ ...MONO, color: '#D4D4D4' }}>{line || ' '}</Text>;
  if (i === 0) {
    const [a, ...rest] = line.split(' ');
    body = (
      <Text style={{ ...MONO, color: '#D4D4D4' }}>
        <Text style={{ ...MONO, color: isReq ? '#CC7832' : /^HTTP\/\S+ 2/.test(line) ? '#6AAB73' : '#E06C75', fontWeight: '700' }}>{isReq ? a : line}</Text>
        {isReq ? <Text style={{ ...MONO, color: '#56A8F5' }}> {rest.join(' ')}</Text> : null}
      </Text>
    );
  } else if (/^[A-Za-z-]+: /.test(line)) {
    const k = line.indexOf(': ');
    body = (
      <Text style={MONO}>
        <Text style={{ ...MONO, color: '#56A8F5' }}>{line.slice(0, k)}</Text>
        <Text style={{ ...MONO, color: '#D4D4D4' }}>: {line.slice(k + 2)}</Text>
      </Text>
    );
  } else if (/^\s*"/.test(line)) {
    const m = line.match(/^(\s*)("[^"]*")(\s*:\s*)?(.*)$/);
    if (m)
      body = (
        <Text style={MONO}>
          <Text style={MONO}>{m[1]}</Text>
          <Text style={{ ...MONO, color: m[3] ? '#C77DBB' : '#6AAB73' }}>{m[2]}</Text>
          <Text style={{ ...MONO, color: '#D4D4D4' }}>{m[3] ?? ''}</Text>
          <Text style={{ ...MONO, color: /^"/.test(m[4]) ? '#6AAB73' : '#2AACB8' }}>{m[4]}</Text>
        </Text>
      );
  }
  return (
    <View style={{ flexDirection: 'row' }}>
      <Text style={{ ...MONO, color: '#5A5D63', width: 26, textAlign: 'right', marginRight: 8 }}>{i + 1}</Text>
      {body}
    </View>
  );
}

function Pane({ title, msg, isReq, hi }: { title: string; msg: HttpMsg; isReq: boolean; hi?: string }) {
  return (
    <View style={{ backgroundColor: PANEL, borderRadius: 6, borderWidth: 1, borderColor: LINE, overflow: 'hidden' }}>
      <View style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: 10, paddingVertical: 6, borderBottomWidth: 1, borderColor: LINE }}>
        <Text style={{ color: '#E6E6E6', fontSize: 12, fontWeight: '700' }}>{title}</Text>
        <View style={{ flexDirection: 'row', gap: 10 }}>
          {['Pretty', 'Raw', 'Hex'].map((t, i) => (
            <Text key={t} style={{ fontSize: 11, color: i === 0 ? '#E6E6E6' : DIM, fontWeight: i === 0 ? '700' : '400', borderBottomWidth: i === 0 ? 2 : 0, borderColor: ORANGE }}>
              {t}
            </Text>
          ))}
        </View>
      </View>
      <ScrollView horizontal contentContainerStyle={{ padding: 8 }}>
        <View>
          {msg.lines.map((l, i) => (
            <View key={i} style={hi && l.includes(hi) ? { backgroundColor: 'rgba(255,102,51,0.22)' } : undefined}>
              <Colored line={l} i={i} isReq={isReq} />
            </View>
          ))}
        </View>
      </ScrollView>
    </View>
  );
}

/** A Burp Suite–style illustration for one control: Repeater request/response (+ Intruder or Autorize table). */
export function BurpView({ v }: { v: View_ }) {
  const [mode, setMode] = React.useState<'secure' | 'vuln'>('vuln');
  const res = mode === 'vuln' ? v.vuln : v.secure;
  const tabs = ['Dashboard', 'Target', 'Proxy', 'Intruder', 'Repeater', 'Collaborator', 'Extensions'];
  const active = v.tool === 'Autorize' ? 'Extensions' : 'Repeater';

  return (
    <View style={{ gap: 8 }}>
      <View style={{ flexDirection: 'row', gap: 8 }}>
        {(
          [
            ['vuln', '🚨 Vulnerable response', '#EF4444'],
            ['secure', '✅ Secure response', '#10B981'],
          ] as const
        ).map(([k, l, c]) => (
          <Pressable
            key={k}
            onPress={() => setMode(k)}
            style={{ flex: 1, alignItems: 'center', paddingVertical: 8, borderRadius: 12, borderWidth: 1, borderColor: mode === k ? c : 'rgba(148,163,184,0.25)', backgroundColor: mode === k ? c + '22' : 'transparent' }}>
            <Text style={{ fontSize: 12.5, fontWeight: '700', color: mode === k ? c : undefined }}>{l}</Text>
          </Pressable>
        ))}
      </View>

      <View style={{ backgroundColor: BG, borderRadius: 12, overflow: 'hidden', borderWidth: 1, borderColor: '#111' }}>
        {/* Window bar */}
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: '#151618' }}>
          {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
            <View key={c} style={{ width: 10, height: 10, borderRadius: 5, backgroundColor: c }} />
          ))}
          <Text style={{ color: DIM, fontSize: 11, marginLeft: 8 }}>Burp Suite Professional · Temporary project</Text>
        </View>
        {/* Tool tabs */}
        <ScrollView horizontal style={{ backgroundColor: '#232427', borderBottomWidth: 1, borderColor: LINE }} contentContainerStyle={{ paddingHorizontal: 6 }}>
          {tabs.map((t) => (
            <View key={t} style={{ paddingHorizontal: 10, paddingVertical: 8, borderBottomWidth: 2, borderColor: t === active ? ORANGE : 'transparent' }}>
              <Text style={{ fontSize: 12, color: t === active ? '#FFFFFF' : DIM, fontWeight: t === active ? '700' : '400' }}>{t}</Text>
            </View>
          ))}
        </ScrollView>

        <View style={{ padding: 8, gap: 8 }}>
          {v.tool === 'Autorize' && v.autorize ? (
            <View style={{ backgroundColor: PANEL, borderRadius: 6, borderWidth: 1, borderColor: LINE }}>
              <Text style={{ color: '#E6E6E6', fontSize: 12, fontWeight: '700', padding: 8 }}>Autorize · User B cookie replayed on every User A request</Text>
              {[['URL', 'Orig.', 'Modif.', 'Status']].concat(
                v.autorize.map((a) => {
                  const m = mode === 'vuln' ? a.modVuln : a.modSecure;
                  return [a.url, String(a.orig), String(m), m === 200 ? 'Bypassed!' : 'Enforced!'];
                })
              ).map((row, i) => (
                <View key={i} style={{ flexDirection: 'row', borderTopWidth: 1, borderColor: LINE, backgroundColor: i === 0 ? '#323438' : row[3] === 'Bypassed!' ? 'rgba(239,68,68,0.25)' : row[3] === 'Enforced!' ? 'rgba(16,185,129,0.2)' : undefined }}>
                  {row.map((c, j) => (
                    <Text key={j} numberOfLines={1} style={{ ...MONO, color: i === 0 ? DIM : '#D4D4D4', flex: j === 0 ? 3 : 1, padding: 5, fontWeight: j === 3 && i ? '700' : '400' }}>
                      {c}
                    </Text>
                  ))}
                </View>
              ))}
            </View>
          ) : null}

          {/* Repeater toolbar */}
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8 }}>
            <View style={{ backgroundColor: ORANGE, borderRadius: 4, paddingHorizontal: 14, paddingVertical: 5 }}>
              <Text style={{ color: '#fff', fontSize: 12, fontWeight: '700' }}>Send</Text>
            </View>
            <Text style={{ color: DIM, fontSize: 12 }}>‹  ›</Text>
            <Text style={{ color: DIM, fontSize: 11, flex: 1, textAlign: 'right' }} numberOfLines={1}>
              Target: https://{v.host}
            </Text>
          </View>

          <Pane title="Request" msg={v.req} isReq />
          <Pane title="Response" msg={res} isReq={false} hi={mode === 'vuln' ? v.grep : undefined} />

          <View style={{ flexDirection: 'row', justifyContent: 'space-between', paddingHorizontal: 2 }}>
            <Text style={{ color: DIM, fontSize: 11 }}>Done</Text>
            <Text style={{ color: DIM, fontSize: 11 }}>
              {res.bytes.toLocaleString()} bytes | {res.ms} millis
            </Text>
          </View>

          {v.intruder ? (
            <View style={{ backgroundColor: PANEL, borderRadius: 6, borderWidth: 1, borderColor: LINE }}>
              <Text style={{ color: '#E6E6E6', fontSize: 12, fontWeight: '700', padding: 8 }}>
                Intruder · Attack results · Grep-Match: {v.grep}
              </Text>
              {[['#', 'Payload', 'Status', 'Length', v.grep ?? 'Match']].concat(
                v.intruder.map((r) => {
                  const hit = mode === 'vuln' && (r.match || r.n === 1);
                  return [String(r.n), r.payload, String(r.status), String(hit ? r.len : 400 + (r.len % 30)), hit ? '✔' : ''];
                })
              ).map((row, i) => (
                <View key={i} style={{ flexDirection: 'row', borderTopWidth: 1, borderColor: LINE, backgroundColor: i === 0 ? '#323438' : row[4] ? 'rgba(255,102,51,0.18)' : undefined }}>
                  {row.map((c, j) => (
                    <Text key={j} numberOfLines={1} style={{ ...MONO, color: i === 0 ? DIM : j === 4 ? ORANGE : '#D4D4D4', flex: j === 1 ? 4 : j === 4 ? 1.4 : 1, padding: 5 }}>
                      {c}
                    </Text>
                  ))}
                </View>
              ))}
            </View>
          ) : null}
        </View>
      </View>
      <Text className="px-1 text-[11px] leading-4 text-muted-foreground">
        Illustration built from this test case against a sample target (app.example). Your real traffic will differ — compare the same fields.
      </Text>
    </View>
  );
}
