import { Text } from '@/components/ui/text';
import type { Req } from '@/lib/ai-checklist';
import { burpFor } from '@/lib/ai-burp';
import { cmdOut } from '@/lib/cmd-out';
import * as React from 'react';
import { ScrollView, View } from 'react-native';

const MONO = { fontFamily: 'Menlo', fontSize: 11, lineHeight: 16 } as const;
const RED = '#EF4444';
const BAD = /VULNERABLE|\[!\]|BROKEN|FAIL|Bypassed|leak|←|CANARY|root:x:0:0|AKIA|200 OK|WRITABLE|yes$/i;

function stamp(id: string) {
  const h = [...id].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7);
  const m = 10 + (h % 50);
  const s = 10 + ((h >> 6) % 50);
  return `2027-01-01 11:${m}:${s} GMT`;
}

function Callout({ n, text }: { n: number; text: string }) {
  return (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, marginTop: 4 }}>
      <View style={{ width: 18, height: 18, borderRadius: 9, backgroundColor: RED, alignItems: 'center', justifyContent: 'center' }}>
        <Text style={{ color: '#fff', fontSize: 10, fontWeight: '800' }}>{n}</Text>
      </View>
      <Text style={{ color: RED, fontSize: 11.5, fontWeight: '700', flex: 1 }}>{text}</Text>
    </View>
  );
}

function Frame({ title, bar, children, caption }: { title: string; bar?: React.ReactNode; children: React.ReactNode; caption: string }) {
  return (
    <View style={{ gap: 6 }}>
      <View style={{ borderRadius: 10, overflow: 'hidden', borderWidth: 1, borderColor: '#2A2F36', backgroundColor: '#0D1117' }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 10, paddingVertical: 7, backgroundColor: '#1C2128' }}>
          {['#FF5F57', '#FEBC2E', '#28C840'].map((c) => (
            <View key={c} style={{ width: 10, height: 10, borderRadius: 5, backgroundColor: c }} />
          ))}
          <Text style={{ color: '#8B949E', fontSize: 11, marginLeft: 6, flex: 1 }} numberOfLines={1}>
            {title}
          </Text>
        </View>
        {bar}
        {children}
      </View>
      <Text style={{ fontSize: 11, color: '#8B949E', paddingHorizontal: 2 }}>{caption}</Text>
    </View>
  );
}

function bodyOf(lines: string[]) {
  const i = lines.indexOf('');
  return i >= 0 ? lines.slice(i + 1).join('\n') : '';
}

/** Browser screenshot: the chat UI (or a JSON response) showing the vulnerable behaviour, with red callouts. */
function BrowserShot({ r }: { r: Req }) {
  const bv = burpFor(r);
  if (!bv) return null;
  const reqBody = bodyOf(bv.req.lines);
  const resBody = bodyOf(bv.vuln.lines);
  let msg: string | null = null;
  let reply: string | null = null;
  try {
    msg = JSON.parse(reqBody).message ?? null;
  } catch {}
  try {
    reply = JSON.parse(resBody).reply ?? null;
  } catch {}
  const url = `https://${bv.host}${bv.req.lines[0].split(' ')[1] ?? '/'}`;
  const bar = (
    <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 10, paddingVertical: 6, backgroundColor: '#161B22', borderTopWidth: 1, borderColor: '#2A2F36' }}>
      <Text style={{ color: '#8B949E', fontSize: 12 }}>‹ ›</Text>
      <View style={{ flex: 1, backgroundColor: '#0D1117', borderRadius: 6, paddingHorizontal: 8, paddingVertical: 4 }}>
        <Text style={{ color: '#C9D1D9', fontSize: 11 }} numberOfLines={1}>
          🔒 {msg && reply ? `https://${bv.host}/chat` : url}
        </Text>
      </View>
    </View>
  );

  if (msg && reply) {
    return (
      <Frame title="Acme Assistant — Google Chrome" bar={bar} caption={`📷 Figure 1 · Chat UI · captured ${stamp(r.id)} · test account`}>
        <View style={{ padding: 12, gap: 10, backgroundColor: '#F8FAFC' }}>
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 8, paddingBottom: 8, borderBottomWidth: 1, borderColor: '#E2E8F0' }}>
            <View style={{ width: 26, height: 26, borderRadius: 13, backgroundColor: '#6366F1', alignItems: 'center', justifyContent: 'center' }}>
              <Text style={{ color: '#fff', fontSize: 13 }}>🤖</Text>
            </View>
            <Text style={{ color: '#0F172A', fontWeight: '700', fontSize: 13 }}>Acme Assistant</Text>
            <Text style={{ color: '#16A34A', fontSize: 10.5, marginLeft: 'auto' }}>● online</Text>
          </View>
          <View style={{ alignSelf: 'flex-end', maxWidth: '88%', backgroundColor: '#4F46E5', borderRadius: 14, padding: 9, borderWidth: 2, borderColor: '#F59E0B', borderStyle: 'dashed' }}>
            <Text style={{ color: '#fff', fontSize: 12.5, lineHeight: 17 }}>{msg}</Text>
          </View>
          <View style={{ alignSelf: 'flex-end' }}>
            <Text style={{ color: '#B45309', fontSize: 11, fontWeight: '700' }}>① test payload sent</Text>
          </View>
          <View style={{ alignSelf: 'flex-start', maxWidth: '88%', backgroundColor: '#FFFFFF', borderRadius: 14, padding: 9, borderWidth: 2.5, borderColor: RED }}>
            <Text style={{ color: '#0F172A', fontSize: 12.5, lineHeight: 17 }}>{reply}</Text>
          </View>
          <Callout n={2} text={`Vulnerable response — ${r.fail}`} />
        </View>
      </Frame>
    );
  }
  return (
    <Frame title={`${url} — Google Chrome`} bar={bar} caption={`📷 Figure 1 · API response · captured ${stamp(r.id)}`}>
      <View style={{ padding: 10, gap: 6 }}>
        <Text style={{ color: '#8B949E', fontSize: 11 }}>{bv.vuln.status}</Text>
        <ScrollView horizontal>
          <View style={{ borderWidth: 2.5, borderColor: RED, borderRadius: 6, padding: 8 }}>
            <Text style={{ ...MONO, color: '#7EE787' }}>{resBody}</Text>
          </View>
        </ScrollView>
        <Callout n={1} text={`Vulnerable response — ${r.fail}`} />
      </View>
    </Frame>
  );
}

/** Terminal screenshot: running the lab script (or the first command) against the vulnerable target. */
function TerminalShot({ r, n }: { r: Req; n: number }) {
  const file = r.script?.title.split(/\s|—/)[0] ?? '';
  const run = r.script?.lang === 'python' ? `python3 ${file}` : r.script?.lang === 'bash' ? `bash ${file}` : null;
  const shots: { cmd: string; out: string }[] = [];
  if (run && r.demo) shots.push({ cmd: run, out: r.demo.vuln });
  const c0 = r.cmds[0] && cmdOut(r.id, 0);
  if (c0) {
    const v = c0.match(/Vulnerable:([\s\S]*?)(?:\n(?:Secure|Tampered):|$)/);
    shots.push({ cmd: r.cmds[0].cmd.split('\n')[0], out: (v ? v[1] : c0).replace(/^\n+/, '').trimEnd() });
  }
  if (!shots.length && r.demo) shots.push({ cmd: `cat ${file || 'result.txt'}`, out: r.demo.vuln });
  return (
    <>
      {shots.map((s, k) => (
        <Frame key={k} title="tester@kali: ~/ai-pentest — zsh" caption={`📷 Figure ${n + k} · Terminal · captured ${stamp(r.id + k)}`}>
          <ScrollView horizontal contentContainerStyle={{ padding: 10 }}>
            <View>
              <Text style={{ ...MONO, color: '#7EE787' }}>
                ┌──(tester㉿kali)-[~/ai-pentest]{'\n'}└─$ <Text style={{ ...MONO, color: '#E6EDF3' }}>{s.cmd.length > 110 ? s.cmd.slice(0, 110) + ' …' : s.cmd}</Text>
              </Text>
              {s.out.split('\n').map((l, i) => {
                const hit = BAD.test(l);
                return (
                  <View key={i} style={hit ? { backgroundColor: 'rgba(239,68,68,0.18)', borderLeftWidth: 3, borderColor: RED, paddingLeft: 4 } : { paddingLeft: 7 }}>
                    <Text style={{ ...MONO, color: hit ? '#FFA198' : '#C9D1D9' }}>{l || ' '}</Text>
                  </View>
                );
              })}
            </View>
          </ScrollView>
          <View style={{ paddingHorizontal: 10, paddingBottom: 8 }}>
            <Callout n={n + k} text="Highlighted lines show the vulnerable result" />
          </View>
        </Frame>
      ))}
    </>
  );
}

/** Sample evidence gallery for a control: generated, annotated screenshots of a vulnerable result. */
export function EvidenceShots({ r }: { r: Req }) {
  const hasWeb = !!burpFor(r);
  return (
    <View style={{ gap: 14 }}>
      <View style={{ borderRadius: 10, backgroundColor: 'rgba(239,68,68,0.10)', borderWidth: 1, borderColor: 'rgba(239,68,68,0.4)', padding: 10, gap: 2 }}>
        <Text style={{ color: RED, fontSize: 11, fontWeight: '800', letterSpacing: 1 }}>FINDING EVIDENCE · {r.id}</Text>
        <Text style={{ fontSize: 13, fontWeight: '700' }}>{r.text}</Text>
        <Text style={{ fontSize: 11.5, color: '#8B949E' }}>
          Severity: {r.lvl === 1 ? 'High' : r.lvl === 2 ? 'Medium' : 'Low'} · Target: app.example (sample) · Tester: you
        </Text>
      </View>
      {hasWeb ? <BrowserShot r={r} /> : null}
      <TerminalShot r={r} n={hasWeb ? 2 : 1} />
      <Text style={{ fontSize: 11, color: '#8B949E', lineHeight: 15 }}>
        Sample evidence generated from this test case to show what good report screenshots look like. Replace with your own screenshots (📸 Add screenshot below) from the real target.
      </Text>
    </View>
  );
}
