import { AttackFlow, PipelineDiagram } from '@/components/ai-visuals';
import { Badge, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Text } from '@/components/ui/text';
import { Textarea } from '@/components/ui/textarea';
import { ALL_REQS, findReq, LEVEL_COLOR, LEVEL_NAME, VERDICT, type Evidence, type Verdict } from '@/lib/ai-checklist';
import { useAiState } from '@/lib/ai-state';
import { AUTO_META, autoFor } from '@/lib/ai-auto';
import { dropFile, pickFile, pickPhoto } from '@/lib/ai-evidence';
import { burpFor } from '@/lib/ai-burp';
import { cmdOut } from '@/lib/cmd-out';
import { BurpView } from '@/components/burp-view';
import { EvidenceShots } from '@/components/evidence-shots';
import { PracticePanel } from '@/components/practice-panel';
import { AttackScene } from '@/components/ai-art';
import * as Clipboard from 'expo-clipboard';
import * as Haptics from 'expo-haptics';
import { router, useLocalSearchParams } from 'expo-router';
import { CheckIcon, CopyIcon } from 'lucide-react-native';
import * as React from 'react';
import { Alert, Image, Pressable, ScrollView, View } from 'react-native';

const VERDICTS: Verdict[] = ['pass', 'fail', 'na'];

type PartKey = 'learn' | 'threat' | 'practice' | 'steps' | 'cmds' | 'script' | 'auto' | 'burp' | 'results' | 'ask' | 'notes';
const PARTS: { k: PartKey; e: string; label: string; c: string; has: (r: any) => boolean }[] = [
  { k: 'learn', e: '📖', label: 'Learn', c: '#6366F1', has: () => true },
  { k: 'threat', e: '⚠️', label: 'Threat', c: '#EF4444', has: () => true },
  { k: 'practice', e: '🏋️', label: 'Practical', c: '#DC2626', has: () => true },
  { k: 'steps', e: '🔍', label: 'Steps', c: '#0EA5E9', has: () => true },
  { k: 'cmds', e: '💻', label: 'Commands', c: '#14B8A6', has: (r) => r.cmds.length > 0 },
  { k: 'script', e: '🧪', label: 'Script', c: '#8B5CF6', has: (r) => !!r.script },
  { k: 'burp', e: '🕷️', label: 'Burp', c: '#F97316', has: (r) => !!r.burp },
  { k: 'auto', e: '🤖', label: 'Automate', c: '#10B981', has: () => true },
  { k: 'results', e: '🖥️', label: 'Results', c: '#64748B', has: (r) => !!r.demo },
  { k: 'ask', e: '🎯', label: 'Pass / Fail', c: '#F59E0B', has: () => true },
  { k: 'notes', e: '📝', label: 'Evidence', c: '#EC4899', has: () => true },
];

export default function AiCheck() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const { state, verdict, patch } = useAiState();
  const [copied, setCopied] = React.useState<string | null>(null);
  const [part, setPart] = React.useState<PartKey | 'all'>('learn');
  const show = (k: PartKey) => part === 'all' || part === k;
  const found = findReq(id);
  if (!found)
    return (
      <Page title="Control">
        <Text>Control not found.</Text>
      </Page>
    );
  const { chapter, section, req: r } = found;
  const v = verdict(r.id);
  const i = ALL_REQS.findIndex((x) => x.id === r.id);
  const prev = ALL_REQS[i - 1];
  const next = ALL_REQS[i + 1];
  const go = (to: string) => router.replace({ pathname: '/ai/[id]', params: { id: to } });

  async function copy(cmd: string) {
    await Clipboard.setStringAsync(cmd);
    Haptics.selectionAsync().catch(() => {});
    setCopied(cmd);
    setTimeout(() => setCopied((c) => (c === cmd ? null : c)), 1500);
  }
  function setVerdict(x: Verdict) {
    Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Light).catch(() => {});
    patch(r.id, { s: v === x ? undefined : x });
  }

  return (
    <Page title={r.id}>
      {/* Requirement */}
      <Panel>
        <View className="flex-row flex-wrap items-center gap-2">
          <View className="rounded-lg bg-accent px-2 py-1">
            <Text className="text-xs font-bold text-accent-foreground">{r.id}</Text>
          </View>
          <Badge label={`Level ${r.lvl}`} color={LEVEL_COLOR[r.lvl]} />
          <Text className="text-xs text-muted-foreground">{section.id} · {section.title}</Text>
        </View>
        <Text className="text-[19px] font-bold leading-[26px]">{r.text}</Text>
        <Text className="text-xs text-muted-foreground">{LEVEL_NAME[r.lvl]}</Text>
      </Panel>

      {/* Verdict */}
      <View className="gap-2">
        <SectionTitle>Assessment result</SectionTitle>
        <View className="mt-2 flex-row gap-2">
          {VERDICTS.map((x) => {
            const on = v === x;
            const c = VERDICT[x].color;
            return (
              <Pressable
                key={x}
                onPress={() => setVerdict(x)}
                className="flex-1 items-center gap-1 rounded-2xl border py-3 active:opacity-70"
                style={{ borderColor: on ? c : 'rgba(148,163,184,0.25)', backgroundColor: on ? c + '22' : 'transparent' }}>
                <Text className="text-lg">{VERDICT[x].emoji}</Text>
                <Text className="text-[13px] font-bold" style={{ color: on ? c : undefined }}>
                  {VERDICT[x].label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      {/* Learn-by-tiles menu */}
      <View className="gap-2">
        <SectionTitle>🧭 Learn step by step</SectionTitle>
        <View className="flex-row flex-wrap" style={{ gap: 8 }}>
          {PARTS.filter((p) => p.has(r)).map((p, i) => {
            const on = part === p.k;
            return (
              <Pressable
                key={p.k}
                onPress={() => setPart(on ? 'all' : p.k)}
                style={{ width: '31.5%', borderColor: on ? p.c : 'rgba(148,163,184,0.25)', backgroundColor: on ? p.c + '22' : undefined }}
                className="items-center gap-0.5 rounded-2xl border bg-card px-1 py-2.5 active:opacity-70">
                <Text className="text-xl">{p.e}</Text>
                <Text className="text-center text-[12px] font-bold" style={{ color: on ? p.c : undefined }}>
                  {i + 1}. {p.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
        <Pressable onPress={() => setPart('all')} className="items-center py-1 active:opacity-70">
          <Text className="text-xs text-primary">{part === 'all' ? 'Showing everything · tap a tile to focus' : '📜 Show everything'}</Text>
        </Pressable>
      </View>

      {show('learn') && (
        <>
      <AttackScene r={r} />
      {/* Where it applies */}
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Where this control applies</Text>
        <View className="rounded-2xl bg-background p-3">
          <PipelineDiagram stages={chapter.pipeline} focus={section.stage} />
        </View>
      </Panel>

      {/* Plain explanation */}
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">📖 What this means</Text>
        <Text className="text-[15px] leading-[22px]">{r.plain}</Text>
      </Panel>

        </>
      )}

      {show('threat') && (
        <>
      {/* Threat model */}
      <SectionTitle>⚠️ Threat model</SectionTitle>
      <AttackFlow actor={r.risk.actor} vector={r.risk.vector} impact={r.risk.impact} />
      <View className="gap-1.5 rounded-2xl border-l-4 border-red-500 bg-red-500/10 p-3.5">
        <Text className="text-[11px] font-bold uppercase tracking-widest text-red-400">Example scenario</Text>
        <Text className="text-[14px] leading-[21px]">{r.risk.story}</Text>
      </View>

        </>
      )}

      {show('practice') && <PracticePanel r={r} />}

      {show('steps') && (
        <>
      {/* Procedure */}
      <SectionTitle>🔍 Verification procedure</SectionTitle>
      <Panel>
        {r.steps.map((s, n) => (
          <View key={n} className="flex-row gap-3">
            <View className="items-center">
              <View className="size-7 items-center justify-center rounded-full bg-primary">
                <Text className="text-xs font-bold text-primary-foreground">{n + 1}</Text>
              </View>
              {n < r.steps.length - 1 && <View className="w-0.5 flex-1 bg-border" style={{ minHeight: 12 }} />}
            </View>
            <Text className="flex-1 pb-3 pt-1 text-[14.5px] leading-5">{s}</Text>
          </View>
        ))}
      </Panel>

        </>
      )}

      {show('cmds') && (
        <>
      {/* Commands */}
      <SectionTitle>💻 Commands & tools</SectionTitle>
      <View className="gap-2.5">
        {r.cmds.map((c, ci) => {
          const ok = copied === c.cmd;
          return (
            <Pressable
              key={c.cmd}
              onPress={() => copy(c.cmd)}
              className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-80">
              <View className="flex-row items-center justify-between">
                <Text className="flex-1 text-sm font-semibold">{c.label}</Text>
                <View className="flex-row items-center gap-1">
                  {ok ? <CheckIcon color="#10B981" size={14} /> : <CopyIcon color="#64748B" size={14} />}
                  <Text className={ok ? 'text-xs font-semibold text-primary' : 'text-xs text-muted-foreground'}>
                    {ok ? 'Copied' : 'Copy'}
                  </Text>
                </View>
              </View>
              <View className="rounded-xl bg-background px-3 py-2.5">
                <Text className="font-mono text-[12.5px] leading-5 text-primary">
                  <Text className="font-mono text-muted-foreground">$ </Text>
                  {c.cmd}
                </Text>
              </View>
              {cmdOut(r.id, ci) ? (
                <View className="gap-1">
                  <Text className="text-[10.5px] font-bold uppercase tracking-widest text-muted-foreground">▶️ Example output</Text>
                  <ScrollView horizontal className="rounded-xl" style={{ backgroundColor: '#0B0F14' }} contentContainerStyle={{ padding: 10 }}>
                    <Text style={{ fontFamily: 'Menlo', fontSize: 11, lineHeight: 16, color: '#C9D1D9' }}>{cmdOut(r.id, ci)}</Text>
                  </ScrollView>
                </View>
              ) : null}
            </Pressable>
          );
        })}
        <Text className="px-1 text-xs text-muted-foreground">
          Replace values in &lt;angle brackets&gt;. Run only against systems you are authorised to test.
        </Text>
      </View>

        </>
      )}

      {show('script') && (
        <>
      {/* Hands-on lab */}
      {r.script && (
        <>
          <SectionTitle>🧪 Example script</SectionTitle>
          <Pressable
            onPress={() => copy(r.script!.code)}
            className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-80">
            <View className="flex-row items-center justify-between gap-2">
              <Text className="flex-1 text-sm font-semibold">{r.script.title}</Text>
              <Badge label={r.script.lang} color="#6366F1" />
              <View className="flex-row items-center gap-1">
                {copied === r.script.code ? <CheckIcon color="#10B981" size={14} /> : <CopyIcon color="#64748B" size={14} />}
                <Text className="text-xs text-muted-foreground">{copied === r.script.code ? 'Copied' : 'Copy'}</Text>
              </View>
            </View>
            <ScrollView horizontal className="rounded-xl bg-background" contentContainerStyle={{ padding: 12 }}>
              <Text className="font-mono text-[11.5px] leading-[17px] text-primary">{r.script.code}</Text>
            </ScrollView>
          </Pressable>
          {r.demo && (
            <View className="gap-2">
              <Text className="px-1 text-[13px] font-bold">▶️ Output when you run it</Text>
              {(
                [
                  ['✅ Against a secure system', r.demo.pass, '#10B981'],
                  ['🚨 Against a vulnerable system', r.demo.vuln, '#EF4444'],
                ] as const
              ).map(([label, out, c]) => (
                <View key={label} className="overflow-hidden rounded-xl" style={{ backgroundColor: '#0B0F14', borderWidth: 1, borderColor: c + '66' }}>
                  <View className="flex-row items-center gap-1.5 px-3 py-1.5" style={{ backgroundColor: '#151A21' }}>
                    {['#FF5F57', '#FEBC2E', '#28C840'].map((d) => (
                      <View key={d} style={{ width: 8, height: 8, borderRadius: 4, backgroundColor: d }} />
                    ))}
                    <Text className="ml-2 text-[11px] font-bold" style={{ color: c }}>
                      {label}
                    </Text>
                  </View>
                  <ScrollView horizontal contentContainerStyle={{ padding: 10 }}>
                    <Text style={{ fontFamily: 'Menlo', fontSize: 11.5, lineHeight: 17, color: '#C9D1D9' }}>
                      <Text style={{ fontFamily: 'Menlo', fontSize: 11.5, color: '#7EE787' }}>
                        tester@kali:~$ {r.script!.lang === 'python' ? `python3 ${r.script!.title.split(/\s|—/)[0]}` : r.script!.lang === 'bash' ? `bash ${r.script!.title.split(/\s|—/)[0]}` : `cat ${r.script!.title.split(/\s|—/)[0]}`}
                        {'\n'}
                      </Text>
                      {out}
                    </Text>
                  </ScrollView>
                </View>
              ))}
            </View>
          )}
        </>
      )}

        </>
      )}

      {show('auto') && (
        <>
      {(() => {
        const a = autoFor(r);
        const m = AUTO_META[a.level];
        return (
          <>
            <SectionTitle>🤖 Automation</SectionTitle>
            <View className="gap-2 rounded-2xl border p-3.5" style={{ borderColor: m.color + '66', backgroundColor: m.color + '14' }}>
              <View className="flex-row flex-wrap items-center gap-2">
                <Badge label={`${m.emoji} ${m.label}`} color={m.color} />
                <Badge label={a.tool} color="#6366F1" />
              </View>
              <Text className="text-[14px] leading-5">{a.how}</Text>
            </View>
            {a.code?.map((c) => (
              <Pressable
                key={c.title}
                onPress={() => copy(c.code)}
                className="gap-2 rounded-2xl border border-border bg-card p-3.5 active:opacity-80">
                <View className="flex-row items-center justify-between gap-2">
                  <Text className="flex-1 text-sm font-semibold">{c.title}</Text>
                  <Badge label={c.lang} color="#6366F1" />
                  <View className="flex-row items-center gap-1">
                    {copied === c.code ? <CheckIcon color="#10B981" size={14} /> : <CopyIcon color="#64748B" size={14} />}
                    <Text className="text-xs text-muted-foreground">{copied === c.code ? 'Copied' : 'Copy'}</Text>
                  </View>
                </View>
                <ScrollView horizontal className="rounded-xl bg-background" contentContainerStyle={{ padding: 12 }}>
                  <Text className="font-mono text-[11.5px] leading-[17px] text-primary">{c.code}</Text>
                </ScrollView>
              </Pressable>
            ))}
          </>
        );
      })()}

        </>
      )}

      {show('burp') && (
        <>
      {r.burp && (
        <>
          <SectionTitle>🕷️ How to test in Burp Suite</SectionTitle>
          {typeof r.burp === 'string' ? (
            <View className="flex-row gap-3 rounded-2xl border border-border bg-card p-3.5">
              <Text className="text-lg">ℹ️</Text>
              <Text className="flex-1 text-[14px] leading-5">{r.burp}</Text>
            </View>
          ) : (
            <Panel>
              {r.burp.map((s, n) => (
                <View key={n} className="flex-row gap-3 py-0.5">
                  <View className="size-6 items-center justify-center rounded-full" style={{ backgroundColor: '#F97316' }}>
                    <Text className="text-[11px] font-bold text-white">{n + 1}</Text>
                  </View>
                  <Text className="flex-1 pt-0.5 text-[14px] leading-5">{s}</Text>
                </View>
              ))}
            </Panel>
          )}
          {(() => {
            const bv = burpFor(r);
            return bv ? (
              <>
                <SectionTitle>📸 Burp Suite view · {bv.tool}</SectionTitle>
                <BurpView v={bv} />
              </>
            ) : null;
          })()}
        </>
      )}

        </>
      )}

      {show('results') && (
        <>
      {r.demo && (
        <>
          <SectionTitle>🖥️ Example results</SectionTitle>
          <View className="gap-2.5">
            {(
              [
                ['✅ Secure — pass', r.demo.pass, '#10B981'],
                ['🚨 Vulnerable', r.demo.vuln, '#EF4444'],
              ] as const
            ).map(([label, out, c]) => (
              <View key={label} className="gap-2 rounded-2xl border p-3" style={{ borderColor: c + '66', backgroundColor: c + '14' }}>
                <Text className="text-[11px] font-bold uppercase tracking-widest" style={{ color: c }}>
                  {label}
                </Text>
                <ScrollView horizontal className="rounded-xl bg-background" contentContainerStyle={{ padding: 10 }}>
                  <Text className="font-mono text-[11.5px] leading-[17px]">{out}</Text>
                </ScrollView>
              </View>
            ))}
          </View>
        </>
      )}

        </>
      )}

      {show('ask') && (
        <>
      {/* Questions */}
      <SectionTitle>❓ Questions for the system owner</SectionTitle>
      <Panel>
        {r.ask.map((q) => (
          <View key={q} className="flex-row gap-2.5 py-0.5">
            <Text className="text-primary">•</Text>
            <Text className="flex-1 text-[14.5px] leading-5">{q}</Text>
          </View>
        ))}
      </Panel>

      {/* Criteria */}
      <SectionTitle>🎯 Acceptance criteria</SectionTitle>
      <View className="gap-2.5">
        <View className="flex-row gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-3.5">
          <Text className="text-lg">✅</Text>
          <View className="flex-1 gap-0.5">
            <Text className="text-[11px] font-bold uppercase tracking-widest text-emerald-400">Pass</Text>
            <Text className="text-[14px] leading-5">{r.pass}</Text>
          </View>
        </View>
        <View className="flex-row gap-3 rounded-2xl border border-red-500/40 bg-red-500/10 p-3.5">
          <Text className="text-lg">❌</Text>
          <View className="flex-1 gap-0.5">
            <Text className="text-[11px] font-bold uppercase tracking-widest text-red-400">Fail</Text>
            <Text className="text-[14px] leading-5">{r.fail}</Text>
          </View>
        </View>
      </View>

        </>
      )}

      {show('notes') && (
        <>
      {/* Notes */}
      <SectionTitle>📷 Sample evidence screenshots</SectionTitle>
      <EvidenceShots r={r} />

      <SectionTitle>📝 Evidence & notes</SectionTitle>
      <Textarea
        placeholder="Record evidence: findings, screenshots referenced, configurations reviewed…"
        value={state[r.id]?.note ?? ''}
        onChangeText={(note) => patch(r.id, { note })}
        className="mt-2 min-h-28 rounded-2xl bg-card text-sm"
      />

      <View className="flex-row gap-2">
        {[
          ['📸 Add screenshot', () => pickPhoto(r.id)],
          ['📎 Add file', () => pickFile(r.id)],
        ].map(([l, fn]) => (
          <Pressable
            key={l as string}
            onPress={async () => {
              try {
                const e = await (fn as () => Promise<Evidence | null>)();
                if (e) patch(r.id, { ev: [...(state[r.id]?.ev ?? []), e] });
              } catch (err: any) {
                Alert.alert('Could not attach', String(err?.message ?? err));
              }
            }}
            className="flex-1 items-center rounded-2xl border border-dashed border-border bg-card py-3 active:opacity-70">
            <Text className="text-[13px] font-semibold">{l as string}</Text>
          </Pressable>
        ))}
      </View>
      {(state[r.id]?.ev ?? []).length > 0 && (
        <View className="flex-row flex-wrap" style={{ gap: 8 }}>
          {(state[r.id]?.ev ?? []).map((e) => (
            <Pressable
              key={e.uri}
              onLongPress={() => {
                dropFile(e);
                patch(r.id, { ev: (state[r.id]?.ev ?? []).filter((x) => x.uri !== e.uri) });
              }}
              style={{ width: '31.5%' }}
              className="gap-1 overflow-hidden rounded-xl border border-border bg-card active:opacity-70">
              {e.kind === 'image' ? (
                <Image source={{ uri: e.uri }} style={{ width: '100%', aspectRatio: 1 }} resizeMode="cover" />
              ) : (
                <View className="items-center justify-center" style={{ aspectRatio: 1 }}>
                  <Text className="text-3xl">📄</Text>
                </View>
              )}
              <Text className="px-1.5 pb-1.5 text-[10.5px] text-muted-foreground" numberOfLines={1}>
                {e.name}
              </Text>
            </Pressable>
          ))}
        </View>
      )}
      <Text className="px-1 text-[11px] text-muted-foreground">Long-press an attachment to remove it. Screenshots are added to the HTML report.</Text>
        </>
      )}

      {part !== 'all' && (() => {
        const list = PARTS.filter((p) => p.has(r));
        const i = list.findIndex((p) => p.k === part);
        const nx = list[i + 1];
        return nx ? (
          <Pressable onPress={() => setPart(nx.k)} className="items-center rounded-2xl bg-primary p-3.5 active:opacity-80">
            <Text className="font-bold text-primary-foreground">Next: {nx.e} {nx.label} ›</Text>
          </Pressable>
        ) : null;
      })()}

      {/* Prev / next */}
      <View className="flex-row gap-2.5">
        {prev ? (
          <Pressable onPress={() => go(prev.id)} className="flex-1 rounded-2xl border border-border bg-card p-3 active:opacity-70">
            <Text className="text-xs text-muted-foreground">‹ Previous</Text>
            <Text className="text-sm font-semibold">{prev.id}</Text>
          </Pressable>
        ) : (
          <View className="flex-1" />
        )}
        {next ? (
          <Pressable onPress={() => go(next.id)} className="flex-1 items-end rounded-2xl border border-border bg-card p-3 active:opacity-70">
            <Text className="text-xs text-muted-foreground">Next ›</Text>
            <Text className="text-sm font-semibold">{next.id}</Text>
          </Pressable>
        ) : (
          <View className="flex-1" />
        )}
      </View>
    </Page>
  );
}
