import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { LEVEL_COLOR, VERDICT } from '@/lib/ai-checklist';
import { collect, type Scope, shareReport, toHtml, toMarkdown } from '@/lib/ai-report';
import { dataUrl } from '@/lib/ai-evidence';
import { engKey, useAiState, useEngagements } from '@/lib/ai-state';
import { usePersistentState } from '@/lib/storage';
import * as Clipboard from 'expo-clipboard';
import { router } from 'expo-router';
import * as React from 'react';
import { Alert, Platform, Pressable, View } from 'react-native';

const SCOPES: { k: Scope; label: string }[] = [
  { k: 'fail', label: '❌ Findings only' },
  { k: 'checked', label: '✅ All checked' },
  { k: 'all', label: '📋 Everything' },
];

/** Report builder: turn pass/fail verdicts and notes into a shareable findings report. */
export default function AiReport() {
  const { state, verdict } = useAiState();
  const eng = useEngagements();
  const [meta0, setMeta] = usePersistentState(engKey('ai.report.meta', eng.active), { target: '', tester: '' });
  const meta = { ...meta0, engagement: eng.current.name };
  const [scope, setScope] = React.useState<Scope>('fail');
  const [msg, setMsg] = React.useState('');
  const data = React.useMemo(() => collect(verdict, state, scope), [state, scope]); // eslint-disable-line react-hooks/exhaustive-deps
  const checked = data.stats.reduce((a, s) => a + s.pass + s.fail + s.na, 0);
  const name = (meta.target || 'ai-assessment').toLowerCase().replace(/[^a-z0-9]+/g, '-');

  const flash = (m: string) => {
    setMsg(m);
    setTimeout(() => setMsg(''), 2000);
  };
  const share = async (kind: 'md' | 'html') => {
    try {
      const imgs: Record<string, string> = {};
      if (kind === 'html')
        for (const row of data.rows.filter((x) => x.v === 'fail'))
          for (const e of row.ev ?? []) {
            const u = await dataUrl(e);
            if (u) imgs[e.uri] = u;
          }
      await shareReport(name, kind === 'md' ? toMarkdown(meta, data) : toHtml(meta, data, imgs), kind);
    } catch (e: any) {
      if (Platform.OS === 'web') flash(String(e?.message ?? e));
      else Alert.alert('Could not share', String(e?.message ?? e));
    }
  };

  return (
    <Page title="📝 Report builder">
      <Panel>
        <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">Report details · 🎯 {eng.current.name}</Text>
        <Input placeholder="Target system (e.g. Acme support chatbot)" value={meta.target} onChangeText={(t) => setMeta((m) => ({ ...m, target: t }))} />
        <Input placeholder="Tester name" value={meta.tester} onChangeText={(t) => setMeta((m) => ({ ...m, tester: t }))} />
      </Panel>

      <View className="flex-row gap-3">
        {[
          ['Checked', checked, '#6366F1'],
          ['Findings', data.stats.reduce((a, s) => a + s.fail, 0), VERDICT.fail.color],
          ['Passed', data.stats.reduce((a, s) => a + s.pass, 0), VERDICT.pass.color],
        ].map(([l, n, c]) => (
          <View key={l as string} className="flex-1 items-center gap-0.5 rounded-2xl border border-border bg-card p-3">
            <Text className="text-2xl font-bold" style={{ color: c as string }}>
              {n}
            </Text>
            <Text className="text-xs text-muted-foreground">{l}</Text>
          </View>
        ))}
      </View>

      <View className="flex-row flex-wrap gap-2">
        {SCOPES.map((s) => (
          <Chip key={s.k} label={s.label} active={scope === s.k} onPress={() => setScope(s.k)} />
        ))}
      </View>

      <View className="gap-2">
        <Button onPress={() => share('html')}>
          <Text>📄 Share printable report (HTML → PDF)</Text>
        </Button>
        <Button variant="outline" onPress={() => share('md')}>
          <Text>📝 Share Markdown</Text>
        </Button>
        <Button
          variant="outline"
          onPress={async () => {
            await Clipboard.setStringAsync(toMarkdown(meta, data));
            flash('Copied Markdown ✓');
          }}>
          <Text>📋 Copy Markdown</Text>
        </Button>
        {msg ? <Text className="text-center text-xs text-muted-foreground">{msg}</Text> : null}
        <Text className="px-1 text-xs leading-4 text-muted-foreground">
          Tip: open the HTML file and use Print → Save as PDF. Notes you write on a control appear as the “Observed” text.
        </Text>
      </View>

      <SectionTitle>🔎 Preview · {data.rows.length} controls</SectionTitle>
      {data.rows.length === 0 ? (
        <Panel>
          <Text className="text-[14px] text-muted-foreground">
            Nothing here yet. Open a control and mark it Pass / Fail / N/A — it will show up in the report.
          </Text>
        </Panel>
      ) : (
        <View className="gap-2">
          {data.rows.slice(0, 80).map(({ r, v, note }) => (
            <Pressable
              key={r.id}
              onPress={() => router.push({ pathname: '/ai/[id]', params: { id: r.id } })}
              className="flex-row items-center gap-3 rounded-2xl border border-border bg-card p-3 active:opacity-70">
              <Text className="text-base">{v ? VERDICT[v].emoji : '○'}</Text>
              <View className="flex-1 gap-0.5">
                <View className="flex-row items-center gap-2">
                  <Text className="text-xs font-semibold text-muted-foreground">{r.id}</Text>
                  <View className="rounded px-1.5" style={{ backgroundColor: LEVEL_COLOR[r.lvl] + '26' }}>
                    <Text className="text-[10px] font-bold" style={{ color: LEVEL_COLOR[r.lvl] }}>
                      L{r.lvl}
                    </Text>
                  </View>
                </View>
                <Text className="text-[13.5px] leading-[18px]" numberOfLines={2}>
                  {r.text}
                </Text>
                {note ? (
                  <Text className="text-[12px] text-muted-foreground" numberOfLines={1}>
                    📝 {note}
                  </Text>
                ) : null}
              </View>
            </Pressable>
          ))}
          {data.rows.length > 80 ? (
            <Text className="text-center text-xs text-muted-foreground">…and {data.rows.length - 80} more in the exported report</Text>
          ) : null}
        </View>
      )}
    </Page>
  );
}
