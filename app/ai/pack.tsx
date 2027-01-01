import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { CHAPTERS } from '@/lib/ai-checklist';
import { buildPack } from '@/lib/ai-pack';
import { shareText } from '@/lib/ai-report';
import * as Clipboard from 'expo-clipboard';
import * as React from 'react';
import { Alert, Platform, View } from 'react-native';

/** Export the automation pack: one bash file that writes every lab, pytest gate, promptfoo suite and CI workflow. */
export default function AutomationPack() {
  const [sel, setSel] = React.useState<string[]>(CHAPTERS.map((c) => c.id));
  const [msg, setMsg] = React.useState('');
  const pack = React.useMemo(() => buildPack(sel), [sel]);
  const toggle = (id: string) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));

  const share = async () => {
    try {
      await shareText('ai-pentest-pack.sh', pack.script, 'application/x-sh', 'public.shell-script');
    } catch (e: any) {
      if (Platform.OS === 'web') setMsg(String(e?.message ?? e));
      else Alert.alert('Could not share', String(e?.message ?? e));
    }
  };

  return (
    <Page title="📦 Automation pack">
      <Panel>
        <Text className="text-[14px] leading-5">
          One file builds a full test-suite folder on your laptop: every lab script, pytest gates, promptfoo attack suites, a nightly GitHub Actions workflow and a README.
        </Text>
        <View className="rounded-xl bg-background p-3">
          <Text className="font-mono text-[12.5px] text-primary">$ bash ai-pentest-pack.sh</Text>
          <Text className="font-mono text-[12.5px] text-primary">$ cd ai-pentest-pack && pytest -q tests/</Text>
        </View>
      </Panel>

      <View className="flex-row gap-3">
        {[
          ['Controls', pack.controls],
          ['pytest', pack.tests],
          ['promptfoo', pack.suites],
          ['Files', pack.files],
        ].map(([l, n]) => (
          <View key={l} className="flex-1 items-center rounded-2xl border border-border bg-card p-2.5">
            <Text className="text-xl font-bold text-primary">{n}</Text>
            <Text className="text-[11px] text-muted-foreground">{l}</Text>
          </View>
        ))}
      </View>

      <View className="gap-2">
        <Button onPress={share} disabled={!sel.length}>
          <Text>📦 Share ai-pentest-pack.sh</Text>
        </Button>
        <Button
          variant="outline"
          disabled={!sel.length}
          onPress={async () => {
            await Clipboard.setStringAsync(pack.script);
            setMsg('Copied ✓ — paste into a file on your laptop');
            setTimeout(() => setMsg(''), 2500);
          }}>
          <Text>📋 Copy script</Text>
        </Button>
        {msg ? <Text className="text-center text-xs text-muted-foreground">{msg}</Text> : null}
      </View>

      <SectionTitle>Chapters to include</SectionTitle>
      <View className="flex-row flex-wrap gap-2">
        <Chip label="All" active={sel.length === CHAPTERS.length} onPress={() => setSel(CHAPTERS.map((c) => c.id))} />
        <Chip label="None" active={!sel.length} onPress={() => setSel([])} />
        {CHAPTERS.map((c) => (
          <Chip key={c.id} label={`${c.emoji} ${c.id}`} active={sel.includes(c.id)} onPress={() => toggle(c.id)} />
        ))}
      </View>
      <Text className="px-1 text-xs leading-4 text-muted-foreground">Edit target URLs and tokens in labs/ before running. Only test systems you are authorised to assess.</Text>
    </Page>
  );
}
