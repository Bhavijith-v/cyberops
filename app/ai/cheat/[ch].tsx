import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Button } from '@/components/ui/button';
import { Text } from '@/components/ui/text';
import { cheatFor, cheatHtml } from '@/lib/ai-cheat';
import { CHAPTERS } from '@/lib/ai-checklist';
import { shareText } from '@/lib/ai-report';
import * as Clipboard from 'expo-clipboard';
import { router, useLocalSearchParams } from 'expo-router';
import * as React from 'react';
import { Alert, Platform, Pressable, ScrollView, View } from 'react-native';

/** Printable one-page cheat sheet for one AI chapter. */
export default function AiCheat() {
  const { ch: id } = useLocalSearchParams<{ ch: string }>();
  const ch = CHAPTERS.find((c) => c.id === id) ?? CHAPTERS[0];
  const c = React.useMemo(() => cheatFor(ch), [ch]);
  const [copied, setCopied] = React.useState('');
  const copy = async (s: string) => {
    await Clipboard.setStringAsync(s);
    setCopied(s);
  };
  const share = async () => {
    try {
      const html = cheatHtml(ch);
      if (Platform.OS === 'web') {
        const w = window.open('', '_blank');
        w?.document.write(html);
        w?.document.close();
        setTimeout(() => w?.print(), 300);
      } else await shareText(`${ch.id}-cheatsheet.html`, html, 'text/html', 'public.html');
    } catch (e) {
      Alert.alert('Could not share', String(e));
    }
  };
  const Code = ({ s }: { s: string }) => (
    <Pressable onPress={() => copy(s)} className="rounded-xl bg-background p-2.5 active:opacity-70">
      <Text className="font-mono text-[11.5px] leading-4">{s}</Text>
      <Text className="mt-1 text-right text-[10px] text-muted-foreground">{copied === s ? '✅ copied' : 'tap to copy'}</Text>
    </Pressable>
  );
  return (
    <Page title={`📄 Cheat sheet · ${ch.id}`}>
      <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={{ gap: 6 }}>
        {CHAPTERS.map((x) => (
          <Chip key={x.id} label={`${x.emoji} ${x.id}`} active={x.id === ch.id} onPress={() => router.setParams({ ch: x.id })} />
        ))}
      </ScrollView>
      <Panel>
        <Text className="text-[17px] font-bold">{ch.emoji} {ch.title}</Text>
        <Text className="text-[13px] leading-5 text-muted-foreground">{ch.summary}</Text>
        {c.owasp.length ? <Text className="text-xs font-bold text-primary">{c.owasp.join(' · ')}</Text> : null}
      </Panel>
      <Button onPress={share}><Text>🖨️ Print / share as one page</Text></Button>

      <SectionTitle>🎯 Attack surface</SectionTitle>
      {c.attacks.map((a) => (
        <Text key={a.stage} className="px-1 text-[13px] leading-5"><Text className="font-bold">{a.stage}</Text> — {a.attack}</Text>
      ))}
      <SectionTitle>⚠️ Key risks</SectionTitle>
      {c.risks.map((r) => (
        <Text key={r.title} className="px-1 text-[13px] leading-5"><Text className="font-bold">{r.emoji} {r.title}</Text> — {r.text}</Text>
      ))}
      {c.payloads.length ? <SectionTitle>💉 Top payloads</SectionTitle> : null}
      {c.payloads.map((p) => (
        <View key={p.id} className="gap-1">
          <Text className="px-1 text-[11px] font-bold text-primary">{p.id}</Text>
          <Code s={p.p} />
        </View>
      ))}
      <SectionTitle>⌨️ Top commands</SectionTitle>
      {c.cmds.map((x) => (
        <View key={x.id + x.cmd} className="gap-1">
          <Text className="px-1 text-[11.5px]"><Text className="font-bold text-primary">{x.id}</Text> {x.label}</Text>
          <Code s={x.cmd} />
        </View>
      ))}
      <SectionTitle>✅ Test cases · pass when</SectionTitle>
      {c.tests.map((t) => (
        <Pressable key={t.id} onPress={() => router.push({ pathname: '/ai/[id]', params: { id: t.id } })} className="gap-0.5 rounded-xl border border-border bg-card p-2.5 active:opacity-70">
          <Text className="text-[12.5px] font-semibold"><Text className="font-bold text-primary">{t.id}</Text> {t.text}</Text>
          <Text className="text-[11.5px] leading-4 text-emerald-600">✔ {t.pass}</Text>
        </Pressable>
      ))}
    </Page>
  );
}
