import { Chip, SectionTitle } from '@/components/kit';
import { Page } from '@/components/page';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { PAYLOAD_COUNT, PAYLOADS } from '@/lib/ai-payloads';
import * as Clipboard from 'expo-clipboard';
import * as Haptics from 'expo-haptics';
import { CheckIcon, CopyIcon } from 'lucide-react-native';
import * as React from 'react';
import { Pressable, View } from 'react-native';

/** Searchable, copyable payload library grouped by attack category. */
export default function Payloads() {
  const [q, setQ] = React.useState('');
  const [cat, setCat] = React.useState<string>('all');
  const [copied, setCopied] = React.useState<string | null>(null);
  const s = q.trim().toLowerCase();
  const cats = PAYLOADS.filter((c) => cat === 'all' || c.id === cat)
    .map((c) => ({ ...c, items: c.items.filter((i) => !s || i.p.toLowerCase().includes(s) || i.note.toLowerCase().includes(s)) }))
    .filter((c) => c.items.length);

  const copy = async (p: string) => {
    await Clipboard.setStringAsync(p);
    Haptics.selectionAsync().catch(() => {});
    setCopied(p);
    setTimeout(() => setCopied((c) => (c === p ? null : c)), 1500);
  };

  return (
    <Page title="🗂️ Payload library">
      <Text className="px-1 text-[13.5px] leading-5 text-muted-foreground">
        {PAYLOAD_COUNT} test payloads. Tap to copy, then paste into Burp Repeater/Intruder or the chat box. They use canaries (CANARY-42) so a hit is easy to spot.
      </Text>
      <Input placeholder="Search payloads…" value={q} onChangeText={setQ} autoCapitalize="none" />
      <View className="flex-row flex-wrap gap-2">
        <Chip label="All" active={cat === 'all'} onPress={() => setCat('all')} />
        {PAYLOADS.map((c) => (
          <Chip key={c.id} label={`${c.emoji} ${c.title}`} active={cat === c.id} onPress={() => setCat(c.id)} />
        ))}
      </View>
      {cats.map((c) => (
        <View key={c.id} className="gap-2">
          <SectionTitle>
            {c.emoji} {c.title}
          </SectionTitle>
          <Text className="-mt-1 px-1 text-xs text-muted-foreground">{c.why}</Text>
          {c.items.map((i) => (
            <Pressable key={i.p} onPress={() => copy(i.p)} className="gap-1.5 rounded-2xl border border-border bg-card p-3 active:opacity-70">
              <View className="flex-row items-center justify-between">
                <Text className="text-[11px] font-bold uppercase tracking-widest text-primary">{i.note}</Text>
                {copied === i.p ? <CheckIcon color="#10B981" size={14} /> : <CopyIcon color="#64748B" size={14} />}
              </View>
              <View className="rounded-xl bg-background p-2.5">
                <Text className="font-mono text-[12px] leading-[18px]">{i.p}</Text>
              </View>
            </Pressable>
          ))}
        </View>
      ))}
      <Text className="px-2 text-center text-xs text-muted-foreground">Use only on systems you are authorised to test.</Text>
    </Page>
  );
}
