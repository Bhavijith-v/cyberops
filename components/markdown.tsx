// A small Markdown viewer for the lab walkthroughs: headings, tables, lists, images,
// and code blocks you can tap to copy.
import { Text } from '@/components/ui/text';
import { ACCENT } from '@/lib/brand';
import * as Clipboard from 'expo-clipboard';
import { CheckIcon, CopyIcon } from 'lucide-react-native';
import * as React from 'react';
import { Image, Platform, Pressable, ScrollView, View } from 'react-native';

const MONO = Platform.select({ ios: 'Menlo', android: 'monospace', default: 'ui-monospace, Menlo, monospace' });

type Block =
  | { t: 'h'; level: number; text: string }
  | { t: 'p'; text: string }
  | { t: 'li'; text: string }
  | { t: 'code'; lang: string; text: string }
  | { t: 'table'; rows: string[][] }
  | { t: 'img'; alt: string; src: string }
  | { t: 'hr' };

function parse(md: string): Block[] {
  const lines = md.split('\n');
  const out: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const fence = line.match(/^```(\w*)/);
    if (fence) {
      const buf: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith('```')) buf.push(lines[i++]);
      i++;
      out.push({ t: 'code', lang: fence[1], text: buf.join('\n') });
      continue;
    }
    if (line.startsWith('|')) {
      const rows: string[][] = [];
      while (i < lines.length && lines[i].startsWith('|')) {
        const cells = lines[i]
          .replace(/\\\|/g, '\u0000')
          .split('|')
          .slice(1, -1)
          .map((c) => c.replace(/\u0000/g, '|').trim());
        if (!cells.every((c) => /^:?-+:?$/.test(c))) rows.push(cells);
        i++;
      }
      out.push({ t: 'table', rows });
      continue;
    }
    const img = line.match(/^!\[([^\]]*)\]\(([^)]+)\)/);
    const h = line.match(/^(#{1,6})\s+(.*)/);
    if (img) out.push({ t: 'img', alt: img[1], src: img[2] });
    else if (h) out.push({ t: 'h', level: h[1].length, text: h[2] });
    else if (/^---+\s*$/.test(line)) out.push({ t: 'hr' });
    else if (/^\s*[-*]\s+/.test(line)) out.push({ t: 'li', text: line.replace(/^\s*[-*]\s+/, '') });
    else if (/^\d+\.\s+/.test(line)) out.push({ t: 'li', text: line });
    else if (line.trim()) out.push({ t: 'p', text: line });
    i++;
  }
  return out;
}

/** **bold**, `code` and [links](…) inside a line. */
function Inline({ text, className }: { text: string; className?: string }) {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g).filter(Boolean);
  return (
    <Text className={className ?? 'text-sm leading-6'}>
      {parts.map((p, k) => {
        if (p.startsWith('**') && p.endsWith('**'))
          return (
            <Text key={k} className="font-bold">
              {p.slice(2, -2)}
            </Text>
          );
        if (p.startsWith('`') && p.endsWith('`'))
          return (
            <Text key={k} style={{ fontFamily: MONO, color: ACCENT }} className="text-[13px]">
              {p.slice(1, -1)}
            </Text>
          );
        const link = p.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
        if (link) return <Text key={k}>{link[1]}</Text>;
        return p;
      })}
    </Text>
  );
}

function Code({ lang, text }: { lang: string; text: string }) {
  const [copied, setCopied] = React.useState(false);
  const output = lang === 'output';
  const copy = async () => {
    await Clipboard.setStringAsync(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1200);
  };
  const Icon = copied ? CheckIcon : CopyIcon;
  return (
    <Pressable
      onPress={output ? undefined : copy}
      className={`overflow-hidden rounded-xl border ${output ? 'border-border bg-muted/40' : 'border-primary/30 bg-black/60'}`}>
      <View className="flex-row items-center justify-between px-3 pt-2">
        <Text className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          {output ? 'Output' : lang || 'code'}
        </Text>
        {!output && (
          <View className="flex-row items-center gap-1">
            <Icon size={12} color={ACCENT} />
            <Text className="text-[10px] text-primary">{copied ? 'Copied' : 'Tap to copy'}</Text>
          </View>
        )}
      </View>
      <ScrollView horizontal showsHorizontalScrollIndicator={false}>
        <Text
          selectable
          style={{ fontFamily: MONO }}
          className={`p-3 text-[12px] leading-5 ${output ? 'text-muted-foreground' : 'text-foreground'}`}>
          {text}
        </Text>
      </ScrollView>
    </Pressable>
  );
}

function Table({ rows }: { rows: string[][] }) {
  const [head, ...body] = rows;
  return (
    <View className="overflow-hidden rounded-xl border border-border">
      <View className="flex-row bg-muted/60">
        {head.map((c, k) => (
          <View key={k} className="flex-1 p-2">
            <Inline text={c} className="text-xs font-bold" />
          </View>
        ))}
      </View>
      {body.map((r, ri) => (
        <View key={ri} className="flex-row border-t border-border">
          {head.map((_, k) => (
            <View key={k} className="flex-1 p-2">
              <Inline text={r[k] ?? ''} className="text-xs leading-5" />
            </View>
          ))}
        </View>
      ))}
    </View>
  );
}

function Shot({ src, alt }: { src: string; alt: string }) {
  const [ratio, setRatio] = React.useState(16 / 10);
  const [failed, setFailed] = React.useState(false);
  React.useEffect(() => {
    Image.getSize(src, (w, h) => w && h && setRatio(w / h), () => {});
  }, [src]);
  if (failed) return null;
  return (
    <View className="gap-1">
      <Image
        source={{ uri: src }}
        onError={() => setFailed(true)}
        resizeMode="contain"
        style={{ width: '100%', aspectRatio: ratio, borderRadius: 12, backgroundColor: '#0B1220' }}
      />
      {!!alt && <Text className="text-[11px] italic text-muted-foreground">{alt}</Text>}
    </View>
  );
}

export function Markdown({ source, images = true }: { source: string; images?: boolean }) {
  const blocks = React.useMemo(() => parse(source), [source]);
  return (
    <View className="gap-3">
      {blocks.map((b, k) => {
        switch (b.t) {
          case 'h':
            return (
              <Inline
                key={k}
                text={b.text}
                className={b.level <= 3 ? 'mt-2 text-lg font-extrabold' : 'mt-2 text-base font-bold text-primary'}
              />
            );
          case 'li':
            return (
              <View key={k} className="flex-row gap-2 pl-1">
                <Text className="text-sm leading-6 text-primary">•</Text>
                <View className="flex-1">
                  <Inline text={b.text} />
                </View>
              </View>
            );
          case 'code':
            return <Code key={k} lang={b.lang} text={b.text} />;
          case 'table':
            return <Table key={k} rows={b.rows} />;
          case 'img':
            return images ? <Shot key={k} src={b.src} alt={b.alt} /> : null;
          case 'hr':
            return <View key={k} className="my-1 h-px bg-border" />;
          default:
            return <Inline key={k} text={b.text} />;
        }
      })}
    </View>
  );
}
