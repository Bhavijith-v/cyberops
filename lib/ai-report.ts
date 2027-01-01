/** Build an AI pentest findings report (Markdown + printable HTML) from saved verdicts and notes. */
import { File, Paths } from 'expo-file-system';
import * as Sharing from 'expo-sharing';
import { Platform } from 'react-native';
import { CHAPTERS, type CheckState, type Evidence, type Req, type Verdict } from './ai-checklist';

export type Scope = 'fail' | 'checked' | 'all';
export type Meta = { target: string; tester: string; engagement?: string };

const SEV: Record<number, string> = { 1: 'High', 2: 'Medium', 3: 'Low' };
// Level-1 (baseline) failures are the most serious gap.

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const today = () => new Date().toISOString().slice(0, 10);

type Row = { ch: (typeof CHAPTERS)[number]; r: Req; v?: Verdict; note?: string; ev?: Evidence[] };

export function collect(verdict: (id: string) => Verdict | undefined, state: Record<string, CheckState>, scope: Scope) {
  const rows: Row[] = [];
  for (const ch of CHAPTERS)
    for (const s of ch.sections)
      for (const r of s.reqs) {
        const v = verdict(r.id);
        if (scope === 'fail' && v !== 'fail') continue;
        if (scope === 'checked' && !v) continue;
        rows.push({ ch, r, v, note: state[r.id]?.note, ev: state[r.id]?.ev });
      }
  const stats = CHAPTERS.map((ch) => {
    const reqs = ch.sections.flatMap((s) => s.reqs);
    const vs = reqs.map((r) => verdict(r.id));
    return { ch, total: reqs.length, pass: vs.filter((x) => x === 'pass').length, fail: vs.filter((x) => x === 'fail').length, na: vs.filter((x) => x === 'na').length };
  });
  return { rows, stats };
}

export function toMarkdown(meta: Meta, data: ReturnType<typeof collect>) {
  const { rows, stats } = data;
  const fails = rows.filter((x) => x.v === 'fail');
  const L: string[] = [];
  L.push(`# AI Security Assessment — ${meta.target || 'Target system'}`, '');
  L.push(...(meta.engagement ? [`**Engagement:** ${meta.engagement}  `] : []), `**Date:** ${today()}  `, `**Tester:** ${meta.tester || '—'}  `, `**Findings:** ${fails.length}`, '');
  L.push('## Summary', '', '| Chapter | Pass | Fail | N/A | Open |', '|---|---|---|---|---|');
  for (const s of stats) {
    if (!s.pass && !s.fail && !s.na) continue;
    L.push(`| ${s.ch.id} ${s.ch.title} | ${s.pass} | ${s.fail} | ${s.na} | ${s.total - s.pass - s.fail - s.na} |`);
  }
  L.push('');
  if (fails.length) {
    L.push('## Findings', '');
    fails.forEach(({ ch, r, note, ev }, i) => {
      L.push(`### ${i + 1}. ${r.id} — ${r.text}`, '');
      L.push(`- **Chapter:** ${ch.id} ${ch.title}`, `- **Severity:** ${SEV[r.lvl]} (Level ${r.lvl} control)`, `- **Threat:** ${r.risk.actor} · ${r.risk.vector} → ${r.risk.impact}`, '');
      L.push(`**Observed:** ${note?.trim() || r.fail}`, '', `**Expected:** ${r.pass}`, '');
      L.push('**How it was tested:**', ...r.steps.map((s, n) => `${n + 1}. ${s}`), '');
      if (ev?.length) L.push('**Attached evidence:** ' + ev.map((e) => e.name).join(', '), '');
      else if (r.demo) L.push('**Evidence (example):**', '```', r.demo.vuln, '```', '');
    });
  }
  const other = rows.filter((x) => x.v !== 'fail');
  if (other.length) {
    L.push('## Other controls', '', '| Control | Result | Notes |', '|---|---|---|');
    for (const { r, v, note } of other) L.push(`| ${r.id} ${r.text} | ${v ? v.toUpperCase() : 'OPEN'} | ${(note || '').replace(/\n/g, ' ')} |`);
    L.push('');
  }
  L.push('---', '_Testing was limited to systems the tester was authorised to assess._');
  return L.join('\n');
}

export function toHtml(meta: Meta, data: ReturnType<typeof collect>, imgs: Record<string, string> = {}) {
  const { rows, stats } = data;
  const fails = rows.filter((x) => x.v === 'fail');
  const color: Record<string, string> = { High: '#dc2626', Medium: '#d97706', Low: '#16a34a' };
  const sum = stats
    .filter((s) => s.pass || s.fail || s.na)
    .map((s) => `<tr><td>${s.ch.emoji} ${s.ch.id} ${esc(s.ch.title)}</td><td>${s.pass}</td><td>${s.fail}</td><td>${s.na}</td><td>${s.total - s.pass - s.fail - s.na}</td></tr>`)
    .join('');
  const f = fails
    .map(({ ch, r, note, ev }, i) => {
      const shots = (ev ?? []).map((e) => (imgs[e.uri] ? `<figure><img src="${imgs[e.uri]}" alt=""><figcaption>${esc(e.name)}</figcaption></figure>` : `<p>📎 ${esc(e.name)}</p>`)).join('');
      const sev = SEV[r.lvl];
      return `<section class="f"><h3>${i + 1}. ${r.id} — ${esc(r.text)} <span class="sev" style="background:${color[sev]}">${sev}</span></h3>
<p class="m">${ch.emoji} ${ch.id} ${esc(ch.title)} · ${esc(r.risk.vector)} → ${esc(r.risk.impact)}</p>
<p><b>Observed:</b> ${esc(note?.trim() || r.fail)}</p><p><b>Expected:</b> ${esc(r.pass)}</p>
<ol>${r.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>${shots || (r.demo ? `<pre>${esc(r.demo.vuln)}</pre>` : '')}</section>`;
    })
    .join('');
  const other = rows
    .filter((x) => x.v !== 'fail')
    .map(({ r, v, note }) => `<tr><td>${r.id}</td><td>${esc(r.text)}</td><td>${v ? v.toUpperCase() : 'OPEN'}</td><td>${esc(note || '')}</td></tr>`)
    .join('');
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Security Assessment — ${esc(meta.target || 'Target')}</title><style>
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#0f172a;max-width:860px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin:0 0 4px}h2{margin-top:32px;border-bottom:2px solid #e2e8f0;padding-bottom:4px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #e2e8f0;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f1f5f9}
.f{border:1px solid #e2e8f0;border-left:4px solid #dc2626;border-radius:8px;padding:4px 16px;margin:14px 0;page-break-inside:avoid}
.sev{color:#fff;border-radius:6px;padding:1px 8px;font-size:12px;vertical-align:middle}.m{color:#64748b;margin-top:-6px}
figure{margin:10px 0}figure img{max-width:100%;border:1px solid #e2e8f0;border-radius:6px}figcaption{color:#64748b;font-size:12px}
pre{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:6px;white-space:pre-wrap;font-size:12px}
</style></head><body>
<h1>AI Security Assessment — ${esc(meta.target || 'Target system')}</h1>
<p>${meta.engagement ? `Engagement: ${esc(meta.engagement)} · ` : ''}Date: ${today()} · Tester: ${esc(meta.tester || '—')} · Findings: <b>${fails.length}</b></p>
<h2>Summary</h2><table><tr><th>Chapter</th><th>Pass</th><th>Fail</th><th>N/A</th><th>Open</th></tr>${sum}</table>
${fails.length ? `<h2>Findings</h2>${f}` : ''}
${other ? `<h2>Other controls</h2><table><tr><th>ID</th><th>Control</th><th>Result</th><th>Notes</th></tr>${other}</table>` : ''}
<p style="color:#64748b;margin-top:32px">Testing was limited to systems the tester was authorised to assess.</p></body></html>`;
}

/** Save and share (phone) or download (web). */
export async function shareReport(name: string, text: string, kind: 'md' | 'html') {
  const mime = kind === 'md' ? 'text/markdown' : 'text/html';
  const fname = `${name}-${today()}.${kind}`;
  if (Platform.OS === 'web') {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = fname;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }
  const file = new File(Paths.cache, fname);
  if (file.exists) file.delete();
  file.create();
  file.write(text);
  await Sharing.shareAsync(file.uri, { mimeType: mime, UTI: kind === 'md' ? 'net.daringfireball.markdown' : 'public.html', dialogTitle: 'Share report' });
}

/** Save and share any text file (phone) or download it (web). */
export async function shareText(fname: string, text: string, mime: string, uti: string) {
  if (Platform.OS === 'web') {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = fname;
    a.click();
    URL.revokeObjectURL(url);
    return;
  }
  const file = new File(Paths.cache, fname);
  if (file.exists) file.delete();
  file.create();
  file.write(text);
  await Sharing.shareAsync(file.uri, { mimeType: mime, UTI: uti, dialogTitle: 'Share file' });
}
