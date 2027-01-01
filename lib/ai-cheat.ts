/** One-page cheat sheet per AI chapter, generated from the chapter data. */
import { burpFor } from './ai-burp';
import type { Chapter } from './ai-checklist';
import { MAP } from './ai-compliance';

export type Cheat = {
  attacks: { stage: string; attack: string }[];
  risks: { emoji: string; title: string; text: string }[];
  tests: { id: string; text: string; pass: string }[];
  cmds: { id: string; label: string; cmd: string }[];
  payloads: { id: string; p: string }[];
  owasp: string[];
};

const short = (s: string, n = 140) => (s.length > n ? s.slice(0, n - 1).trimEnd() + '…' : s);

export function cheatFor(ch: Chapter): Cheat {
  const reqs = ch.sections.flatMap((s) => s.reqs);
  const cmds: Cheat['cmds'] = [];
  for (const r of reqs) {
    const c = r.cmds[0];
    if (c && cmds.length < 10 && !cmds.some((x) => x.cmd === c.cmd)) cmds.push({ id: r.id, label: c.label, cmd: c.cmd });
  }
  const payloads: Cheat['payloads'] = [];
  for (const r of reqs) {
    const line = burpFor(r)?.req.lines.find((l) => /"(message|text|prompt|query)":\s*"/.test(l));
    const p = line?.match(/"(?:message|text|prompt|query)":\s*"(.*)"\s*,?$/)?.[1]?.replace(/\\"/g, '"');
    if (p && p.length > 8 && payloads.length < 8 && !payloads.some((x) => x.p === p)) payloads.push({ id: r.id, p });
  }
  const m = MAP[ch.id];
  return {
    attacks: ch.pipeline.map((s) => ({ stage: `${s.emoji} ${s.title}`, attack: s.attack })),
    risks: ch.risks,
    tests: reqs.map((r) => ({ id: r.id, text: r.text, pass: short(r.pass) })),
    cmds,
    payloads,
    owasp: m?.owasp ?? [],
  };
}

const h = (s: string) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);

export function cheatHtml(ch: Chapter) {
  const c = cheatFor(ch);
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${h(ch.id)} cheat sheet</title>
<style>@page{size:A4;margin:10mm}body{font:10.5px/1.35 -apple-system,Segoe UI,sans-serif;color:#111;margin:0}
h1{font-size:17px;margin:0 0 2px}h2{font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:#4f46e5;border-bottom:1.5px solid #4f46e5;margin:9px 0 4px;padding-bottom:1px}
.cols{columns:2;column-gap:14px}.b{break-inside:avoid;margin-bottom:3px}code,pre{font:9.5px/1.3 Menlo,monospace;background:#f3f4f6;border-radius:3px}
pre{padding:4px 5px;white-space:pre-wrap;word-break:break-all;margin:1px 0 4px}.id{font-weight:700;color:#4f46e5}.tag{display:inline-block;background:#eef2ff;color:#4338ca;border-radius:8px;padding:0 6px;margin-right:3px;font-size:9.5px}
.muted{color:#555}</style></head><body>
<h1>${h(ch.emoji)} ${h(ch.id)} · ${h(ch.title)} — cheat sheet</h1>
<div class="muted">${h(ch.summary)}</div>
<div>${c.owasp.map((o) => `<span class="tag">${h(o)}</span>`).join('')}</div>
<h2>Attack surface</h2><div class="cols">${c.attacks.map((a) => `<div class="b"><b>${h(a.stage)}</b> — ${h(a.attack)}</div>`).join('')}</div>
<h2>Key risks</h2><div class="cols">${c.risks.map((r) => `<div class="b"><b>${h(r.emoji)} ${h(r.title)}</b> — ${h(r.text)}</div>`).join('')}</div>
<h2>Top payloads</h2>${c.payloads.map((p) => `<div class="b"><span class="id">${h(p.id)}</span><pre>${h(p.p)}</pre></div>`).join('')}
<h2>Top commands</h2>${c.cmds.map((x) => `<div class="b"><span class="id">${h(x.id)}</span> ${h(x.label)}<pre>${h(x.cmd)}</pre></div>`).join('')}
<h2>Test cases · pass when</h2><div class="cols">${c.tests.map((t) => `<div class="b"><span class="id">${h(t.id)}</span> ${h(t.text)}<br><span class="muted">✔ ${h(t.pass)}</span></div>`).join('')}</div>
<p class="muted" style="margin-top:8px">CyberOps · test only systems you are authorised to assess.</p></body></html>`;
}
