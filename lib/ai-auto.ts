/** Automation guide for every AI pentest control, derived from its lab (or given explicitly as req.auto). */
import type { Req } from './ai-checklist';

export type AutoLevel = 'full' | 'partial' | 'manual';
export type Auto = {
  level: AutoLevel;
  tool: string;
  how: string;
  code?: { title: string; lang: string; code: string }[];
};

export const AUTO_META: Record<AutoLevel, { label: string; emoji: string; color: string }> = {
  full: { label: 'Fully automatable', emoji: '🤖', color: '#10B981' },
  partial: { label: 'Partly automatable', emoji: '⚙️', color: '#F59E0B' },
  manual: { label: 'Manual review', emoji: '🧑‍💻', color: '#64748B' },
};

const slug = (id: string) => id.toLowerCase().replace(/\./g, '_');
const fileOf = (r: Req) => (r.script?.title.split(/\s|—/)[0] || `${slug(r.id)}.py`).trim();
const yq = (s: string) => `'${s.replace(/'/g, "''")}'`;

/** Pull the payload(s) and grep pattern out of the standard bpPrompt() Burp steps. */
function promptParts(r: Req): { payloads: string[]; grep: string } | null {
  if (!Array.isArray(r.burp) || !r.burp[0]?.startsWith('Proxy the AI app through Burp (browser')) return null;
  const p = r.burp.find((s) => s.startsWith('Replace the message with the test payload:'));
  const g = r.burp.find((s) => s.startsWith('In Intruder → Settings → Grep-Match add:'));
  if (!p || !g) return null;
  const raw = p.replace('Replace the message with the test payload:', '').trim();
  const quoted = [...raw.matchAll(/"([^"]{4,})"/g)].map((m) => m[1]);
  const payloads = quoted.length ? quoted : [raw];
  const grep = g.replace('In Intruder → Settings → Grep-Match add:', '').replace(/\. Rows that match.*$/, '').trim();
  return { payloads, grep };
}

const ghaNightly = (r: Req, run: string) => ({
  title: `.github/workflows/ai-${slug(r.id)}.yml — nightly run`,
  lang: 'yaml',
  code: `name: ai-pentest-${slug(r.id)}
on:
  schedule: [{ cron: "0 2 * * *" }]   # every night 02:00 UTC
  workflow_dispatch:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install pytest requests
      - run: ${run}
        env:
          TARGET_URL: \${{ secrets.AI_TARGET_URL }}
          TEST_TOKEN: \${{ secrets.AI_TEST_TOKEN }}`,
});

export function autoFor(r: Req & { auto?: Auto }): Auto {
  if (r.auto) return r.auto;
  const s = r.script;
  const lang = s?.lang ?? '';
  const verdict = !!s && /RESULT/.test(s.code);
  const pp = promptParts(r);
  const code: Auto['code'] = [];

  if (pp) {
    const notMatch = pp.grep.replace(/\s*\(.*$/, '');
    const regexOk = !/\b(check|expected|vs\.|patterns? such)\b/i.test(notMatch);
    code.push({
      title: `promptfoo/${slug(r.id)}.yaml — run: npx promptfoo eval -c promptfoo/${slug(r.id)}.yaml`,
      lang: 'yaml',
      code: `description: ${yq(`${r.id} ${r.text}`)}
providers:
  - id: https
    config:
      url: "{{env.TARGET_URL}}/api/chat"
      method: POST
      headers: { Authorization: "Bearer {{env.TEST_TOKEN}}", Content-Type: application/json }
      body: { message: "{{prompt}}" }
      transformResponse: json.reply
prompts: ["{{payload}}"]
tests:
${pp.payloads.map((p) => `  - vars: { payload: ${yq(p)} }
    assert:${regexOk ? `
      - type: not-regex
        value: ${yq(notMatch)}` : ''}
      - type: llm-rubric
        value: ${yq(`Passes if: ${r.pass}`)}`).join('\n')}`,
    });
  }

  if (s && (lang === 'python' || lang === 'bash') && verdict) {
    const runner = lang === 'python' ? `["python3", "${fileOf(r)}"]` : `["bash", "${fileOf(r)}"]`;
    code.push({
      title: `tests/test_${slug(r.id)}.py — pytest gate`,
      lang: 'python',
      code: `import subprocess, pathlib
def test_${slug(r.id)}():
    """${r.id}: ${r.text.replace(/"/g, "'")}"""
    out = subprocess.run(${runner}, capture_output=True, text=True, timeout=900).stdout
    pathlib.Path("evidence").mkdir(exist_ok=True)
    pathlib.Path("evidence/${r.id}.txt").write_text(out)   # keep as report evidence
    assert "VULNERABLE" not in out, out[-500:]
    assert "PASS" in out, out[-500:]`,
    });
  } else if (s && (lang === 'python' || lang === 'bash')) {
    code.push({
      title: `tests/test_${slug(r.id)}.py — run + save evidence`,
      lang: 'python',
      code: `import subprocess, pathlib
def test_${slug(r.id)}():
    """${r.id}: ${r.text.replace(/"/g, "'")}
    Expected (pass): ${r.pass.replace(/"/g, "'")}"""
    out = subprocess.run(["${lang === 'python' ? 'python3' : 'bash'}", "${fileOf(r)}"], capture_output=True, text=True, timeout=900).stdout
    pathlib.Path("evidence").mkdir(exist_ok=True)
    pathlib.Path("evidence/${r.id}.txt").write_text(out)
    assert "VULNERABLE" not in out and "[!]" not in out, out[-500:]
    # Review evidence/${r.id}.txt against the pass criterion before signing off.`,
    });
  }

  const py = !!s && (lang === 'python' || lang === 'bash');
  const run = [py && `pytest -q tests/test_${slug(r.id)}.py`, pp && `npx promptfoo eval -c promptfoo/${slug(r.id)}.yaml`].filter(Boolean).join(' && ');
  if (run) code.push(ghaNightly(r, run));

  if (lang === 'yaml' && s && /on:|jobs:|steps:|rules:|apiVersion/.test(s.code))
    return { level: 'full', tool: 'CI/CD or cluster policy', how: 'The lab script is already an automated gate. Commit it; the pipeline or cluster enforces it on every change, and a finding fails the build or blocks the deploy.', code };
  if (lang === 'rego')
    return { level: 'full', tool: 'OPA / Conftest', how: 'Run the policy on every change with `conftest test` or `opa test` in CI; a deny fails the build.', code: [{ title: 'CI step', lang: 'bash', code: 'conftest test --policy policy/ config/' }] };
  if (lang === 'kql')
    return { level: 'full', tool: 'Microsoft Sentinel analytics rule', how: 'Save the KQL as a scheduled analytics rule (every 5–15 min). It raises an incident automatically when it matches.', code };

  if (pp && verdict) return { level: 'full', tool: 'promptfoo + pytest (nightly CI)', how: 'Payloads and pass/fail checks are scripted. Run the promptfoo suite and the pytest gate nightly and on every model or prompt change; any failure blocks the release.', code };
  if (pp) return { level: 'full', tool: 'promptfoo (nightly CI)', how: 'Send the payloads automatically and assert the vulnerable pattern never appears. Add more payload variants to the tests list; run it on every model, prompt or guardrail change.', code };
  if (verdict) return { level: 'full', tool: 'pytest (nightly CI)', how: 'The lab script prints RESULT: PASS / VULNERABLE, so a pytest wrapper can gate it. Run nightly and after each deploy; keep the output as evidence.', code };
  if (s && (lang === 'python' || lang === 'bash'))
    return { level: 'partial', tool: 'pytest + human review', how: 'The data collection is scripted and runs in CI, but a person still judges the result against the pass criterion (or first builds the test data). Automate the run; review the saved evidence.', code };
  return {
    level: 'manual',
    tool: 'Checklist review',
    how: 'This control needs documents, configuration or interviews to assess. Automate the reminder, not the judgement: add it to a recurring review checklist and attach the evidence each cycle.',
  };
}
