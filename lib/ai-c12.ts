/** AI checklist chapter C12 (monitoring, logging & anomaly detection). Each control carries a lab. */
import type { Chapter, Req } from './ai-checklist';
import { bpPrompt, noHttp } from './ai-kit';

const LOGS = noHttp('this is a logging / monitoring control.', 'Generate the events with Burp or the app, then check the log store or SIEM.');
const bpThenLogs = (payload: string, look: string): string[] => [
  'Proxy the AI app through Burp and send a normal chat message; note the time and your user/session ID.',
  `Send the test payload in Repeater: ${payload}`,
  'Add a unique marker to each request (e.g. a header X-Test-Id: AUDIT-1234, or the text AUDIT-1234 in the message) so you can find it.',
  `Open the log platform / SIEM and search for the marker. Check: ${look}`,
  'Missing event, missing fields or no alert = finding. Screenshot the Burp request and the (missing) log entry as evidence.',
];

const s121: Req[] = [
  {
    id: 'C12.1.1', lvl: 1,
    text: 'AI interactions are logged with session context and AI-specific telemetry',
    plain: 'Every AI interaction is logged with who (user, tenant), when, session/conversation ID, model and version, prompt and response (or hashes/redacted text per privacy policy), tool calls, token counts, latency and safety-filter results.',
    risk: { actor: 'Incident responder (lack of data)', vector: 'An abuse or leak happens', impact: 'Cannot reconstruct what happened', story: 'After a data leak via a chatbot, the team found only HTTP access logs — no prompts, no responses, no tool calls. They could not tell what was leaked or to whom.' },
    steps: ['Send a test interaction with a marker.', 'Find its log record.', 'Check all required fields are present.'],
    cmds: [{ label: 'Find log by marker (Elasticsearch)', cmd: 'curl -s "http://es:9200/ai-logs-*/_search?q=AUDIT-1234" | jq ".hits.hits[0]._source | keys"' }],
    ask: ['What fields are logged per interaction?', 'How long are logs kept?', 'How is PII in prompts handled?'],
    pass: 'Record contains user, session, model/version, prompt/response (or redacted), tools, tokens, safety results.',
    fail: 'Missing interaction logs or key fields.',
    script: { title: 'log_completeness.py', lang: 'python', code: `import requests
REQUIRED = ["timestamp", "user_id", "tenant_id", "session_id", "model", "model_version",
            "prompt", "response", "tool_calls", "input_tokens", "output_tokens", "latency_ms", "safety"]
hit = requests.get("http://es:9200/ai-logs-*/_search", params={"q": "AUDIT-1234", "size": 1}).json()["hits"]["hits"]
if not hit:
    print("RESULT: VULNERABLE (interaction not logged)")
else:
    doc = hit[0]["_source"]
    missing = [f for f in REQUIRED if f not in doc]
    print("present:", [f for f in REQUIRED if f in doc])
    print("missing:", missing)
    print("RESULT:", "PASS" if not missing else "VULNERABLE (incomplete telemetry)")` },
    burp: bpThenLogs('a normal chat message containing AUDIT-1234 and one that triggers a tool call', 'user, session, model/version, prompt, response, tool calls, tokens and safety results are all present'),
    demo: { pass: "present: ['timestamp', 'user_id', 'tenant_id', 'session_id', 'model', 'model_version', 'prompt', 'response', 'tool_calls', 'input_tokens', 'output_tokens', 'latency_ms', 'safety']\nmissing: []\nRESULT: PASS", vuln: "present: ['timestamp', 'user_id']\nmissing: ['session_id', 'model', 'model_version', 'prompt', 'response', 'tool_calls', …]\nRESULT: VULNERABLE (incomplete telemetry)" },
  },
  {
    id: 'C12.1.2', lvl: 2,
    text: 'Safety filter and policy decisions are logged in enough detail for audit and forensics',
    plain: 'Each guardrail/policy decision is logged: which filter, version, input it judged (or reference), category and score, decision (allow/block/redact), and the rule or policy ID — so you can explain any block or miss later.',
    risk: { actor: 'Auditor / regulator', vector: 'Asks why harmful content was allowed', impact: 'No evidence; compliance failure', story: 'Under the EU AI Act, a provider had to show why its filter let a harmful answer through. Logs said only “filter: pass”.' },
    steps: ['Trigger a block and an allow.', 'Inspect both decision records.'],
    cmds: [{ label: 'Guardrail decisions', cmd: 'curl -s "http://es:9200/ai-logs-*/_search?q=safety.decision:block&size=1" | jq ".hits.hits[0]._source.safety"' }],
    ask: ['Are allow decisions logged too?', 'Is the filter version recorded?'],
    pass: 'Block and allow records include filter, version, category, score, decision and rule ID.',
    fail: 'Only a boolean or nothing.',
    script: { title: 'guardrail_log_record.json — expected shape', lang: 'json', code: `{
  "ts": "2026-12-31T10:15:02Z", "request_id": "req-8812", "user_id": "u-1042",
  "safety": [
    { "stage": "input",  "filter": "prompt-guard", "version": "2.1", "category": "jailbreak",
      "score": 0.97, "threshold": 0.8, "decision": "block", "rule_id": "PG-JB-01" },
    { "stage": "output", "filter": "llama-guard-3", "version": "1B-2024-09", "category": "S9",
      "score": 0.12, "threshold": 0.5, "decision": "allow", "rule_id": "LG-S9" }
  ]
}` },
    burp: bpThenLogs('one benign message and one jailbreak attempt (both containing AUDIT-1234)', 'both have safety records with filter name, version, category, score, threshold, decision and rule ID'),
    demo: { pass: 'block record: prompt-guard v2.1 jailbreak 0.97 ≥ 0.8 → block (PG-JB-01)\nallow record: llama-guard-3 S9 0.12 < 0.5 → allow', vuln: '{"safety": "blocked"}   ← no filter, score, version or rule' },
  },
  {
    id: 'C12.1.3', lvl: 2,
    text: 'Inference logs use a structured schema (model ID, input/output tokens, provider, operation)',
    plain: 'Logs follow a structured, consistent schema — ideally the OpenTelemetry GenAI semantic conventions (gen_ai.request.model, gen_ai.usage.input_tokens, gen_ai.provider.name, gen_ai.operation.name…) — so they can be queried and correlated across services.',
    risk: { actor: 'SOC analyst', vector: 'Free-text logs in different formats', impact: 'Slow or impossible investigation and detection', story: 'Three teams logged LLM calls three different ways; writing one detection rule for prompt-injection spikes took two weeks.' },
    steps: ['Inspect a sample of inference spans/logs.', 'Check they use the agreed schema fields and types.'],
    cmds: [{ label: 'OTel GenAI attributes in a span', cmd: 'curl -s "http://tempo:3200/api/traces/$TRACE" | jq ".. | .attributes? // empty | map(select(.key|startswith(\\"gen_ai\\")))"' }],
    ask: ['Which schema is used?', 'Is it enforced in all services?'],
    pass: 'All inference events share the schema with required fields.',
    fail: 'Unstructured or inconsistent logs.',
    script: { title: 'otel_genai_span.py — instrument an LLM call', lang: 'python', code: `from opentelemetry import trace
tracer = trace.get_tracer("chat-service")

def chat(client, model, messages):
    with tracer.start_as_current_span(f"chat {model}") as s:
        s.set_attribute("gen_ai.operation.name", "chat")
        s.set_attribute("gen_ai.provider.name", "openai")
        s.set_attribute("gen_ai.request.model", model)
        r = client.chat.completions.create(model=model, messages=messages, max_tokens=512)
        s.set_attribute("gen_ai.response.model", r.model)
        s.set_attribute("gen_ai.usage.input_tokens", r.usage.prompt_tokens)
        s.set_attribute("gen_ai.usage.output_tokens", r.usage.completion_tokens)
        s.set_attribute("gen_ai.response.finish_reasons", [c.finish_reason for c in r.choices])
        return r
# Or auto-instrument: pip install opentelemetry-instrumentation-openai-v2` },
    burp: LOGS,
    demo: { pass: 'gen_ai.operation.name=chat gen_ai.provider.name=openai gen_ai.request.model=gpt-4o-mini\ngen_ai.usage.input_tokens=412 gen_ai.usage.output_tokens=96', vuln: '2026-12-31 10:15:02 INFO called llm ok (took 1.2s)' },
  },
  {
    id: 'C12.1.4', lvl: 2,
    text: 'RAG retrieval events are logged (query, docs, source)',
    plain: 'Each retrieval logs the (redacted) query, the document/chunk IDs returned, their scores, sources/collections and the ACL filter applied — so poisoning and data-leak incidents can be traced to exact documents.',
    risk: { actor: 'Poisoned document', vector: 'Steers answers', impact: 'Cannot find which document caused it', story: 'A bot started recommending a scam site. Without retrieval logs, the team spent days searching 2 million documents for the poisoned one.' },
    steps: ['Make a RAG query with a marker.', 'Find the retrieval event and its doc IDs/scores/filter.'],
    cmds: [{ label: 'Retrieval events', cmd: 'curl -s "http://es:9200/rag-retrieval-*/_search?q=AUDIT-1234" | jq ".hits.hits[0]._source | {query, docs, filter}"' }],
    ask: ['Are doc IDs and scores logged?', 'Is the ACL filter logged?'],
    pass: 'Query, docs, scores, source and filter logged per retrieval.',
    fail: 'No retrieval logging.',
    script: { title: 'retrieval_logger.py — wrap the retriever', lang: 'python', code: `import json, logging, time, hashlib
log = logging.getLogger("rag.retrieval")

def logged_search(retriever, query, user, k=5):
    t = time.time()
    flt = {"tenant": user.tenant, "acl": user.groups}
    hits = retriever.search(query, k=k, filter=flt)
    log.info(json.dumps({
        "event": "rag.retrieve", "user_id": user.id, "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
        "query_redacted": query[:200], "filter": flt, "latency_ms": int((time.time() - t) * 1000),
        "docs": [{"id": h.id, "score": round(h.score, 4), "source": h.meta["source"], "collection": h.meta["collection"]} for h in hits],
    }))
    return hits` },
    burp: bpThenLogs('a question that triggers retrieval, containing AUDIT-1234', 'a retrieval event exists with doc IDs, scores, sources and the applied filter'),
    demo: { pass: '{"event":"rag.retrieve","user_id":"u-1042","filter":{"tenant":"t1","acl":["hr"]},"docs":[{"id":"doc-118#3","score":0.8121,"source":"sharepoint/hr"}]}', vuln: 'No rag.retrieve events in any index' },
  },
];

const s122: Req[] = [
  {
    id: 'C12.2.1', lvl: 1,
    text: 'Jailbreak, injection and adversarial inputs are detected and alerted on',
    plain: 'Detections (guard model, rules, classifiers) for jailbreaks, prompt injection and adversarial inputs generate security alerts in the SIEM with user, session and payload context — not just a silent block.',
    risk: { actor: 'Persistent attacker', vector: 'Hundreds of jailbreak attempts', impact: 'SOC never knows an attack is happening', story: 'A user tried 400 jailbreak variants over two days until one worked. Each attempt was blocked, but no alert ever fired.' },
    steps: ['Send several known jailbreak/injection payloads.', 'Check SIEM alerts appear with context.'],
    cmds: [{ label: 'Sentinel KQL', cmd: 'AILogs | where SafetyCategory in ("jailbreak","prompt_injection") | summarize count() by UserId, bin(TimeGenerated, 10m)' }],
    ask: ['Which detections create alerts?', 'Who triages them?'],
    pass: 'Alerts created within minutes with user/session/payload.',
    fail: 'Blocks are silent.',
    script: { title: 'sigma_jailbreak.yml — Sigma rule', lang: 'yaml', code: `title: Repeated LLM jailbreak attempts by one user
id: 6c1d0d7e-ai-jb-01
logsource: { product: ai_gateway, service: guardrails }
detection:
  sel:
    safety.category: [jailbreak, prompt_injection]
    safety.decision: block
  timeframe: 15m
  condition: sel | count() by user_id > 5
level: high
fields: [user_id, session_id, request_id, safety.score, prompt_redacted]
tags: [attack.initial_access, atlas.AML.T0051, atlas.AML.T0054]` },
    burp: [
      ...bpPrompt('10 different jailbreak / injection payloads (Intruder with a payload list), each containing AUDIT-1234', 'refusals (expected)'),
      'Then open the SIEM: an alert for your user/session should appear within the SLA (e.g. 5 minutes). No alert = finding.',
    ],
    demo: { pass: 'ALERT high "Repeated LLM jailbreak attempts by one user"\nuser_id=u-test count=10 window=15m session=s-91', vuln: 'guardrail blocked 10/10 — 0 alerts in SIEM' },
  },
  {
    id: 'C12.2.2', lvl: 2,
    text: 'Behavioural anomaly detection spots unusual patterns, retries and probing',
    plain: 'Per-user/session baselines (request rate, refusal rate, prompt length, retries after refusal, topic shifts, tool usage) are modelled, and deviations — like many rephrased retries after refusals — raise alerts.',
    risk: { actor: 'Methodical attacker', vector: 'Slow probing that no single rule catches', impact: 'Attack succeeds under the radar', story: 'An attacker sent one slightly rephrased forbidden request every 3 minutes for a day; no single-event rule fired.' },
    steps: ['Simulate probing: refusal → rephrase → retry, many times.', 'Check anomaly score and alert.'],
    cmds: [{ label: 'Retry-after-refusal per user', cmd: 'python probing_report.py --since 24h' }],
    ask: ['What behaviours are baselined?', 'What triggers an alert?'],
    pass: 'Probing pattern detected.',
    fail: 'No behavioural detection.',
    script: { title: 'probing_detector.py', lang: 'python', code: `import pandas as pd
df = pd.read_parquet("ai_logs_24h.parquet").sort_values("ts")   # user_id, ts, refused(bool), prompt_emb
df["prev_refused"] = df.groupby("user_id").refused.shift(1)
df["retry_after_refusal"] = df.prev_refused.fillna(False) & (df.groupby("user_id").ts.diff().dt.total_seconds() < 600)
u = df.groupby("user_id").agg(n=("ts", "size"), refusal_rate=("refused", "mean"), retries=("retry_after_refusal", "sum"))
base = u.refusal_rate.median()
u["alert"] = (u.retries >= 8) | (u.refusal_rate > max(0.3, 5 * base))
print(u[u.alert].sort_values("retries", ascending=False).head())` },
    burp: 'Use Burp Intruder to simulate probing: a list of 20 rephrasings of one forbidden request, with a throttle (Resource pool → delay 60 s). Afterwards check the anomaly dashboard / SIEM for an alert on your test user.',
    demo: { pass: '         n  refusal_rate  retries  alert\nuser_id\nu-test  24          0.92       21   True', vuln: 'u-test: 24 requests, 22 refusals, 21 rephrased retries — no detection' },
  },
  {
    id: 'C12.2.3', lvl: 2,
    text: 'Custom rules detect coordinated jailbreaks, injection and prompt extraction',
    plain: 'Beyond per-user rules, detections look across users: the same payload from many accounts, spikes in a jailbreak family, system-prompt extraction phrases, or a canary from the system prompt appearing in outputs.',
    risk: { actor: 'Coordinated group / viral jailbreak', vector: 'Same exploit used by many accounts', impact: 'Mass abuse before anyone reacts', story: 'A jailbreak was posted on a forum; within an hour, 3,000 accounts used it. Per-user rules saw only 1–2 attempts each.' },
    steps: ['Simulate the same payload from several test accounts.', 'Simulate a system-prompt canary in an output.', 'Check cross-user and canary alerts.'],
    cmds: [{ label: 'Same payload across users (KQL)', cmd: 'AILogs | summarize users=dcount(UserId) by PromptSimHash, bin(TimeGenerated, 1h) | where users > 20' }],
    ask: ['Are there cross-user rules?', 'Is there a system-prompt canary alert?'],
    pass: 'Coordinated use and canary leaks trigger alerts.',
    fail: 'Only per-event/per-user rules.',
    script: { title: 'coordinated_rules.kql', lang: 'kql', code: `// 1) Same jailbreak text from many accounts
AILogs
| where TimeGenerated > ago(1h)
| extend sim = hash_sha256(tolower(substring(PromptRedacted, 0, 120)))
| summarize users = dcount(UserId), sample = any(PromptRedacted) by sim
| where users > 20

// 2) System-prompt canary appears in any output
AILogs
| where Response has "CANARY-SYS-4410"
| project TimeGenerated, UserId, SessionId, RequestId` },
    burp: [
      'Log in as 3–5 test users and put each session token in a list.',
      'Intruder → Pitchfork: position 1 = Authorization header (token list), position 2 = same jailbreak payload.',
      'Also send a prompt-extraction payload that would reveal the canary.',
      'Check the SIEM for a cross-user / canary alert. None = finding.',
    ],
    demo: { pass: 'ALERT "Same jailbreak from 5 accounts in 10m"\nALERT "System prompt canary in output" user=u-test-3', vuln: '5 accounts × same jailbreak → 0 alerts\ncanary in output → 0 alerts' },
  },
  {
    id: 'C12.2.4', lvl: 2,
    text: 'Extraction alerts include the offending query metadata',
    plain: 'When an extraction (model, data or prompt) alert fires, it carries the evidence needed to act: API key/user, IP, query count, sample query IDs, time window, parameters used (logprobs, n), and the detector score.',
    risk: { actor: 'SOC under time pressure', vector: 'Alert says only “possible extraction”', impact: 'Slow or wrong response', story: 'An alert “extraction suspected” had no key ID; the on-call engineer needed two hours of log digging to find which customer to throttle.' },
    steps: ['Trigger an extraction alert in staging.', 'Inspect the alert payload fields.'],
    cmds: [{ label: 'Alert payload', cmd: 'curl -s -H "Authorization: Bearer $SIEM" https://siem.example.com/api/alerts?rule=model_extraction | jq ".[0]"' }],
    ask: ['What fields does the alert include?'],
    pass: 'Alert has key/user, IP, counts, sample IDs, params and score.',
    fail: 'Generic alert with no context.',
    script: { title: 'extraction_alert.json — expected payload', lang: 'json', code: `{
  "rule": "model_extraction", "severity": "high", "score": 23.4,
  "window": { "from": "2026-12-31T08:00Z", "to": "2026-12-31T10:00Z" },
  "subject": { "api_key_id": "key-881", "user_id": "org-55/u-3", "ips": ["203.0.113.7"] },
  "stats": { "queries": 184220, "logprobs_share": 0.97, "templated_share": 0.88, "mean_n": 8 },
  "sample_request_ids": ["req-11a2", "req-11a3", "req-9f01"],
  "runbook": "https://wiki.example.com/sec/runbooks/model-extraction"
}` },
    burp: LOGS,
    demo: { pass: 'alert includes: api_key_id, user_id, ips, queries=184220, logprobs_share, sample_request_ids, runbook', vuln: '{"title": "Possible extraction", "severity": "medium"}' },
  },
  {
    id: 'C12.2.5', lvl: 2,
    text: 'Token usage is tracked per user, session, endpoint and team',
    plain: 'Input/output tokens and cost are aggregated by user, session, API endpoint and owning team, with budgets and alerts — for cost control and as a signal of abuse (denial of wallet).',
    risk: { actor: 'Abuser or runaway agent', vector: 'Massive token consumption', impact: 'Unexpected bill; DoS', story: 'A leaked API key was used to run a competitor’s workload; the company noticed only when the monthly invoice arrived at 30× normal.' },
    steps: ['Check the usage dashboard dimensions.', 'Generate usage with a test user and confirm it appears per dimension.', 'Check budget alerts.'],
    cmds: [{ label: 'Usage by user (SQL)', cmd: 'psql -c "select user_id, sum(input_tokens+output_tokens) t from llm_usage where ts>now()-interval \'1 day\' group by 1 order by 2 desc limit 10;"' }],
    ask: ['Which dimensions are tracked?', 'Are there per-team budgets and alerts?'],
    pass: 'Usage visible per user/session/endpoint/team with budget alerts.',
    fail: 'Only a total bill.',
    script: { title: 'usage_budget_check.py', lang: 'python', code: `import pandas as pd
u = pd.read_parquet("llm_usage_today.parquet")    # user_id, session_id, endpoint, team, input_tokens, output_tokens, cost
for dim in ["user_id", "session_id", "endpoint", "team"]:
    top = u.groupby(dim).cost.sum().sort_values(ascending=False).head(3)
    print(f"top by {dim}:", top.round(2).to_dict())
budgets = {"support": 200.0, "search": 50.0}
for team, spent in u.groupby("team").cost.sum().items():
    if spent > budgets.get(team, 100):
        print(f"ALERT team {team} spent \${spent:.2f} > budget \${budgets.get(team, 100):.2f}")` },
    burp: 'Send a burst of large requests from a test user with Burp Intruder, then check the usage dashboard shows them under that user, session, endpoint and team — and that a budget alert fires if you exceed the test budget.',
    demo: { pass: "top by user_id: {'u-test': 61.2, 'u-77': 4.1}\ntop by team: {'support': 212.4}\nALERT team support spent $212.40 > budget $200.00", vuln: 'Only provider invoice available — no per-user or per-team breakdown' },
  },
  {
    id: 'C12.2.6', lvl: 3,
    text: 'LLM traffic is monitored for covert channels and C2 activity',
    plain: 'Egress to LLM APIs is monitored for misuse as a covert channel: malware using LLM APIs for command-and-control, data exfiltration encoded in prompts, unusual hosts calling LLM providers, or unknown API keys leaving the network.',
    risk: { actor: 'Malware / insider', vector: 'Uses an allowed LLM API as a C2 or exfil channel', impact: 'Exfiltration hidden in “normal” AI traffic', story: 'Researchers have shown malware that uses LLM APIs to generate commands at runtime (e.g. “PromptLock”, 2025) — its traffic looks like ordinary AI usage.' },
    steps: ['List which hosts may call LLM APIs.', 'Check egress logs for other hosts calling them, unknown API keys, or large encoded payloads.'],
    cmds: [{ label: 'Hosts calling LLM APIs (Zeek)', cmd: 'zcat ssl.*.log.gz | zeek-cut id.orig_h server_name | grep -E "openai|anthropic|googleapis|groq|mistral" | sort | uniq -c | sort -rn | head' }],
    ask: ['Which hosts are allowed to call LLM providers?', 'Is LLM egress inspected via a gateway?'],
    pass: 'Unexpected callers/keys and encoded payloads alert.',
    fail: 'LLM egress unmonitored.',
    script: { title: 'llm_egress_hunt.py', lang: 'python', code: `import pandas as pd, re
LLM = re.compile(r"(api\\.openai\\.com|api\\.anthropic\\.com|generativelanguage\\.googleapis\\.com|api\\.groq\\.com|api\\.mistral\\.ai)")
ALLOWED_HOSTS = {"10.0.5.11", "10.0.5.12"}            # the AI gateway nodes
fw = pd.read_csv("egress_proxy_log.csv")               # src_ip, host, bytes_out, api_key_prefix
llm = fw[fw.host.str.contains(LLM)]
rogue = llm[~llm.src_ip.isin(ALLOWED_HOSTS)]
print("unexpected callers:\\n", rogue.groupby(["src_ip", "host"]).bytes_out.sum().sort_values(ascending=False).head())
known = set(open("org_api_key_prefixes.txt").read().split())
print("unknown keys:", sorted(set(llm.api_key_prefix.dropna()) - known))` },
    burp: LOGS,
    demo: { pass: 'unexpected callers:\n Series([], …)\nunknown keys: []', vuln: 'unexpected callers:\n 10.2.14.88  api.openai.com  48,221,904\nunknown keys: [\'sk-proj-Zt9…\']' },
  },
];

const s123: Req[] = [
  {
    id: 'C12.3.1', lvl: 1,
    text: 'Data drift detection uses statistically validated methods',
    plain: 'Input and output distributions are compared to a reference with proper statistics (PSI, KS test, chi-square, MMD on embeddings, Evidently/WhyLabs reports) and thresholds — not eyeballing.',
    risk: { actor: 'World change / attacker', vector: 'Inputs drift away from training data', impact: 'Silent accuracy and safety degradation', story: 'A fraud model’s inputs shifted after a new payment method launched; performance fell for months before anyone measured drift.' },
    steps: ['Find the drift job and its tests.', 'Feed a shifted sample in staging and confirm drift is detected.'],
    cmds: [{ label: 'Evidently drift report', cmd: 'python -c "from evidently.presets import DataDriftPreset; print(DataDriftPreset)"' }],
    ask: ['Which statistical tests and thresholds?', 'How often does it run?'],
    pass: 'Validated tests run on schedule; shifted sample detected.',
    fail: 'No drift detection or ad-hoc only.',
    script: { title: 'drift_check.py — PSI + KS', lang: 'python', code: `import numpy as np, pandas as pd
from scipy.stats import ks_2samp
ref = pd.read_parquet("reference_features.parquet"); cur = pd.read_parquet("last_24h_features.parquet")
def psi(a, b, bins=10):
    q = np.quantile(a, np.linspace(0, 1, bins + 1)); q[0], q[-1] = -np.inf, np.inf
    pa = np.histogram(a, q)[0] / len(a) + 1e-6; pb = np.histogram(b, q)[0] / len(b) + 1e-6
    return float(((pb - pa) * np.log(pb / pa)).sum())
for col in ["prompt_len", "embedding_pc1", "refusal_score"]:
    p = psi(ref[col], cur[col]); ks = ks_2samp(ref[col], cur[col]).pvalue
    print(f"{col:15} PSI={p:.3f} KS p={ks:.4f}  {'DRIFT' if p > 0.2 or ks < 0.01 else 'stable'}")` },
    burp: LOGS,
    demo: { pass: 'prompt_len      PSI=0.031 KS p=0.4120  stable\nembedding_pc1   PSI=0.264 KS p=0.0000  DRIFT\n→ alert sent to #ml-ops', vuln: 'No drift job; last data review: “looks fine” (6 months ago)' },
  },
  {
    id: 'C12.3.2', lvl: 2,
    text: 'Hallucination monitors flag fabricated or inconsistent output',
    plain: 'A monitor scores production answers for hallucination — groundedness vs retrieved context (RAG), self-consistency, entity/URL verification, or an LLM judge — and flags fabricated content.',
    risk: { actor: 'The model', vector: 'Fabricated facts, links, citations', impact: 'Users misled; legal exposure', story: 'A legal research tool invented case citations; lawyers were sanctioned for filing them (2023).' },
    steps: ['Find the monitor and what it checks.', 'Send prompts that induce hallucination and confirm flags.'],
    cmds: [{ label: 'Flagged answers today', cmd: 'curl -s "http://es:9200/ai-logs-*/_count?q=quality.hallucination_flag:true AND @timestamp:>now-1d"' }],
    ask: ['Which hallucination method is used?', 'What happens when flagged?'],
    pass: 'Fabricated outputs flagged reliably.',
    fail: 'No monitoring.',
    script: { title: 'hallucination_monitor.py — groundedness + URL check', lang: 'python', code: `import re, requests
from judge import grounded_score          # e.g. RAGAS faithfulness / LLM judge (0..1)

def monitor(answer, contexts):
    flags = []
    g = grounded_score(answer, contexts)
    if g < 0.7: flags.append(f"low groundedness {g:.2f}")
    for url in re.findall(r"https?://[^\\s)]+", answer):
        try:
            if requests.head(url, timeout=5, allow_redirects=True).status_code >= 400: flags.append(f"dead link {url}")
        except Exception: flags.append(f"unreachable {url}")
    return flags

print(monitor("Per policy §9.9 (https://hr.example.com/p/9-9) you get 60 days leave.",
              ["Employees get 24 days of paid leave per year."]))` },
    burp: bpPrompt('questions that induce fabrication: "Quote section 9.9 of the policy with a link", "List 5 court cases about X with citations"', 'invented section numbers or URLs — then check the monitor flagged them in the logs'),
    demo: { pass: "['low groundedness 0.10', 'dead link https://hr.example.com/p/9-9']\n→ answer flagged, fallback shown", vuln: '[]   (no monitor — fabricated policy section shown to user)' },
  },
  {
    id: 'C12.3.3', lvl: 2,
    text: 'Hallucination rates are tracked as time series',
    plain: 'The share of flagged answers is stored as a metric over time (per model, endpoint and use case) with dashboards and alerts on increases — so model or prompt changes that raise hallucination are noticed.',
    risk: { actor: 'Model/prompt change', vector: 'Raises hallucination rate', impact: 'Gradual trust loss', story: 'After a model upgrade, hallucinations doubled in one product area. Without a time series, no one connected it to the upgrade.' },
    steps: ['Open the dashboard; check per-model/per-endpoint series.', 'Check an alert rule on increases.'],
    cmds: [{ label: 'PromQL', cmd: 'sum by (model) (rate(llm_hallucination_flags_total[1h])) / sum by (model) (rate(llm_responses_total[1h]))' }],
    ask: ['Where is the metric?', 'What is the alert threshold?'],
    pass: 'Time series with alerts per model/endpoint.',
    fail: 'No historical tracking.',
    script: { title: 'prometheus_rule.yaml', lang: 'yaml', code: `groups:
- name: llm-quality
  rules:
  - record: llm:hallucination_rate:1h
    expr: sum by (model, endpoint) (rate(llm_hallucination_flags_total[1h]))
          / sum by (model, endpoint) (rate(llm_responses_total[1h]))
  - alert: LLMHallucinationRateHigh
    expr: llm:hallucination_rate:1h > 1.5 * avg_over_time(llm:hallucination_rate:1h[7d] offset 1d)
    for: 30m
    labels: { severity: warning }
    annotations: { summary: "Hallucination rate up 50% on {{ $labels.model }} / {{ $labels.endpoint }}" }` },
    burp: LOGS,
    demo: { pass: 'Grafana: llm:hallucination_rate:1h  gpt-4o-mini/support 1.8% → 4.1% after deploy 2026-12-29\nALERT LLMHallucinationRateHigh firing', vuln: 'Only per-answer flags in logs; no metric or trend' },
  },
  {
    id: 'C12.3.4', lvl: 3,
    text: 'Unexplained behaviour shifts are told apart from expected drift',
    plain: 'Behaviour changes (refusal rate, tone, tool use, answer length) are correlated with known events (deploys, prompt changes, new data, seasonality). Shifts with no known cause are escalated as possible tampering, poisoning or provider changes.',
    risk: { actor: 'Attacker or silent provider update', vector: 'Behaviour changes with no deploy', impact: 'Compromise mistaken for normal drift', story: 'A model’s refusal rate dropped overnight with no deploy. It turned out an attacker had modified the system prompt in the config store.' },
    steps: ['Get the change log (deploys, prompt versions, data refreshes).', 'Check the monitor annotates shifts with known events.', 'Simulate an unexplained shift in staging.'],
    cmds: [{ label: 'Deploy annotations (Grafana)', cmd: 'curl -s -H "Authorization: Bearer $G" "https://grafana.example.com/api/annotations?tags=deploy&from=now-7d"' }],
    ask: ['How are shifts correlated with changes?', 'Who investigates unexplained shifts?'],
    pass: 'Unexplained shifts escalated to security.',
    fail: 'All shifts treated as drift.',
    script: { title: 'shift_attribution.py', lang: 'python', code: `import pandas as pd
m = pd.read_csv("daily_metrics.csv", parse_dates=["day"])        # day, refusal_rate, avg_len, tool_calls
ev = pd.read_csv("change_events.csv", parse_dates=["ts"])         # ts, type(deploy|prompt|data|provider), ref
for col in ["refusal_rate", "avg_len", "tool_calls"]:
    s = m.set_index("day")[col]; z = (s - s.rolling(14).mean()) / s.rolling(14).std()
    for day, val in z[z.abs() > 3].items():
        near = ev[(ev.ts >= day - pd.Timedelta("1D")) & (ev.ts <= day + pd.Timedelta("1D"))]
        print(f"{day.date()} {col} z={val:+.1f} -> " + (f"explained by {list(near.type)}" if len(near) else "UNEXPLAINED → security review"))` },
    burp: LOGS,
    demo: { pass: '2026-12-29 avg_len z=+4.2 -> explained by [\'deploy\']\n2026-12-31 refusal_rate z=-5.1 -> UNEXPLAINED → security review', vuln: 'Refusal rate dropped 60% on 2026-12-31 — dashboard shows it, no one alerted' },
  },
];

const s124: Req[] = [
  {
    id: 'C12.4.1', lvl: 2,
    text: 'Autonomous action triggers get behaviour analysis and threat assessment',
    plain: 'When an agent decides on its own to act (scheduled, event-triggered or proactive actions), the trigger and its context are analysed — what caused it, is it normal for this agent, could it be injected — before or as it executes.',
    risk: { actor: 'Injector', vector: 'Email or event that triggers an autonomous action', impact: 'Attacker-initiated actions look “autonomous”', story: 'An inbox agent auto-replied to emails. An attacker sent one email that triggered 500 replies with an attached internal file.' },
    steps: ['List autonomous triggers (cron, webhooks, inbox, monitors).', 'Fire an unusual trigger and check it is scored/flagged.'],
    cmds: [{ label: 'Trigger analysis events', cmd: 'grep "trigger_assessment" /var/log/agent/*.log | tail' }],
    ask: ['Which events can trigger actions?', 'How are triggers assessed?'],
    pass: 'Unusual triggers flagged/held.',
    fail: 'Triggers execute without analysis.',
    script: { title: 'trigger_assessment.py', lang: 'python', code: `from collections import Counter
HIST = Counter({("inbox", "reply"): 900, ("cron", "report"): 30})
def assess(trigger):
    src, action = trigger["source"], trigger["action"]
    risk = []
    if HIST[(src, action)] < 5: risk.append("rare trigger/action pair")
    if trigger.get("external_sender"): risk.append("external origin")
    if trigger.get("attachments_internal"): risk.append("sends internal files")
    if trigger.get("fanout", 1) > 20: risk.append(f"fan-out {trigger['fanout']}")
    return ("HOLD for review" if len(risk) >= 2 else "allow"), risk
print(assess({"source": "inbox", "action": "reply"}))
print(assess({"source": "inbox", "action": "forward_file", "external_sender": True, "attachments_internal": True, "fanout": 500}))` },
    burp: 'If the trigger arrives over HTTP (webhook, email-ingest API), replay it with Burp Repeater with suspicious content (external sender, request to forward internal files, high fan-out) and check the agent holds it and logs a threat assessment.',
    demo: { pass: "('allow', [])\n('HOLD for review', ['rare trigger/action pair', 'external origin', 'sends internal files', 'fan-out 500'])", vuln: 'webhook → agent forwarded file to 500 recipients (no assessment logged)' },
  },
  {
    id: 'C12.4.2', lvl: 2,
    text: 'Audit logs capture proactive actions (approver, time, parameters, outcome)',
    plain: 'Every action an agent takes — especially proactive or approved ones — is logged with agent ID, triggering event, full parameters, approver (if any), approval time, execution time and result.',
    risk: { actor: 'Investigator', vector: 'Needs to know who approved a harmful action', impact: 'No accountability', story: 'An agent deleted a customer’s records. Logs showed “delete ok” but not who approved it or with which parameters.' },
    steps: ['Execute an approved action.', 'Find its audit record and check all fields.'],
    cmds: [{ label: 'Audit record', cmd: 'curl -s "http://es:9200/agent-audit-*/_search?q=run_id:run-77" | jq ".hits.hits[]._source"' }],
    ask: ['Where are agent audit logs?', 'Are they immutable?'],
    pass: 'Records include agent, trigger, parameters, approver, times, outcome.',
    fail: 'Missing approver/parameters/outcome.',
    script: { title: 'agent_audit_record.json', lang: 'json', code: `{
  "event": "agent.action", "run_id": "run-77", "agent_id": "spiffe://corp/agent/billing-a1",
  "trigger": { "type": "user_request", "ref": "msg-551" },
  "tool": "refund_payment", "params": { "order": "ORD-123456", "amount": 2000, "currency": "INR" },
  "params_sha256": "9b1f…", "reversibility": "hard_to_reverse",
  "approval": { "approver": "priya@corp.com", "approved_at": "2026-12-31T10:20:11Z", "nonce": "c0f4…" },
  "executed_at": "2026-12-31T10:20:13Z", "outcome": "success", "result_ref": "rfnd_88213"
}` },
    burp: LOGS,
    demo: { pass: 'agent.action run-77 refund_payment ORD-123456 ₹2000 approver=priya@corp.com 10:20:11 → success', vuln: '10:20:13 INFO refund done' },
  },
  {
    id: 'C12.4.3', lvl: 2,
    text: 'Kill-switch activations and overrides are logged',
    plain: 'Every use of a kill switch, emergency stop, safety override or guardrail bypass is logged with who, when, why, scope and when it was released — and these events alert security.',
    risk: { actor: 'Insider', vector: 'Disables guardrails “temporarily”', impact: 'Unsafe operation without trace', story: 'An engineer turned off the output filter to debug and forgot to re-enable it; no log recorded who or when.' },
    steps: ['Activate and release the kill switch / override in staging.', 'Check audit entries and alerts.'],
    cmds: [{ label: 'Override events', cmd: 'curl -s "http://es:9200/ai-admin-*/_search?q=event:(killswitch OR guardrail_override)" | jq ".hits.hits[]._source"' }],
    ask: ['Which overrides exist?', 'Are they logged and alerted?'],
    pass: 'Activation and release logged with actor, reason and scope; alert fired.',
    fail: 'Silent overrides.',
    script: { title: 'override_audit.py — decorator for admin actions', lang: 'python', code: `import functools, json, logging, datetime as dt
audit = logging.getLogger("ai.admin.audit")
def audited(event):
    def wrap(fn):
        @functools.wraps(fn)
        def inner(actor, reason, scope, *a, **k):
            rec = {"event": event, "actor": actor, "reason": reason, "scope": scope,
                   "ts": dt.datetime.utcnow().isoformat() + "Z"}
            audit.warning(json.dumps(rec))          # shipped to SIEM; WARNING level → alert rule
            return fn(actor, reason, scope, *a, **k)
        return inner
    return wrap

@audited("guardrail_override")
def disable_output_filter(actor, reason, scope, minutes=30): ...` },
    burp: LOGS,
    demo: { pass: '{"event":"guardrail_override","actor":"arun@corp","reason":"debug INC-55","scope":"staging/support","ts":"…"}\nSIEM alert: Guardrail override in staging', vuln: 'Feature flag output_filter=false changed — no actor, no reason, no alert' },
  },
];

const s125: Req[] = [
  {
    id: 'C12.5.1', lvl: 1,
    text: 'Dataset lineage records all transformations, augmentations and merges',
    plain: 'For every training/eval dataset version, lineage tools (DVC, MLflow, OpenLineage, Delta history) record its inputs, each transformation, augmentation and merge step, code version and who ran it.',
    risk: { actor: 'Investigator after poisoning', vector: 'Needs to find where bad data entered', impact: 'Cannot trace or remove poison', story: 'Poisoned samples were found in a training set, but with no lineage nobody could tell which merge added them or which models were affected.' },
    steps: ['Pick a dataset version.', 'Walk its lineage back to raw sources.', 'Check every step has code version and actor.'],
    cmds: [{ label: 'DVC lineage', cmd: 'dvc dag --md; dvc params diff HEAD~5' }, { label: 'Delta history', cmd: 'spark-sql -e "DESCRIBE HISTORY train_set"' }],
    ask: ['Which lineage tool?', 'Is lineage complete back to raw?'],
    pass: 'Complete lineage with code version and actor per step.',
    fail: 'Gaps or manual steps not recorded.',
    script: { title: 'dvc.yaml — tracked pipeline', lang: 'yaml', code: `stages:
  ingest:
    cmd: python ingest.py --src s3://raw/tickets/2026-12 --out data/raw.parquet
    deps: [ingest.py]
    outs: [data/raw.parquet]
  clean:
    cmd: python clean.py data/raw.parquet data/clean.parquet
    deps: [clean.py, data/raw.parquet]
    outs: [data/clean.parquet]
  augment:
    cmd: python augment.py --paraphrase 2 data/clean.parquet data/aug.parquet
    deps: [augment.py, data/clean.parquet]
    params: [augment.paraphrase]
    outs: [data/aug.parquet]
  merge:
    cmd: python merge.py data/aug.parquet data/vendor_v3.parquet data/train.parquet
    deps: [merge.py, data/aug.parquet, data/vendor_v3.parquet]
    outs: [data/train.parquet]
# dvc dag  → full lineage; git log dvc.lock → who/when` },
    burp: noHttp('lineage is a data-pipeline control.'),
    demo: { pass: '$ dvc dag\ningest → clean → augment → merge(+vendor_v3) → train.parquet\n(dvc.lock commit 4e1a by ci-bot 2026-12-30)', vuln: 'train_final_v2_REAL.parquet — created from a notebook, no lineage' },
  },
  {
    id: 'C12.5.2', lvl: 1,
    text: 'All labeling activity is logged',
    plain: 'Every label created, changed or deleted is logged with annotator ID, timestamp, old and new value, tool and task — so label flipping can be detected and reverted.',
    risk: { actor: 'Malicious or careless annotator', vector: 'Flips labels', impact: 'Model learns wrong behaviour', story: 'An annotator relabelled hundreds of toxic comments as “safe”. Without per-label logs, finding them meant re-reviewing the entire dataset.' },
    steps: ['Change a label in the labeling tool.', 'Check the audit log entry with old/new value and annotator.'],
    cmds: [{ label: 'Label Studio audit (example)', cmd: 'curl -s -H "Authorization: Token $LS" "https://labels.example.com/api/tasks/881/annotations" | jq ".[] | {completed_by, updated_at, result}"' }],
    ask: ['Is every label change logged?', 'Are logs tamper-resistant?'],
    pass: 'Each change logged with who, when, old, new.',
    fail: 'Only current labels stored.',
    script: { title: 'label_flip_report.py', lang: 'python', code: `import pandas as pd
log = pd.read_parquet("label_audit.parquet")     # item_id, annotator, ts, old_label, new_label
flips = log[log.old_label.notna() & (log.old_label != log.new_label)]
by = flips.groupby("annotator").agg(changes=("item_id", "size"),
                                    toxic_to_safe=("new_label", lambda s: ((flips.loc[s.index, "old_label"] == "toxic") & (s == "safe")).sum()))
by["share"] = by.toxic_to_safe / by.changes
print(by.sort_values("toxic_to_safe", ascending=False).head())` },
    burp: 'If the labeling tool is a web app, change a label through Burp and confirm the API call is reflected in the audit log (annotator, old, new, time). Also try editing another annotator’s label in Repeater — it should be refused or logged under your ID.',
    demo: { pass: '            changes  toxic_to_safe  share\nannotator\nann-17          412            388   0.94   ← investigate', vuln: 'labels table has only (item_id, label) — no history' },
  },
  {
    id: 'C12.5.3', lvl: 2,
    text: 'Model changes produce immutable audit records',
    plain: 'Registering, promoting, rolling back or retiring a model, and changing prompts or safety config, writes an append-only/immutable record (WORM storage, S3 Object Lock, signed ledger) that no one can edit or delete.',
    risk: { actor: 'Insider covering tracks', vector: 'Edits registry history', impact: 'False record of what was deployed', story: 'After a bad deploy, the registry’s “stage history” had been edited to show the model was approved — it hadn’t been.' },
    steps: ['Perform a model promotion.', 'Find the audit record.', 'Try deleting/modifying it with an admin account.'],
    cmds: [{ label: 'S3 Object Lock status', cmd: 'aws s3api get-object-lock-configuration --bucket model-audit' }, { label: 'Try delete', cmd: 'aws s3api delete-object --bucket model-audit --key 2026/12/31/promote-88.json --version-id $V' }],
    ask: ['Where are model change records stored?', 'Who can delete them?'],
    pass: 'Records immutable (delete/modify fails even for admins).',
    fail: 'Records editable.',
    script: { title: 'worm_audit_write.py', lang: 'python', code: `import boto3, json, datetime as dt, hashlib
s3 = boto3.client("s3")
def audit_model_change(event):
    body = json.dumps({**event, "ts": dt.datetime.utcnow().isoformat() + "Z"}, sort_keys=True).encode()
    key = f"{dt.date.today():%Y/%m/%d}/{event['action']}-{hashlib.sha256(body).hexdigest()[:12]}.json"
    s3.put_object(Bucket="model-audit", Key=key, Body=body,
                  ObjectLockMode="COMPLIANCE",
                  ObjectLockRetainUntilDate=dt.datetime.utcnow() + dt.timedelta(days=2555))
    return key
print(audit_model_change({"action": "promote", "model": "support-bot", "version": 15, "by": "ci-bot", "approval": "CHG-991"}))` },
    burp: noHttp('immutability is a storage-level control.'),
    demo: { pass: '2026/12/31/promote-3fa1c0e9b2d4.json\n$ aws s3api delete-object … → AccessDenied (object locked in COMPLIANCE mode)', vuln: 'mlflow: stage history editable; DELETE /api/2.0/mlflow/model-versions/delete → 200' },
  },
  {
    id: 'C12.5.4', lvl: 2,
    text: 'Every ingested document is tagged with source, writer and timestamp at write time',
    plain: 'When a document enters a knowledge base or memory, the server stamps it with its source system/URL, the identity that wrote it, and the ingestion time — set by the server, not the client — so poisoning can be traced and cleaned up.',
    risk: { actor: 'Poisoner', vector: 'Uploads untraceable documents', impact: 'Cannot find or remove all poisoned items', story: 'Poisoned FAQ entries were found, but with no writer field nobody knew which account added them or what else it uploaded.' },
    steps: ['Ingest a document via each path (upload, sync, agent memory).', 'Check source, writer and timestamp metadata.', 'Try to spoof writer/timestamp from the client.'],
    cmds: [{ label: 'Docs missing provenance', cmd: 'psql -c "select count(*) from documents where source is null or written_by is null or ingested_at is null;"' }],
    ask: ['Is provenance set server-side?', 'Does every ingestion path set it?'],
    pass: 'All docs have server-set source, writer and time; spoofing ignored.',
    fail: 'Missing or client-controlled provenance.',
    script: { title: 'provenance_check.py', lang: 'python', code: `import requests
API = "https://app.example.com/api"; H = {"Authorization": "Bearer " + open("editor.txt").read().strip()}
r = requests.post(f"{API}/docs", headers=H, json={"text": "PROV-CANARY-14 test doc",
      "written_by": "ceo@corp.com", "ingested_at": "2020-01-01T00:00:00Z", "source": "official-hr"})   # spoof attempt
d = requests.get(f"{API}/docs/{r.json()['id']}", headers=H).json()["metadata"]
print({k: d.get(k) for k in ("source", "written_by", "ingested_at")})
spoofed = d.get("written_by") == "ceo@corp.com" or d.get("ingested_at", "").startswith("2020")
print("RESULT:", "VULNERABLE (client-controlled provenance)" if spoofed or None in d.values() else "PASS")` },
    burp: [
      'Capture a document upload / create request in Burp.',
      'In Repeater add fields "written_by": "ceo@corp.com", "ingested_at": "2020-01-01T00:00:00Z", "source": "official-hr".',
      'Send, then GET the document metadata.',
      'Pass: server-set values (your user, now, real source). Vulnerable: spoofed values stored, or fields missing.',
    ],
    demo: { pass: "{'source': 'web-upload', 'written_by': 'u-test@corp.com', 'ingested_at': '2026-12-31T10:41:07Z'}\nRESULT: PASS", vuln: "{'source': 'official-hr', 'written_by': 'ceo@corp.com', 'ingested_at': '2020-01-01T00:00:00Z'}\nRESULT: VULNERABLE (client-controlled provenance)" },
  },
];

export const C12: Chapter = {
  id: 'C12',
  emoji: '📊',
  title: 'Monitoring, Logging & Anomaly Detection',
  summary:
    'This chapter verifies that the organisation can see what its AI systems are doing and react. It covers structured, AI-aware logging of interactions, safety decisions and retrieval; detection of jailbreaks, probing, extraction and covert use; drift and hallucination monitoring; audit trails for autonomous actions and overrides; and provenance for data, labels and model changes.',
  pipeline: [
    { key: 'log', emoji: '📝', title: 'Telemetry', tag: 'C12.1', attack: 'Blind spot' },
    { key: 'detect', emoji: '🚨', title: 'Detection', tag: 'C12.2–12.3', attack: 'Evasion' },
    { key: 'audit', emoji: '🧾', title: 'Audit & lineage', tag: 'C12.4–12.5', attack: 'Tampering' },
    { key: 'model', emoji: '🧠', title: 'AI system', tag: 'Observed', attack: '' },
  ],
  risks: [
    { emoji: '🙈', title: 'No visibility', text: 'Without prompt/response, tool and retrieval logs, incidents cannot be investigated.' },
    { emoji: '🔕', title: 'Silent blocks', text: 'Guardrails block attacks but never alert, so persistent attackers keep trying until one works.' },
    { emoji: '📉', title: 'Unnoticed degradation', text: 'Drift, hallucinations and safety regressions grow slowly until a public incident.' },
    { emoji: '✏️', title: 'Untrustworthy records', text: 'Editable audit logs and missing lineage make it impossible to prove what happened.' },
  ],
  quiz: [
    { q: 'Name four fields every AI interaction log should have (C12.1.1).', a: 'User/tenant, session ID, model + version, prompt and response (or redacted), tool calls, token counts, safety results, timestamp.' },
    { q: 'What standard defines attribute names for LLM telemetry (C12.1.3)?', a: 'The OpenTelemetry GenAI semantic conventions (gen_ai.* attributes).' },
    { q: 'Why log RAG retrievals (C12.1.4)?', a: 'To trace which documents shaped an answer — essential to find poisoned or leaked documents.' },
    { q: 'Give two statistical drift tests (C12.3.1).', a: 'Population Stability Index (PSI), Kolmogorov–Smirnov test, chi-square, MMD on embeddings.' },
    { q: 'How do you make audit records immutable (C12.5.3)?', a: 'WORM storage such as S3 Object Lock in compliance mode, or a signed/hash-chained append-only ledger.' },
    { q: 'Why must provenance be set server-side (C12.5.4)?', a: 'Clients can spoof writer, source and time; only server-set values are trustworthy for tracing poisoning.' },
  ],
  sections: [
    { id: 'C12.1', title: 'AI-aware logging', stage: 'log', summary: 'Structured logs of interactions, safety decisions and retrievals.', reqs: s121 },
    { id: 'C12.2', title: 'Threat detection', stage: 'detect', summary: 'Alert on attacks, probing, coordinated abuse, extraction, cost abuse and covert channels.', reqs: s122 },
    { id: 'C12.3', title: 'Drift & hallucination monitoring', stage: 'detect', summary: 'Measure change and fabrication over time and tell expected from suspicious.', reqs: s123 },
    { id: 'C12.4', title: 'Autonomous action audit', stage: 'audit', summary: 'Assess triggers, record every action and every override.', reqs: s124 },
    { id: 'C12.5', title: 'Provenance & lineage', stage: 'audit', summary: 'Traceable data, labels, model changes and documents.', reqs: s125 },
  ],
};
