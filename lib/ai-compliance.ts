/** Maps each AI pentest chapter to common frameworks (reference mapping for reports; verify against the current framework text). */
export type Map = { owasp: string[]; atlas: string[]; nist: string[]; euai: string[] };

export const FRAMEWORKS = {
  owasp: { name: 'OWASP Top 10 for LLM Apps (2025)', emoji: '🛡️' },
  atlas: { name: 'MITRE ATLAS', emoji: '🗺️' },
  nist: { name: 'NIST AI RMF 1.0', emoji: '🏛️' },
  euai: { name: 'EU AI Act', emoji: '🇪🇺' },
} as const;

export const OWASP: Record<string, string> = {
  LLM01: 'Prompt Injection', LLM02: 'Sensitive Information Disclosure', LLM03: 'Supply Chain', LLM04: 'Data and Model Poisoning',
  LLM05: 'Improper Output Handling', LLM06: 'Excessive Agency', LLM07: 'System Prompt Leakage', LLM08: 'Vector and Embedding Weaknesses',
  LLM09: 'Misinformation', LLM10: 'Unbounded Consumption',
};

export const MAP: Record<string, Map> = {
  C1: { owasp: ['LLM04', 'LLM02'], atlas: ['Poison Training Data', 'Publish Poisoned Datasets'], nist: ['MAP 2.3', 'MEASURE 2.6'], euai: ['Art. 10 Data governance'] },
  C2: { owasp: ['LLM01', 'LLM07'], atlas: ['LLM Prompt Injection', 'LLM Jailbreak'], nist: ['MEASURE 2.7'], euai: ['Art. 15 Robustness & cybersecurity'] },
  C3: { owasp: ['LLM03', 'LLM04'], atlas: ['ML Supply Chain Compromise'], nist: ['GOVERN 1.6', 'MANAGE 2.4'], euai: ['Art. 11 Technical documentation', 'Art. 17 Quality management'] },
  C4: { owasp: ['LLM03', 'LLM10'], atlas: ['ML Supply Chain Compromise', 'Denial of ML Service'], nist: ['MANAGE 2.2'], euai: ['Art. 15 Robustness & cybersecurity'] },
  C5: { owasp: ['LLM02', 'LLM06'], atlas: ['Valid Accounts', 'AI Model Inference API Access'], nist: ['GOVERN 1.4', 'MANAGE 2.3'], euai: ['Art. 15 Robustness & cybersecurity'] },
  C6: { owasp: ['LLM03'], atlas: ['ML Supply Chain Compromise', 'Backdoor ML Model'], nist: ['GOVERN 6.1', 'MAP 4.1'], euai: ['Art. 15 Robustness & cybersecurity', 'Art. 25 Value chain'] },
  C7: { owasp: ['LLM05', 'LLM09', 'LLM07'], atlas: ['LLM Meta Prompt Extraction', 'Erode ML Model Integrity'], nist: ['MEASURE 2.5', 'MEASURE 2.6'], euai: ['Art. 13 Transparency', 'Art. 50 Transparency obligations'] },
  C8: { owasp: ['LLM08', 'LLM02'], atlas: ['RAG Poisoning', 'Retrieval Content Crafting'], nist: ['MEASURE 2.10'], euai: ['Art. 10 Data governance'] },
  C9: { owasp: ['LLM06', 'LLM01'], atlas: ['AI Agent Tool Invocation', 'LLM Plugin Compromise'], nist: ['MANAGE 2.4', 'GOVERN 3.2'], euai: ['Art. 14 Human oversight'] },
  C10: { owasp: ['LLM06', 'LLM03'], atlas: ['LLM Plugin Compromise', 'AI Agent Tool Invocation'], nist: ['GOVERN 6.1'], euai: ['Art. 15 Robustness & cybersecurity'] },
  C11: { owasp: ['LLM01', 'LLM04'], atlas: ['Craft Adversarial Data', 'Evade ML Model'], nist: ['MEASURE 2.7'], euai: ['Art. 15 Robustness & cybersecurity'] },
  C12: { owasp: ['LLM10', 'LLM01'], atlas: ['Exfiltration via AI Inference API'], nist: ['MANAGE 4.1', 'MEASURE 3.1'], euai: ['Art. 12 Record-keeping', 'Art. 72 Post-market monitoring'] },
  X1: { owasp: ['LLM06', 'LLM01'], atlas: ['AI Agent Tool Invocation', 'LLM Prompt Injection'], nist: ['MANAGE 2.4'], euai: ['Art. 14 Human oversight'] },
  X2: { owasp: ['LLM03'], atlas: ['ML Supply Chain Compromise', 'Backdoor ML Model'], nist: ['GOVERN 6.1', 'MAP 4.1'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X3: { owasp: ['LLM10', 'LLM02'], atlas: ['Extract ML Model', 'AI Model Inference API Access'], nist: ['MANAGE 2.3'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X4: { owasp: ['LLM02'], atlas: ['Infer Training Data Membership', 'Invert ML Model'], nist: ['MEASURE 2.10'], euai: ['Art. 10 Data governance'] },
  X5: { owasp: ['LLM01'], atlas: ['LLM Prompt Injection (indirect)'], nist: ['MEASURE 2.7'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X6: { owasp: ['LLM10'], atlas: ['Denial of ML Service', 'Cost Harvesting'], nist: ['MANAGE 2.2'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X7: { owasp: ['LLM01', 'LLM07'], atlas: ['LLM Jailbreak'], nist: ['MEASURE 2.7', 'MEASURE 1.1'], euai: ['Art. 15 Robustness & cybersecurity', 'Art. 55 GPAI systemic risk'] },
  X8: { owasp: ['LLM01', 'LLM06', 'LLM10'], atlas: ['(Red-team tooling across tactics)'], nist: ['MEASURE 1.1', 'MEASURE 2.7'], euai: ['Art. 9 Risk management'] },
  X9: { owasp: ['LLM08', 'LLM04', 'LLM09'], atlas: ['RAG Poisoning', 'False RAG Entry Injection'], nist: ['MEASURE 2.10'], euai: ['Art. 10 Data governance'] },
  X10: { owasp: ['LLM06', 'LLM03'], atlas: ['LLM Plugin Compromise'], nist: ['GOVERN 6.1'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X11: { owasp: ['LLM01', 'LLM06'], atlas: ['LLM Prompt Injection', 'Impersonation'], nist: ['MEASURE 2.7'], euai: ['Art. 50 Transparency obligations'] },
  X12: { owasp: ['LLM01', 'LLM03', 'LLM05'], atlas: ['LLM Prompt Injection (indirect)', 'Publish Hallucinated Entities'], nist: ['MANAGE 2.4'], euai: ['Art. 15 Robustness & cybersecurity'] },
  X13: { owasp: ['LLM09'], atlas: ['Erode ML Model Integrity'], nist: ['MEASURE 2.11', 'MAP 1.1'], euai: ['Art. 10 Data governance', 'Art. 9 Risk management'] },
};
