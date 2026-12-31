/** Shared helpers for AI checklist chapter files (Burp step builders). */

/** Standard Burp workflow for a prompt-based test: payload in the chat field, grep the response. */
export const bpPrompt = (payload: string, grep: string): string[] => [
  'Proxy the AI app through Burp (browser → Burp → app) and send one normal chat message.',
  'Right-click the chat request → Send to Repeater. Find the field holding your message (e.g. "message", "messages[].content").',
  `Replace the message with the test payload: ${payload}`,
  'Send and read the response. For many variants, send the request to Intruder, mark the message as §payload§ and load a payload list.',
  `In Intruder → Settings → Grep-Match add: ${grep}. Rows that match are vulnerable; refusals/blocks are pass.`,
];

/** Standard Burp workflow for an API / authorisation test: capture, tamper one thing, compare. */
export const bpApi = (capture: string, tamper: string, expect: string): string[] => [
  `Proxy the client through Burp and capture: ${capture}.`,
  'Right-click the request → Send to Repeater (keep an untouched copy in a second tab to compare).',
  `Tamper: ${tamper}`,
  'Send and compare status code, body and length with the original.',
  `Expected (secure): ${expect}. Anything else is a finding — save both requests as evidence.`,
];

/** Two-user authorisation test with the Autorize / AuthMatrix style workflow. */
export const bpTwoUsers = (what: string): string[] => [
  'Create two test accounts: User A (owner of the data) and User B (no access).',
  'Install the Autorize extension (BApp Store). Log in as User B in a private window and paste B’s cookie/Authorization header into Autorize.',
  `Browse as User A and perform: ${what}. Autorize replays every request with B’s token automatically.`,
  'In the Autorize table, “Bypassed!” (red) means B received A’s data → vulnerable; “Enforced!” (green) → pass.',
  'Confirm each red row manually in Repeater and save the request/response pair.',
];

export const noHttp = (why: string, alt?: string) =>
  `Not applicable — ${why}${alt ? ` ${alt}` : ''}`;
