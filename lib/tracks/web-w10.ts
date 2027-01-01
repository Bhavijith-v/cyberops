import type { Chapter } from './types';

export const W10: Chapter = {
  id: 'W10',
  emoji: '🔌',
  title: 'API security',
  summary: 'REST and GraphQL APIs expose raw objects: find hidden endpoints, over-shared fields and missing limits.',
  keys: [
    { emoji: '🗺️', title: 'Discovery', text: 'Swagger files and GraphQL introspection list everything.' },
    { emoji: '📤', title: 'Data exposure', text: 'APIs return more fields than the UI shows.' },
    { emoji: '♾️', title: 'No limits', text: 'limit=100000 dumps the whole table.' },
  ],
  quiz: [
    { q: 'What is BOLA?', a: 'Broken Object Level Authorisation — OWASP API #1, the API name for IDOR.' },
    { q: 'What does GraphQL introspection reveal?', a: 'The full schema: every type, query and mutation.' },
    { q: 'Where do you find old API versions?', a: 'Try /v1, /v2, /beta, docs, mobile apps and JS files.' },
  ],
  items: [
    {
      id: 'W10.1',
      title: 'API discovery (Swagger, GraphQL)',
      plain: 'Look for API docs and schema files that list every endpoint.',
      why: 'Hidden admin and debug endpoints show up in docs.',
      steps: ['Try /swagger.json, /openapi.json, /api-docs, /graphql', 'Run an introspection query', 'Load the schema into Postman or Burp', 'Check old versions /api/v1'],
      cmds: [
        { label: 'Swagger', cmd: 'curl -s https://api.shop.example/openapi.json | jq -r ".paths | keys[]"', out: '/v2/orders/{id}\n/v2/users/me\n/v2/admin/refund\n/v1/users/export' },
        { label: 'GraphQL introspection', cmd: 'curl -s -X POST https://api.shop.example/graphql -H "Content-Type: application/json" -d \'{"query":"{__schema{types{name}}}"}\' | jq -r ".data.__schema.types[].name" | head -5', out: 'Query\nMutation\nUser\nOrder\nAdminAuditLog' },
      ],
      pass: 'No public docs/introspection in production; old versions removed.',
      fail: 'Full schema and old endpoints are public.',
      fix: 'Disable introspection in prod, retire old versions, inventory APIs.',
      practice: ['OWASP crAPI: find all endpoints', 'Use InQL (Burp extension) on a GraphQL lab', 'PortSwigger lab: Exploiting an API endpoint using documentation'],
    },
    {
      id: 'W10.2',
      title: 'Excessive data exposure',
      plain: 'The API sends extra fields (password hash, internal notes) and the app just hides them.',
      why: 'Anyone reading raw responses sees private data.',
      steps: ['Compare the UI with the raw JSON', 'Look for hashes, tokens, emails, internal IDs', 'Check list endpoints too', 'Check GraphQL for sensitive fields'],
      http: {
        req: 'GET /v2/users/17 HTTP/1.1\nHost: api.shop.example\nAuthorization: Bearer USER-A',
        vuln: 'HTTP/1.1 200 OK\n\n{"id":17,"name":"Raj","email":"raj@x.test","password_hash":"$2b$10$Qe…","reset_token":"9af2…"}',
        secure: 'HTTP/1.1 200 OK\n\n{"id":17,"name":"Raj"}',
        grep: 'password_hash',
      },
      pass: 'Responses contain only what the client needs.',
      fail: 'Sensitive fields present in raw JSON.',
      fix: 'Response DTOs / serializers with explicit fields.',
      practice: ['crAPI: excessive data exposure challenge', 'Juice Shop: check /rest/user/whoami raw output', 'Burp: search responses for "hash" and "token"'],
    },
    {
      id: 'W10.3',
      title: 'Missing limits and pagination abuse',
      plain: 'Ask the API for huge pages or run it with no rate limit.',
      why: 'Scrape every record or take the service down.',
      steps: ['Set limit/size/per_page to 100000', 'Fire 200 requests fast and look for 429', 'Send a deep nested GraphQL query', 'Batch many queries in one GraphQL request'],
      http: {
        req: 'GET /v2/products?limit=100000 HTTP/1.1\nHost: api.shop.example',
        vuln: 'HTTP/1.1 200 OK\nContent-Length: 48211930\n\n[… 100000 records, 9.4 s …]',
        secure: 'HTTP/1.1 400 Bad Request\n\n{"error":"limit max 100"}',
        grep: '100000 records',
      },
      pass: 'Max page size and rate limits enforced; GraphQL depth/cost limits.',
      fail: 'Unlimited results or requests.',
      fix: 'Cap page size, rate-limit per user/key, GraphQL cost analysis.',
      practice: ['crAPI: rate-limiting challenge', 'Damn Vulnerable GraphQL App: batching / DoS challenges', 'Use Intruder with 200 null payloads and watch status codes'],
    },
  ],
};
