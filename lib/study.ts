// Study helpers built from your write-ups and notes: technique tags, flashcards, re-do queue.
import type { Box } from '@/lib/data';
import { type Writeup, writeupFor } from '@/lib/writeups';

export const TECHNIQUES: { tag: string; re: RegExp }[] = [
  { tag: 'SUID binary', re: /SUID|-perm -4000/i },
  { tag: 'Cron job', re: /\bcron/i },
  { tag: 'sudo -l abuse', re: /sudo -l/ },
  { tag: 'Capabilities', re: /getcap|cap_setuid/i },
  { tag: 'Kernel exploit', re: /DirtyCow|kernel exploit|MS11-046|MS09-050|45010/i },
  { tag: 'SQL injection', re: /SQLi|UNION SELECT/i },
  { tag: 'Path traversal / LFI', re: /path traversal|\bLFI\b/i },
  { tag: 'File upload', re: /upload/i },
  { tag: 'Default creds', re: /admin:admin|default (admin )?cred|default login/i },
  { tag: 'Password reuse', re: /reuse/i },
  { tag: 'Brute force', re: /hydra|wpscan[^\n]*-P /i },
  { tag: 'WordPress', re: /WordPress|wpscan/i },
  { tag: 'Public CVE', re: /CVE-\d{4}-\d+/ },
  { tag: 'SeImpersonate / Potato', re: /SeImpersonate|Potato|PrintSpoofer/i },
  { tag: 'Active Directory', re: /LDAP|Kerberos|RBCD|LAPS|ntds\.dit/i },
  { tag: 'PATH hijack', re: /PATH hijack/i },
  { tag: 'SSH key', re: /id_rsa|authorized_keys/ },
  { tag: 'Writable script', re: /writable[^\n]{0,40}(script|\.sh)|world-writable/i },
  { tag: 'Buffer overflow', re: /buffer overflow|\bBOF\b/i },
  { tag: 'Pager escape', re: /!\/bin\/(ba)?sh|!sh\b/ },
];

const textOf = (b: Box, w?: Writeup) =>
  [w?.body, b.notes.recon, b.notes.foothold, b.notes.privesc, b.notes.lessons].filter(Boolean).join('\n');

export function tagsOf(b: Box) {
  const t = textOf(b, writeupFor(b));
  return t ? TECHNIQUES.filter((x) => x.re.test(t)).map((x) => x.tag) : [];
}

/** Hits for a search across write-ups and your own notes, with a short snippet. */
export function searchNotes(boxes: Box[], q: string) {
  const needle = q.trim().toLowerCase();
  if (needle.length < 2) return [];
  return boxes.flatMap((b) => {
    const t = textOf(b, writeupFor(b));
    const i = t.toLowerCase().indexOf(needle);
    if (i < 0) return [];
    const count = t.toLowerCase().split(needle).length - 1;
    const snip = t.slice(Math.max(0, i - 60), i + needle.length + 80).replace(/\s+/g, ' ');
    return [{ box: b, count, snip: `${i > 60 ? '…' : ''}${snip}…` }];
  }).sort((a, b) => b.count - a.count);
}

export const DAY = 86400000;
export const REDO_AFTER = 30; // days

/** Owned machines due for a no-notes re-do, oldest first, plus the ones coming up. */
export function redoQueue(boxes: Box[], now = Date.now()) {
  const rows = boxes
    .filter((b) => b.status === 'owned')
    .map((b) => {
      const last = b.redoneAt ?? b.ownedAt ?? b.createdAt;
      return { box: b, dueIn: Math.ceil((last + REDO_AFTER * DAY - now) / DAY) };
    })
    .sort((a, b) => a.dueIn - b.dueIn);
  return { due: rows.filter((r) => r.dueIn <= 0), soon: rows.filter((r) => r.dueIn > 0) };
}

/** Flashcard: first half of the attack path → you recall the rest. */
export function cardOf(w: Writeup) {
  const steps = w.path.replace(/\*\*/g, '').split('→').map((s) => s.trim()).filter(Boolean);
  const cut = Math.max(1, Math.ceil(steps.length / 2));
  return { front: steps.slice(0, cut).join(' → '), back: steps.slice(cut).join(' → ') || steps.join(' → '), lesson: w.lesson.replace(/\*\*|`/g, '') };
}
