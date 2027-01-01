/** Leitner spaced repetition for AI flashcards (chapter quizzes + interview Q&A). */
import { CHAPTERS } from './ai-checklist';
import { INTERVIEW } from './ai-interview';

export type Card = { id: string; deck: string; q: string; a: string };
export type CardState = { box: number; due: string; seen: number };
export type SrsState = Record<string, CardState>;

export const INTERVALS = [1, 2, 4, 8, 16, 32]; // days per box 0..5
export const NEW_PER_DAY = 15;

export const CARDS: Card[] = [
  ...CHAPTERS.flatMap((c) => c.quiz.map((x, i) => ({ id: `${c.id}.q${i}`, deck: c.id, q: x.q, a: x.a }))),
  ...INTERVIEW.flatMap((c) => c.items.map((x, i) => ({ id: `iv.${c.id}.${i}`, deck: 'IV', q: x.q, a: x.a }))),
];

const iso = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
export const today = () => iso(new Date());
export const addDays = (n: number) => iso(new Date(Date.now() + n * 864e5));

/** Cards to study today: every due review plus up to NEW_PER_DAY unseen cards (minus new cards already started today). */
export function queue(st: SrsState, deck: string, newToday: number) {
  const t = today();
  const pool = CARDS.filter((c) => deck === 'all' || c.deck === deck || (deck === 'C' && c.deck.startsWith('C')) || (deck === 'X' && c.deck.startsWith('X')));
  const due = pool.filter((c) => st[c.id] && st[c.id].due <= t);
  const fresh = pool.filter((c) => !st[c.id]).slice(0, Math.max(0, NEW_PER_DAY - newToday));
  return [...due, ...fresh];
}

export function grade(s: CardState | undefined, g: 'again' | 'good' | 'easy'): CardState {
  const box = g === 'again' ? 0 : Math.min(INTERVALS.length - 1, (s?.box ?? -1) + (g === 'easy' ? 2 : 1));
  return { box, due: g === 'again' ? today() : addDays(INTERVALS[box]), seen: (s?.seen ?? 0) + 1 };
}

export const dueCount = (st: SrsState, newToday: number) => queue(st, 'all', newToday).length;
