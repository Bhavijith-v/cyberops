// Interview prep — January plan: one theme per date (Jan 1 … Jan 31), 50 questions each, with a daily quiz.
import type { Card } from './types';
import { JAN } from './jan';
export * from './types';

export const DAYS = JAN;
export const YEAR = 2027;

/** Day index (0-based) for a date: Jan 1 → 0 … Jan 31 → 30. Outside January → null. */
export function janIndex(d: Date = new Date()): number | null {
  return d.getMonth() === 0 ? Math.min(d.getDate(), DAYS.length) - 1 : null;
}

export type QuizQ = { q: string; options: string[]; correct: number; card: number };

function rand(seed: number) {
  return () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
}
function shuffle<T>(xs: T[], r: () => number) {
  const a = [...xs];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(r() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

/** A 10-question multiple-choice quiz from a day's cards: the right answer plus 3 answers from other cards. */
export function quizFor(day: number, round = 0, n = 10): QuizQ[] {
  const cards: Card[] = DAYS[day].cards;
  const r = rand(day * 7919 + round * 104729 + 1);
  const pick = shuffle(cards.map((_, i) => i), r).slice(0, Math.min(n, cards.length));
  return pick.map((i) => {
    const others = shuffle(cards.map((_, j) => j).filter((j) => j !== i), r).slice(0, 3);
    const opts = shuffle([i, ...others], r);
    return { q: cards[i].q, options: opts.map((j) => cards[j].a), correct: opts.indexOf(i), card: i };
  });
}
