// Interview cards: one themed day = a set of likely interview questions with model answers.
import type { Fig } from '@/components/interview-figs';

export type Card = {
  /** The interview question. */
  q: string;
  /** A short model answer (what you would say first). */
  a: string;
  /** Key points to mention to stand out. */
  p: string[];
  /** A likely follow-up question. */
  f?: string;
};
export type IDay = { title: string; emoji: string; cards: Card[] };
/** A January day: theme, 50 cards and its diagrams. */
export type JDay = IDay & { figs: Fig[] };

export const c = (q: string, a: string, p: string[], f?: string): Card => ({ q, a, p, f });
