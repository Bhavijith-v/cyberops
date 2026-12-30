// Interview cards: one themed day = 10 likely interview questions with a model answer.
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

export const c = (q: string, a: string, p: string[], f?: string): Card => ({ q, a, p, f });
