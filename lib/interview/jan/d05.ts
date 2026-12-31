// Jan 5 · Web security — OWASP Top 10 — the 10 original cards plus new ones.
import { DAYS_1 } from '../days-1';
import { DAYS_2 } from '../days-2';
import { FIGS } from '../figs';
import { c, type JDay } from '../types';

export const D05: JDay = {
  title: 'Web security — OWASP Top 10',
  emoji: '🕸️',
  figs: [...FIGS[3]],
  cards: [
    ...DAYS_1[3].cards,
  ],
};
