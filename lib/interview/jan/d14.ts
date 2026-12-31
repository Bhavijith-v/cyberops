// Jan 14 · Incident response — the 10 original cards plus new ones.
import { DAYS_1 } from '../days-1';
import { DAYS_2 } from '../days-2';
import { FIGS } from '../figs';
import { c, type JDay } from '../types';

export const D14: JDay = {
  title: 'Incident response',
  emoji: '🚨',
  figs: [...FIGS[11]],
  cards: [
    ...DAYS_2[1].cards,
  ],
};
