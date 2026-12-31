// Jan 13 · SOC & SIEM — the 10 original cards plus new ones.
import { DAYS_1 } from '../days-1';
import { DAYS_2 } from '../days-2';
import { FIGS } from '../figs';
import { c, type JDay } from '../types';

export const D13: JDay = {
  title: 'SOC & SIEM',
  emoji: '📡',
  figs: [...FIGS[10]],
  cards: [
    ...DAYS_2[0].cards,
  ],
};
