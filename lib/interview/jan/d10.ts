// Jan 10 · Active Directory attacks — the 10 original cards plus new ones.
import { DAYS_1 } from '../days-1';
import { DAYS_2 } from '../days-2';
import { FIGS } from '../figs';
import { c, type JDay } from '../types';

export const D10: JDay = {
  title: 'Active Directory attacks',
  emoji: '🏰',
  figs: [...FIGS[8]],
  cards: [
    ...DAYS_1[8].cards,
  ],
};
