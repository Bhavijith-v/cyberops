// Your OSCP lab walkthroughs (from OSCP-Lab-Notes.md), one per machine.
import type { Box } from '@/lib/data';
import DATA from './writeups.json';

export type Writeup = {
  key: string;
  name: string;
  platform: string;
  os: 'Linux' | 'Windows';
  date: string | null;
  path: string;
  lesson: string;
  body: string;
};

export const WRITEUPS = DATA as Writeup[];
export const keyOf = (name: string) => {
  const k = name.toLowerCase().replace(/[^a-z0-9]/g, '');
  return k === 'driftingblues6' ? 'driftingblue6' : k;
};
const BY_KEY = new Map(WRITEUPS.map((w) => [w.key, w]));
const PG = new Set(['PG Practice', 'PG Play']);

export function writeupFor(b: Pick<Box, 'name' | 'platform'>) {
  return PG.has(b.platform) ? BY_KEY.get(keyOf(b.name)) : undefined;
}
