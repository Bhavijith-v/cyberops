// One-time data seeds: TJnull's OSCP list, then your finished write-ups (never twice, never over your own notes).
import type { Box } from '@/lib/data';
import { uid } from '@/lib/storage';
import { TJNULL } from '@/lib/tjnull';
import { WRITEUPS, writeupFor } from '@/lib/writeups';
import AsyncStorage from '@react-native-async-storage/async-storage';

const FLAG = 'seed.tjnull.v1';
const NOTES_FLAG = 'seed.writeups.v1';

async function load(): Promise<Box[]> {
  const raw = await AsyncStorage.getItem('boxes');
  return raw ? JSON.parse(raw) : [];
}

export async function seedTjnull() {
  let changed = false;
  if (!(await AsyncStorage.getItem(FLAG))) {
    const boxes = await load();
    const have = new Set(boxes.map((b) => `${b.platform}|${b.name}`.toLowerCase()));
    const now = Date.now();
    const add: Box[] = TJNULL.flatMap((g, gi) =>
      g.items
        .filter((name) => !have.has(`${g.platform}|${name}`.toLowerCase()))
        .map((name, i) => ({ id: uid(), name, platform: g.platform, os: g.os, status: 'todo' as const, notes: {}, tj: true, createdAt: now - (gi * 100 + i) }))
    );
    await AsyncStorage.setItem('boxes', JSON.stringify([...boxes, ...add]));
    await AsyncStorage.setItem(FLAG, String(now));
    changed = true;
  }
  if (!(await AsyncStorage.getItem(NOTES_FLAG))) {
    const boxes = await load();
    const done = new Set<string>();
    const next = boxes.map((b) => {
      const w = writeupFor(b);
      if (!w) return b;
      done.add(w.key);
      const at = w.date ? new Date(`${w.date}T12:00:00`).getTime() : Date.now();
      return {
        ...b,
        status: 'owned' as const,
        user: true,
        root: true,
        ownedAt: b.ownedAt ?? at,
        notes: { ...b.notes, foothold: b.notes.foothold || w.path, lessons: b.notes.lessons || w.lesson },
      };
    });
    const missing: Box[] = WRITEUPS.filter((w) => !done.has(w.key)).map((w) => ({
      id: uid(), name: w.name, platform: w.platform, os: w.os, status: 'owned', user: true, root: true,
      notes: { foothold: w.path, lessons: w.lesson }, createdAt: Date.now(),
      ownedAt: w.date ? new Date(`${w.date}T12:00:00`).getTime() : Date.now(),
    }));
    await AsyncStorage.setItem('boxes', JSON.stringify([...next, ...missing]));
    await AsyncStorage.setItem(NOTES_FLAG, String(Date.now()));
    changed = true;
  }
  return changed;
}
