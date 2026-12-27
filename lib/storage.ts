import AsyncStorage from '@react-native-async-storage/async-storage';
import * as React from 'react';

// One shared, in-memory copy of each stored key. Every screen using the same key sees the
// same value, so tabs that stay mounted (Today, Tasks, Home) never overwrite each other.
const cache = new Map<string, unknown>();
const subscribers = new Map<string, Set<(v: unknown) => void>>();
const loading = new Map<string, Promise<void>>();

function broadcast(key: string, value: unknown) {
  subscribers.get(key)?.forEach((fn) => fn(value));
}

function readFromDisk(key: string, initial: unknown) {
  return AsyncStorage.getItem(key).then((raw) => {
    const value = raw != null ? JSON.parse(raw) : initial;
    cache.set(key, value);
    broadcast(key, value);
  });
}

function ensureLoaded(key: string, initial: unknown) {
  if (cache.has(key)) return Promise.resolve();
  let p = loading.get(key);
  if (!p) {
    p = readFromDisk(key, initial).finally(() => loading.delete(key));
    loading.set(key, p);
  }
  return p;
}

/** Re-read keys from disk (e.g. after an import wrote to storage directly). */
export function notifyStorageChanged(keys: string[]) {
  for (const key of keys) {
    if (subscribers.get(key)?.size) readFromDisk(key, cache.get(key) ?? null);
    else cache.delete(key);
  }
}

/** useState that persists to on-device storage under `key`, shared across all screens. */
export function usePersistentState<T>(key: string, initial: T) {
  const [value, setLocal] = React.useState<T>(() =>
    cache.has(key) ? (cache.get(key) as T) : initial
  );
  const [loaded, setLoaded] = React.useState(() => cache.has(key));
  const initialRef = React.useRef(initial);

  React.useEffect(() => {
    let alive = true;
    const fn = (v: unknown) => alive && setLocal(v as T);
    if (!subscribers.has(key)) subscribers.set(key, new Set());
    subscribers.get(key)!.add(fn);
    ensureLoaded(key, initialRef.current).then(() => {
      if (!alive) return;
      setLocal(cache.get(key) as T);
      setLoaded(true);
    });
    return () => {
      alive = false;
      subscribers.get(key)?.delete(fn);
    };
  }, [key]);

  const setValue = React.useCallback(
    (update: T | ((prev: T) => T)) => {
      const apply = () => {
        const prev = (cache.has(key) ? cache.get(key) : initialRef.current) as T;
        const next = typeof update === 'function' ? (update as (p: T) => T)(prev) : update;
        if (next === prev) return;
        cache.set(key, next);
        broadcast(key, next);
        AsyncStorage.setItem(key, JSON.stringify(next));
      };
      // Never write before the stored value has been read, or we'd overwrite it.
      if (cache.has(key)) apply();
      else ensureLoaded(key, initialRef.current).then(apply);
    },
    [key]
  );

  return [value, setValue, loaded] as const;
}

export const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
export { dateKey as todayKey } from '@/lib/dates';
