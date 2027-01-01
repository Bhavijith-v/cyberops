import { usePersistentState } from './storage';

export type TVerdict = 'pass' | 'fail' | 'na' | 'done';
export type TState = { s?: TVerdict; note?: string; ticks?: number[] };

/** Per-track progress (verdicts for pentest tracks, "done" for lessons), stored on device. */
export function useTrackState(track: string) {
  const [st, setSt] = usePersistentState<Record<string, TState>>(`track.${track}`, {});
  const patch = (id: string, p: Partial<TState>) => setSt((s) => ({ ...s, [id]: { ...s[id], ...p } }));
  return { st, patch, verdict: (id: string) => st[id]?.s };
}

export const TV: Record<TVerdict, { label: string; color: string; emoji: string }> = {
  pass: { label: 'Pass', color: '#10B981', emoji: '✅' },
  fail: { label: 'Fail', color: '#EF4444', emoji: '❌' },
  na: { label: 'N/A', color: '#94A3B8', emoji: '➖' },
  done: { label: 'Learned', color: '#10B981', emoji: '🎓' },
};
