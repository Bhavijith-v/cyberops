import type { CheckState, Verdict } from '@/lib/ai-checklist';
import { usePersistentState } from '@/lib/storage';

/** Per-check verdict + notes. Earlier ticks (`ai.checks`) count as Pass. */
export function useAiState() {
  const [state, setState] = usePersistentState<Record<string, CheckState>>('ai.status', {});
  const [legacy] = usePersistentState<Record<string, boolean>>('ai.checks', {});
  const verdict = (id: string): Verdict | undefined =>
    state[id]?.s ?? (legacy[id] && !(id in state) ? 'pass' : undefined);
  const patch = (id: string, p: Partial<CheckState>) =>
    setState((prev) => ({ ...prev, [id]: { s: verdict(id), ...prev[id], ...p } }));
  return { state, verdict, patch };
}
