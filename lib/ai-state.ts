import type { CheckState, Verdict } from '@/lib/ai-checklist';
import { uid, usePersistentState } from '@/lib/storage';

/** An engagement = one client / target system with its own verdicts, notes, evidence and report details. */
export type Engagement = { id: string; name: string; created: string };
const DEFAULT: Engagement = { id: 'default', name: 'My assessment', created: '' };

/** Storage key for an engagement's data; the default keeps the original keys so old results stay. */
export const engKey = (base: string, id: string) => (id === 'default' ? base : `${base}.${id}`);

export function useEngagements() {
  const [list, setList] = usePersistentState<Engagement[]>('ai.engs', [DEFAULT]);
  const [active, setActive] = usePersistentState<string>('ai.eng.active', 'default');
  const all = list.length ? list : [DEFAULT];
  const current = all.find((e) => e.id === active) ?? all[0];
  const add = (name: string) => {
    const e = { id: uid(), name: name.trim() || 'New engagement', created: new Date().toISOString().slice(0, 10) };
    setList((l) => [...(l.length ? l : [DEFAULT]), e]);
    setActive(e.id);
  };
  const rename = (id: string, name: string) => setList((l) => l.map((e) => (e.id === id ? { ...e, name } : e)));
  const remove = (id: string) => {
    if (id === 'default') return;
    setList((l) => l.filter((e) => e.id !== id));
    if (active === id) setActive('default');
  };
  return { list: all, current, active: current.id, setActive, add, rename, remove };
}

/** Per-check verdict + notes + evidence for the active engagement. Earlier ticks (`ai.checks`) count as Pass. */
export function useAiState() {
  const [active] = usePersistentState<string>('ai.eng.active', 'default');
  const [state, setState] = usePersistentState<Record<string, CheckState>>(engKey('ai.status', active), {});
  const [legacy] = usePersistentState<Record<string, boolean>>('ai.checks', {});
  const useLegacy = active === 'default';
  const verdict = (id: string): Verdict | undefined =>
    state[id]?.s ?? (useLegacy && legacy[id] && !(id in state) ? 'pass' : undefined);
  const patch = (id: string, p: Partial<CheckState>) =>
    setState((prev) => ({ ...prev, [id]: { s: verdict(id), ...prev[id], ...p } }));
  return { state, verdict, patch, active };
}
