/** Shared shape for the Web App, Mobile App and Electronics learning tracks. */
export type Cmd = { label: string; cmd: string; out: string };
/** Raw HTTP: request, then the response from a vulnerable and a secure app. */
export type Http = { tool?: 'Repeater' | 'Intruder'; req: string; vuln: string; secure: string; grep?: string };
export type Circuit = 'ohm' | 'series' | 'parallel' | 'divider' | 'led' | 'rc' | 'bjt' | 'pullup' | 'uart';

export type Item = {
  id: string;
  title: string;
  /** Plain-English explanation. */
  plain: string;
  /** Pentest: what an attacker gains. Electronics: where you meet it in real life. */
  why: string;
  steps: string[];
  cmds?: Cmd[];
  http?: Http;
  /** Pentest: secure behaviour / vulnerable behaviour. */
  pass?: string;
  fail?: string;
  fix?: string;
  /** Electronics: key formula and a worked example. */
  formula?: string;
  example?: string;
  parts?: string[];
  circuit?: Circuit;
  /** Hands-on practice checklist (free labs, experiments). */
  practice: string[];
};

export type Chapter = {
  id: string;
  emoji: string;
  title: string;
  summary: string;
  keys: { emoji: string; title: string; text: string }[];
  quiz: { q: string; a: string }[];
  items: Item[];
};

export type Track = {
  id: 'web' | 'mobile' | 'elec';
  emoji: string;
  title: string;
  kind: 'pentest' | 'learn';
  intro: string;
  labs: { name: string; what: string; how: string }[];
  chapters: Chapter[];
};
