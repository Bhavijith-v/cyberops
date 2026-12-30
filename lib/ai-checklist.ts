/** AI security checklist (AI Pentest tab). Add new chapters to CHAPTERS. */
export type Level = 1 | 2 | 3;
export type Req = { id: string; lvl: Level; text: string };
export type Section = { id: string; title: string; reqs: Req[] };
export type Chapter = { id: string; emoji: string; title: string; sections: Section[] };

export const CHAPTERS: Chapter[] = [
  {
    id: 'C1',
    emoji: '🧬',
    title: 'Training Data Integrity & Traceability',
    sections: [
      {
        id: 'C1.1',
        title: 'Data origin & inventory',
        reqs: [
          { id: 'C1.1.1', lvl: 1, text: "Training data holds only the fields the model's purpose needs" },
          { id: 'C1.1.2', lvl: 2, text: 'Up-to-date inventory of every data source: origin, owner, licence, collection method, limits on use, processing history' },
          { id: 'C1.1.3', lvl: 2, text: 'Data integrity is protected in storage and in transfer' },
          { id: 'C1.1.4', lvl: 2, text: 'Integrity monitoring catches unauthorised changes or corruption' },
          { id: 'C1.1.5', lvl: 3, text: 'Datasets are watermarked so their use can be attributed' },
        ],
      },
      {
        id: 'C1.2',
        title: 'Labeling security',
        reqs: [
          { id: 'C1.2.1', lvl: 1, text: 'Labeling platform restricts who can create, edit or approve labels' },
          { id: 'C1.2.2', lvl: 2, text: 'Labeling artifacts are cryptographically integrity-protected' },
          { id: 'C1.2.3', lvl: 2, text: 'Sensitive info in labels is redacted, anonymised or encrypted' },
        ],
      },
      {
        id: 'C1.3',
        title: 'Data quality & poisoning',
        reqs: [
          { id: 'C1.3.1', lvl: 2, text: 'Training and fine-tuning pipelines detect data poisoning or corruption' },
          { id: 'C1.3.2', lvl: 2, text: 'Auto-generated labels go through confidence thresholds and consistency checks' },
          { id: 'C1.3.3', lvl: 2, text: 'Models used in security-relevant decisions are evaluated for bias' },
          { id: 'C1.3.4', lvl: 2, text: 'Disallowed content is removed before training' },
          { id: 'C1.3.5', lvl: 3, text: 'Defences against clean-label poisoning are in place' },
        ],
      },
    ],
  },
];

export const LEVEL_COLOR: Record<Level, string> = { 1: '#16A34A', 2: '#F59E0B', 3: '#EF4444' };
