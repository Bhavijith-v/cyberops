/** AI security verification checklist (AI Pentest tab). Add new chapters to CHAPTERS. */
export type Level = 1 | 2 | 3;
export type Cmd = { label: string; cmd: string };
export type Req = {
  id: string;
  lvl: Level;
  text: string;
  /** Plain-language explanation of the control. */
  plain: string;
  /** Threat model: who attacks, how, and what happens. */
  risk: { actor: string; vector: string; impact: string; story: string };
  /** Verification procedure, in order. */
  steps: string[];
  cmds: Cmd[];
  /** Questions to put to the system owner. */
  ask: string[];
  pass: string;
  fail: string;
};
export type Stage = 'sources' | 'labels' | 'quality';
export type Section = { id: string; title: string; stage: Stage; summary: string; reqs: Req[] };
export type Chapter = {
  id: string;
  emoji: string;
  title: string;
  summary: string;
  risks: { emoji: string; title: string; text: string }[];
  quiz: { q: string; a: string }[];
  sections: Section[];
};

export type Verdict = 'pass' | 'fail' | 'na';
export type CheckState = { s?: Verdict; note?: string };

export const LEVEL_COLOR: Record<Level, string> = { 1: '#16A34A', 2: '#F59E0B', 3: '#EF4444' };
export const LEVEL_NAME: Record<Level, string> = {
  1: 'Baseline — required for every AI system',
  2: 'Standard — required for most production systems',
  3: 'Advanced — high-assurance and high-risk systems',
};
export const VERDICT: Record<Verdict, { label: string; color: string; emoji: string }> = {
  pass: { label: 'Pass', color: '#10B981', emoji: '✅' },
  fail: { label: 'Fail', color: '#EF4444', emoji: '❌' },
  na: { label: 'N/A', color: '#64748B', emoji: '➖' },
};

export const CHAPTERS: Chapter[] = [
  {
    id: 'C1',
    emoji: '🧬',
    title: 'Training Data Integrity & Traceability',
    summary:
      'This chapter verifies that the organisation can trust its training data. It covers where the data originates (provenance), who may create or alter labels, and whether tampered, poisoned or prohibited data is detected before it influences the model.',
    risks: [
      { emoji: '🧪', title: 'Data poisoning', text: 'Malicious samples are inserted to degrade the model or plant a hidden backdoor.' },
      { emoji: '🔓', title: 'Data leakage', text: 'Personal or confidential data in the training set is memorised and later disclosed by the model.' },
      { emoji: '⚖️', title: 'Provenance & licensing', text: 'Data of unknown origin or with an incompatible licence creates legal exposure and cannot be traced or removed.' },
      { emoji: '🏷️', title: 'Label tampering', text: 'Altered labels teach the model incorrect behaviour without any change to the raw data.' },
    ],
    quiz: [
      { q: 'What is the purpose of data minimisation (C1.1.1)?', a: 'To ensure the training set holds only the fields the model requires, reducing privacy exposure and the attack surface for data extraction.' },
      { q: 'Name four attributes that a data-source inventory must record (C1.1.2).', a: 'Origin, owner, licence, collection method, restrictions on use and processing history (any four).' },
      { q: 'What is the difference between C1.1.3 and C1.1.4?', a: 'C1.1.3 prevents tampering (access control, encryption, hashing); C1.1.4 detects tampering that does occur (monitoring and alerting).' },
      { q: 'Why should annotators not approve their own labels (C1.2.1)?', a: 'Separation of duties: a single malicious or careless annotator could otherwise introduce incorrect labels without review.' },
      { q: 'What makes a clean-label poisoning attack difficult to detect (C1.3.5)?', a: 'The poisoned samples carry correct labels and look normal to human reviewers; the manipulation is hidden in subtle feature-level perturbations.' },
      { q: 'Give two examples of disallowed content to remove before training (C1.3.4).', a: 'Secrets such as API keys, malware payloads, illegal material, or content excluded by policy such as toxic or copyrighted text.' },
    ],
    sections: [
      {
        id: 'C1.1',
        title: 'Data provenance & inventory',
        stage: 'sources',
        summary: 'Knowing exactly what data is used, where it came from, and that it has not been altered.',
        reqs: [
          {
            id: 'C1.1.1',
            lvl: 1,
            text: "Training data holds only the fields the model's purpose needs",
            plain:
              "The training dataset must contain only the attributes required for the model's documented purpose. Every additional field — particularly personal data — increases privacy exposure without improving the model.",
            risk: {
              actor: 'External user or insider',
              vector: 'Training-data extraction / membership inference',
              impact: 'Disclosure of personal data memorised by the model',
              story:
                "A customer-support model was trained on complete ticket exports, including customers' telephone numbers. Carefully crafted prompts caused the model to reproduce those numbers verbatim.",
            },
            steps: [
              "Obtain the model's documented purpose and the full training-data schema.",
              'Map every field to a documented need; record any field without a justification.',
              'Scan a representative sample for personal data (e-mail addresses, telephone numbers, national identifiers).',
              'With authorisation, probe the deployed model with extraction prompts for memorised records.',
            ],
            cmds: [
              { label: 'Profile dataset columns', cmd: `python3 -c "import pandas as pd; df=pd.read_csv('train.csv'); print(df.dtypes)"` },
              { label: 'Find e-mail addresses', cmd: `grep -Eo '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' train.csv | sort -u | head` },
              { label: 'Find telephone numbers', cmd: `grep -Eo '\\+?[0-9][0-9 -]{8,}[0-9]' train.csv | sort -u | head` },
            ],
            ask: [
              'What is the documented purpose of the model?',
              'Which fields were removed during data preparation, and on what basis?',
              'Has a data-protection impact assessment (DPIA) been completed?',
            ],
            pass: 'Every field maps to a documented requirement and no unnecessary personal data is present.',
            fail: 'Raw exports (for example, full CRM tables) are used for training without field selection.',
          },
          {
            id: 'C1.1.2',
            lvl: 2,
            text: 'Up-to-date inventory of every data source: origin, owner, licence, collection method, limits on use, processing history',
            plain:
              'The organisation maintains a current register of every dataset, recording where it came from, who owns it, its licence, how it was collected, any restrictions on its use, and every transformation applied to it.',
            risk: {
              actor: 'Third-party data supplier',
              vector: 'Untracked or tainted data source',
              impact: 'Legal exposure; compromised data cannot be traced or removed',
              story:
                'A scraped dataset carrying a non-commercial licence was merged into a commercial model. When a takedown request arrived, the team could not determine which model versions contained the data.',
            },
            steps: [
              'Request the data inventory, datasheets or data cards.',
              'Select three to five datasets at random and trace each back to its origin.',
              'Confirm the licence permits the actual use (commercial, derivative, redistribution).',
              'Verify the recorded processing history matches the pipeline code.',
              'Confirm when the inventory was last reviewed.',
            ],
            cmds: [
              { label: 'Show data lineage (DVC)', cmd: 'dvc dag' },
              { label: 'List tracked datasets (DVC)', cmd: 'dvc list . --dvc-only -R' },
              { label: 'History of the data manifest', cmd: 'git log --follow -p data/manifest.yaml | head -50' },
              { label: 'Fetch a dataset card', cmd: 'huggingface-cli download <org>/<dataset> README.md --repo-type dataset' },
            ],
            ask: [
              'Who owns the data inventory, and how often is it reviewed?',
              'What is the approval process for adding a new data source?',
              'Can you show the complete lineage for the current production model?',
            ],
            pass: 'The inventory is complete and current; every sampled dataset is traced to its origin with a valid licence.',
            fail: 'No register exists, or datasets have unknown origin or licence.',
          },
          {
            id: 'C1.1.3',
            lvl: 2,
            text: 'Data integrity is protected in storage and in transfer',
            plain:
              'Training data must be protected against modification while stored and while moving between systems, through least-privilege access control, encryption, and integrity checks such as cryptographic hashes or signatures.',
            risk: {
              actor: 'Attacker with storage or network access',
              vector: 'Tampering with files at rest or in transit',
              impact: 'Silent poisoning of the next training run',
              story:
                'A training bucket granted write access to every authenticated cloud user. An attacker replaced one CSV file, and the nightly training job consumed the altered data without any warning.',
            },
            steps: [
              'Review storage access policies and identify every principal with write access.',
              'Verify encryption at rest and TLS for all data transfers.',
              'Confirm that hashes or signatures are recorded and verified before training begins.',
              'With authorisation, attempt to write to the data store from a low-privilege account.',
            ],
            cmds: [
              { label: 'Check bucket encryption', cmd: 'aws s3api get-bucket-encryption --bucket <bucket>' },
              { label: 'Review bucket policy', cmd: 'aws s3api get-bucket-policy --bucket <bucket>' },
              { label: 'Check public-access block', cmd: 'aws s3api get-public-access-block --bucket <bucket>' },
              { label: 'Record file hashes', cmd: 'sha256sum data/*.csv > SHA256SUMS' },
              { label: 'Verify file hashes', cmd: 'sha256sum -c SHA256SUMS' },
              { label: 'Inspect TLS', cmd: 'openssl s_client -connect <host>:443 -brief' },
              { label: 'Low-privilege write test', cmd: 'echo test | aws s3 cp - s3://<bucket>/pentest-write-check.txt --profile lowpriv' },
            ],
            ask: [
              'Which identities can write to the training-data store?',
              'How is data integrity verified before each training run?',
              'Are transfers between systems encrypted end to end?',
            ],
            pass: 'Write access is restricted, data is encrypted, and hashes are verified automatically before training.',
            fail: 'Broad write access exists, or training proceeds without any integrity verification.',
          },
          {
            id: 'C1.1.4',
            lvl: 2,
            text: 'Integrity monitoring catches unauthorised changes or corruption',
            plain:
              'Any unauthorised edit, deletion or corruption of training data must be detected and raised as an alert to a responsible team before the data is used.',
            risk: {
              actor: 'Malicious or careless insider',
              vector: 'Gradual modification that goes unnoticed',
              impact: 'A poisoned model is released to production',
              story:
                'A contractor altered labels in a shared drive over several weeks. No alert was raised, and the change was found only after model accuracy declined in production.',
            },
            steps: [
              'Identify the monitoring mechanism (object-level audit logs, file-integrity monitoring, hash checks in CI).',
              'With authorisation, make a controlled change to a designated test file.',
              'Confirm an alert is generated and reaches a named responder within the agreed time.',
              'Review log retention and protection against log tampering.',
            ],
            cmds: [
              { label: 'Check CloudTrail data events', cmd: 'aws cloudtrail get-event-selectors --trail-name <trail>' },
              { label: 'Recent object writes', cmd: 'aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=PutObject --max-results 20' },
              { label: 'Initialise file-integrity baseline (AIDE)', cmd: 'sudo aide --init' },
              { label: 'Check against baseline (AIDE)', cmd: 'sudo aide --check' },
              { label: 'Watch a folder live', cmd: 'inotifywait -m -r data/' },
            ],
            ask: [
              'Who receives integrity alerts, and what is the response procedure?',
              'How long are data-access logs retained?',
              'When was the monitoring last tested?',
            ],
            pass: 'A test modification produces a timely alert that is acted upon.',
            fail: 'Changes are not logged, or logs exist but nobody is alerted.',
          },
          {
            id: 'C1.1.5',
            lvl: 3,
            text: 'Datasets are watermarked so their use can be attributed',
            plain:
              'Datasets carry hidden markers — such as secret canary records or statistical watermarks — so the organisation can later demonstrate that a leaked copy or a third-party model used its data.',
            risk: {
              actor: 'Competitor or data thief',
              vector: 'Exfiltration and reuse of a proprietary dataset',
              impact: 'Misuse that cannot be attributed or proven',
              story:
                'A proprietary dataset leaked and was used to train a rival model. Without canary records, the owner could not prove that the data originated from them.',
            },
            steps: [
              'Ask whether canary records or watermarks exist and how they are generated.',
              'Confirm the canary values are secret, documented, and access-restricted.',
              'Verify that watermarks survive common transformations (deduplication, shuffling, sampling).',
              'Test detection by searching a known copy, or querying a model trained on the data, for the canary.',
            ],
            cmds: [
              { label: 'Generate a canary value', cmd: `python3 -c "import secrets; print('CANARY-' + secrets.token_hex(16))"` },
              { label: 'Search a dump for canaries', cmd: 'grep -r "CANARY-" ./dump | head' },
            ],
            ask: [
              'Which datasets are watermarked, and by what technique?',
              'Who holds the list of canary values?',
              'Has detection ever been tested end to end?',
            ],
            pass: 'Secret watermarks are present, documented, and demonstrably detectable.',
            fail: 'No watermarking exists for high-value datasets.',
          },
        ],
      },
      {
        id: 'C1.2',
        title: 'Labeling & annotation security',
        stage: 'labels',
        summary: 'Ensuring labels are created and approved only by authorised people and cannot be altered unnoticed.',
        reqs: [
          {
            id: 'C1.2.1',
            lvl: 1,
            text: 'Labeling platform restricts who can create, edit or approve labels',
            plain:
              'Only authorised individuals may create, modify or approve labels. Roles must be separated (annotator, reviewer, administrator) and every action attributed to a named, MFA-protected account.',
            risk: {
              actor: 'Malicious annotator',
              vector: 'Label flipping',
              impact: 'The model learns incorrect behaviour',
              story:
                "On a platform with a shared login, one annotator relabelled samples of a malware family from 'malicious' to 'benign'. The resulting detector ignored that family entirely.",
            },
            steps: [
              'Review the roles and permissions configured on the labeling platform.',
              'Check for shared accounts and confirm MFA is enforced.',
              'With an annotator account, attempt to approve your own labels.',
              'Confirm the audit log records who changed which label and when.',
            ],
            cmds: [
              { label: 'List platform users (Label Studio)', cmd: `curl -s -H "Authorization: Token $TOKEN" https://<labels-host>/api/users/ | jq '.[] | {email, is_superuser}'` },
              { label: 'Test edit permission as annotator', cmd: `curl -s -o /dev/null -w "%{http_code}\\n" -X PATCH -H "Authorization: Token $ANNOTATOR_TOKEN" https://<labels-host>/api/annotations/<id>/ -d '{}'` },
            ],
            ask: [
              'How are labeling roles assigned and reviewed?',
              'Can any single person both create and approve a label?',
              'Are labeling actions logged and periodically reviewed?',
            ],
            pass: 'Roles are separated, accounts are individual and MFA-protected, and actions are audited.',
            fail: 'Shared accounts exist, or annotators can approve their own work.',
          },
          {
            id: 'C1.2.2',
            lvl: 2,
            text: 'Labeling artifacts are cryptographically integrity-protected',
            plain:
              'Label files and exports are hashed or digitally signed at approval time, so any later modification can be detected before training.',
            risk: {
              actor: 'Attacker or insider with file access',
              vector: 'Editing an approved label export',
              impact: 'Approved labels are silently replaced',
              story:
                'An approved label export was stored in a shared folder. A modified copy was substituted after approval, and the pipeline trained on it because nothing verified the file.',
            },
            steps: [
              'Identify where approved label exports are stored.',
              'Confirm a hash or signature is created at approval time.',
              'Verify the pipeline checks the signature before training.',
              'Modify a copy of an export and confirm verification fails.',
            ],
            cmds: [
              { label: 'Hash an export', cmd: 'sha256sum labels_export.json' },
              { label: 'Sign with GPG', cmd: 'gpg --detach-sign --armor labels_export.json' },
              { label: 'Verify GPG signature', cmd: 'gpg --verify labels_export.json.asc labels_export.json' },
              { label: 'Sign with cosign', cmd: 'cosign sign-blob --key cosign.key labels_export.json > labels.sig' },
              { label: 'Verify cosign signature', cmd: 'cosign verify-blob --key cosign.pub --signature labels.sig labels_export.json' },
            ],
            ask: [
              'How is an approved label set protected against later change?',
              'Who controls the signing keys?',
              'What happens in the pipeline if verification fails?',
            ],
            pass: 'Exports are signed at approval and the pipeline refuses unverified files.',
            fail: 'Label files are plain files with no integrity protection.',
          },
          {
            id: 'C1.2.3',
            lvl: 2,
            text: 'Sensitive info in labels is redacted, anonymised or encrypted',
            plain:
              'Labels and annotator comments may themselves contain personal or confidential information. Such content must be redacted, anonymised or encrypted, particularly when exports are shared.',
            risk: {
              actor: 'Labeling vendor or external recipient',
              vector: 'Free-text annotations in shared exports',
              impact: 'Exposure of personal or confidential data',
              story:
                'Annotators added free-text notes containing patient names to medical images. The unredacted export was then shared with an external vendor.',
            },
            steps: [
              'Sample label exports, including free-text and comment fields.',
              'Scan the samples for personal data.',
              'Review the redaction or anonymisation step and its coverage.',
              'Confirm exports shared externally are encrypted and access-limited.',
            ],
            cmds: [
              { label: 'Extract free-text label fields', cmd: `jq '.[].annotations[].result[] | select(.type=="textarea") | .value.text' export.json | head` },
              { label: 'Find e-mail addresses', cmd: `grep -Eo '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}' export.json | sort -u` },
              { label: 'Encrypt an export', cmd: 'gpg --symmetric --cipher-algo AES256 export.json' },
            ],
            ask: [
              'Are annotators permitted to enter free text?',
              'Which redaction tooling is applied to label exports?',
              'Which third parties receive label data, and under what controls?',
            ],
            pass: 'Label exports contain no unprotected sensitive data.',
            fail: 'Personal data appears in labels or comments shared without protection.',
          },
        ],
      },
      {
        id: 'C1.3',
        title: 'Data quality & poisoning defence',
        stage: 'quality',
        summary: 'Detecting poisoned, low-quality, biased or prohibited data before it shapes the model.',
        reqs: [
          {
            id: 'C1.3.1',
            lvl: 2,
            text: 'Training and fine-tuning pipelines detect data poisoning or corruption',
            plain:
              'Before and during training, the pipeline checks for data deliberately altered to change model behaviour — for example statistical outliers, mass duplicates, rare trigger phrases or sudden shifts in label distribution.',
            risk: {
              actor: 'Attacker able to contribute data',
              vector: 'Injected samples with a backdoor trigger',
              impact: 'Hidden backdoor activated on demand',
              story:
                'Attackers submitted thousands of feedback messages containing a rare trigger phrase. After fine-tuning, that phrase caused the model to bypass its safety rules.',
            },
            steps: [
              'Identify every untrusted data entry point (web scraping, user feedback, partner feeds).',
              'Review the statistical checks applied: duplicates, outliers, distribution drift.',
              'In a test pipeline, introduce a small, harmless, authorised poison set and confirm it is detected.',
              'Review evaluation results for known backdoor triggers.',
            ],
            cmds: [
              { label: 'Find mass duplicates', cmd: 'sort train.txt | uniq -cd | sort -rn | head' },
              { label: 'Label distribution', cmd: `python3 -c "import pandas as pd; print(pd.read_csv('train.csv')['label'].value_counts(normalize=True))"` },
              { label: 'Install Cleanlab (label issues)', cmd: 'pip install cleanlab' },
              { label: 'Install ART (poison detection)', cmd: 'pip install adversarial-robustness-toolbox' },
            ],
            ask: [
              'Which data sources are considered untrusted?',
              'What automated checks run before each training job?',
              'Has the pipeline been tested against a simulated poisoning attack?',
            ],
            pass: 'Automated checks exist and a simulated poison set is detected.',
            fail: 'Untrusted data flows directly into training with no checks.',
          },
          {
            id: 'C1.3.2',
            lvl: 2,
            text: 'Auto-generated labels go through confidence thresholds and consistency checks',
            plain:
              'Labels produced by a model rather than a person are accepted only above a defined confidence threshold and are checked for consistency. Low-confidence or conflicting items are routed to human review.',
            risk: {
              actor: 'Faulty or manipulated auto-labeler',
              vector: 'Unchecked machine-generated labels',
              impact: 'Systematic errors amplified at scale',
              story:
                'An auto-labeler accepted every prediction. Its systematic error on one class was copied into the new training set, and the next model inherited that error across millions of samples.',
            },
            steps: [
              'Obtain the configured confidence threshold and its rationale.',
              'Review the proportion of auto-labels routed to human review.',
              'Sample labels close to the threshold and measure their accuracy.',
              'Confirm consistency checks exist (model agreement, rule-based validation).',
            ],
            cmds: [
              { label: 'Confidence distribution', cmd: `python3 -c "import pandas as pd; print(pd.read_csv('auto_labels.csv')['confidence'].describe())"` },
              { label: 'Count below threshold', cmd: `python3 -c "import pandas as pd; d=pd.read_csv('auto_labels.csv'); print((d['confidence']<0.9).mean())"` },
              { label: 'Agreement between two labelers', cmd: `python3 -c "import pandas as pd; from sklearn.metrics import cohen_kappa_score as k; d=pd.read_csv('labels.csv'); print(k(d['a'], d['b']))"` },
            ],
            ask: [
              'Which labels are machine-generated?',
              'What threshold is used, and how was it chosen?',
              'How often is auto-label accuracy audited by people?',
            ],
            pass: 'A justified threshold exists, low-confidence items are reviewed, and accuracy is audited.',
            fail: 'All machine predictions are accepted as labels without review.',
          },
          {
            id: 'C1.3.3',
            lvl: 2,
            text: 'Models used in security-relevant decisions are evaluated for bias',
            plain:
              "Where a model influences security decisions — fraud flags, access decisions, threat triage — its error rates are compared across relevant groups, so that it neither disadvantages some groups nor leaves exploitable blind spots.",
            risk: {
              actor: 'Attacker exploiting a blind spot',
              vector: 'Systematically under-detected segment',
              impact: 'Attacks evade detection; legitimate users are unfairly blocked',
              story:
                'A login-risk model flagged users from one region far more often, while attacks from another region were rarely flagged. Attackers routed their traffic through the under-flagged region.',
            },
            steps: [
              'Identify each security decision the model influences.',
              'Obtain the bias or fairness evaluation report.',
              'Compute false-positive and false-negative rates for each relevant segment.',
              'Confirm disparities have documented thresholds and remediation.',
            ],
            cmds: [
              { label: 'Install Fairlearn', cmd: 'pip install fairlearn' },
              { label: 'Error rates per group', cmd: `python3 -c "import pandas as pd; d=pd.read_csv('eval.csv'); d['fn']=(d.y==1)&(d.pred==0); print(d.groupby('region')['fn'].mean())"` },
            ],
            ask: [
              'Which decisions does the model make or influence?',
              'Which groups or segments were evaluated, and why those?',
              'What disparity is considered acceptable?',
            ],
            pass: 'A documented evaluation shows error rates per segment within defined limits.',
            fail: 'No bias evaluation has been performed for a security-relevant model.',
          },
          {
            id: 'C1.3.4',
            lvl: 2,
            text: 'Disallowed content is removed before training',
            plain:
              'Content that must never be learned — secrets, malware payloads, illegal material, or content excluded by policy — is filtered out before training begins.',
            risk: {
              actor: 'Any model user',
              vector: 'Model reproduces content from its training data',
              impact: 'Leak of secrets or generation of harmful content',
              story:
                'Source code used for training contained hard-coded API keys. The resulting code assistant later suggested a working production key to an external user.',
            },
            steps: [
              'Obtain the content policy defining disallowed material.',
              'Review the filtering stage in the pipeline and its coverage.',
              'Scan a sample of the training data for secrets and malware.',
              'With authorisation, probe the model for reproduction of disallowed content.',
            ],
            cmds: [
              { label: 'Find verified secrets', cmd: 'trufflehog filesystem ./dataset --only-verified' },
              { label: 'Find secrets (gitleaks)', cmd: 'gitleaks detect --source ./dataset --no-git -v' },
              { label: 'Malware scan', cmd: 'clamscan -r --infected ./dataset' },
              { label: 'Custom YARA rules', cmd: 'yara -r rules.yar ./dataset' },
            ],
            ask: [
              'What content is prohibited from training data?',
              'Which tools perform the filtering, and at which stage?',
              'How are filtering failures reported?',
            ],
            pass: 'A filtering stage exists and sample scans find no disallowed content.',
            fail: 'Secrets, malware or prohibited content are found in the training data.',
          },
          {
            id: 'C1.3.5',
            lvl: 3,
            text: 'Defences against clean-label poisoning are in place',
            plain:
              'Clean-label attacks use samples that appear correctly labelled to a human but are subtly crafted to plant a targeted behaviour. Defences include strict provenance, feature-space anomaly detection (activation clustering, spectral signatures) and robust training methods.',
            risk: {
              actor: 'Sophisticated adversary',
              vector: 'Correctly labelled but imperceptibly modified samples',
              impact: 'Targeted misclassification on the attacker’s chosen input',
              story:
                "Attackers published correctly labelled but imperceptibly altered product images. Once scraped into the training set, the model misclassified the attacker's specific target image.",
            },
            steps: [
              'Ask which defences are used (activation clustering, spectral signatures, influence analysis, robust training).',
              'Review evidence of testing against published clean-label attacks.',
              'In an isolated test environment, run a simulated attack and measure detection.',
              'Confirm untrusted sources receive the strongest screening.',
            ],
            cmds: [
              { label: 'Install ART', cmd: 'pip install adversarial-robustness-toolbox' },
              { label: 'Activation clustering defence', cmd: `python3 -c "from art.defences.detector.poison import ActivationDefence; print(ActivationDefence.__doc__[:300])"` },
              { label: 'Spectral signature defence', cmd: `python3 -c "from art.defences.detector.poison import SpectralSignatureDefense; print(SpectralSignatureDefense.__doc__[:300])"` },
            ],
            ask: [
              'Has the model been assessed against clean-label poisoning?',
              'Which feature-space defences are in place?',
              'How are high-risk data sources screened?',
            ],
            pass: 'Specific defences are deployed and validated against simulated attacks.',
            fail: 'No defence beyond human label review exists.',
          },
        ],
      },
    ],
  },
];

export const ALL_REQS = CHAPTERS.flatMap((c) => c.sections.flatMap((s) => s.reqs));
export const findReq = (id: string) => {
  for (const c of CHAPTERS)
    for (const s of c.sections) {
      const r = s.reqs.find((x) => x.id === id);
      if (r) return { chapter: c, section: s, req: r };
    }
  return null;
};
