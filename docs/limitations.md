# Limitations and threats to validity

## 1. Dataset

- Paper's enterprise benign traces (306 hosts, 3 months) and 1,150 malware
  traces are **not public**; all numbers here come from PKU-ASAL
  Simulated-Data, a lab/simulated APT dataset. They are a method reproduction,
  not a reproduction of F1=0.974.
- The paper's unit is a **victim program** (e.g. winword.exe abused by malware).
  PKU labels the **attack process start** (`is_warn` on `Process/Start`). We
  evaluate those labelled attack processes. A victim-level variant is future
  work; it would be substantially harder because the victim graph is mostly
  benign.
- Ubuntu (10.5 GB JSON) is ingested with heuristic labels from annotations;
  no `proc.pid`, so Linux metrics are indicative only.
- WS12 and W10 are single-host, short-lived captures. `H(e)` (number of hosts
  containing an edge) degenerates to one host, so the regularity score uses
  benign-instance frequency instead of host frequency. This is a documented
  adaptation, not the literal NoDoze formula.
- W10 merges several capture sessions and the raw JSONL order is not monotone,
  but sorted per-instance `start` times form a continuous ~28.6 h timeline; a
  temporal split by `start` is ordered. PID reuse across sessions can still
  mis-associate events. WS12 is the primary trace; W10 is the secondary cue.

## 2. Labels

- `is_warn` labels process starts, not events; a path inherits its instance
  label. A benign parent that spawns a malicious child is still evaluated as
  benign, while the child is its own positive instance.
- PKU-ASAL has **no ground-truth victim program label**; `is_warn` labels the
  attack process, and the published annotations/attack_analysis only describe
  commands/phases. Victim-level numbers are proxies, not a paper-aligned
  victim-unit reproduction (`docs/victim-label-audit.md`).
- Post-hoc victim-level relabeling is available in
  `experiments/victim_eval.py` / `experiments/results/victim-level-*.md`. The
  first-benign definition yields only 4 WS12 victims and 56 W10 victims; W10
  ProvDetector recall is 0.411. Results are sensitive to the victim definition
  (W10 balanced F1 0.554 / 0.650 / 0.759 for first-benign / immediate-parent /
  chain-root), so a paper-aligned victim label is required before comparing
  with the paper. End-to-end victim-mode over 3 seeds does not improve
  ProvDetector (depth 2 full F1 0.198 ± 0.010 vs depth 5 0.197 ± 0.026), but
  anomaly-score improves (0.282 ± 0.160 → 0.400 ± 0.074). Balanced depth-2 CI
  is very wide (0.269–1.008) because there are only 56 positives.
- Benign instances inside `anomaly.json` are test negatives; this makes the
  test stream realistic but also means threshold calibration on
  `benign.json` can shift when applied to a different workload mix.
- Attack chains are simulated; results are optimistic relative to real
  malware/Cuckoo traces.

## 3. Class imbalance and metrics

- Positives: 43/3,176 WS12 instances, 136/2,337 W10 instances.
  Full-test precision and F1 are low by construction; balanced F1 and
  AUROC/AUPRC are reported alongside. Accuracy is never used.
- The balanced test set samples as many benign instances as positives; FPR is
  also reported on the full benign test set.
- Path-level precision is dominated by the large benign path pool; a balanced
  path sample and AUROC/AUPRC are reported too.

## 4. Observed results and what they mean

- WS12→WS12: ProvDetector balanced F1 0.915, AUROC 0.942; whitelist 0.869;
  anomaly-score 0.869. The rule baseline fails (recall 0), as in the paper.
- W10→W10: ProvDetector balanced F1 0.779, recall 0.765, AUROC 0.807;
  frequency-only baseline balanced F1 0.854 / AUC 0.863, anomaly-score
  F1 0.850 / AUC 0.889. Pure regularity is at least as strong as the embedding
  on this trace.
- Temporal split (WS12): ProvDetector F1 0.905 / AUROC 0.942 versus random
  0.915 / 0.942; frequency 0.935. The capture has no measurable drift at this
  granularity, so temporal does not change the conclusion.
- Noise injection (path replacement): recall 1.000 → 0.791 → 0.767 → 0.535 at
  25/50/75/90% noise; FPR fixed at 0.186. The embedding detector degrades as
  expected once attack paths are diluted.
- K ablation: K=5 F1 0.956/AUROC 0.953; K=20 0.915/0.942; K=50 0.925/0.905.
  More paths help recall but add noisy candidates and lower ranking quality.
- WS12→WS12 over 5 seeds: ProvDetector F1 0.931 ± 0.015 (95% CI [0.912,
  0.950]), AUROC 0.948 ± 0.005; frequency-only F1 0.915 ± 0.021 (95% CI
  [0.890, 0.941]), AUROC 0.951 ± 0.001. The confidence intervals overlap, so
  neither method can be declared better in-dataset. The simulated attack
  processes are rare by construction, which makes frequency a strong baseline.
- Cross-dataset W10→WS12 flips the comparison: ProvDetector AUC 0.728,
  frequency-only AUC 0.209 (balanced F1 0.564 at 95% FPR). WS12→W10:
  ProvDetector AUC 0.572, frequency-only AUC 0.488, anomaly-score AUC 0.739.
  Embedding transfers better than raw frequency in one direction, but neither
  is deployment-grade.
- W10-source LOF threshold is numerically large (`-1.14e7`) because a few benign
  validation path scores have a heavy tail; quantile calibration still gives
  3.6% instance FPR. The absolute threshold is not interpretable.
- Random-path ablation does **not** degrade WS12: balanced F1 0.945
  (AUROC 0.903) versus rare paths 0.915/0.942. Because the positive label is
  the attack process itself, nearly every path from it is attack-related; the
  paper instead labels a mostly-benign victim program. This ablation therefore
  does not test the paper's path-selection claim fairly.
- The whitelist baseline degenerates on these file-heavy traces: almost every
  instance has at least one edge unique to it, so the novel-edge fraction is
  ~1 for most validation instances and the calibrated threshold flags nothing.
  We report it as a failed baseline and use the continuous frequency score
  instead.
- ProvNinja cross-check: on the published 50-dim features, benign FPR 5.2%,
  anomaly flag rate 21.8%, gadget flag rate 97.0%. The detector separates
  adversarial gadgets but only weakly separates the anomaly set.

## 5. Construct validity

- The PKU-ASAL ETW traces contain no memory or registry events, so the graph
  has no such edges and memory-only attacks are invisible (missing-telemetry
  FNs). Command lines exist in ETW but are kept only as instance metadata for
  error analysis; they are not used in paths or embeddings.
- Graph expansion depth 2 and edge cap 40k are engineering choices that may
  cut long chains or huge benign families.
- Path enumeration is time-ordered and beam-bounded; top-K is exact for
  terminal file/socket edges and approximate for long process chains.
- LOF path threshold calibrated to ≤5% instance FPR on benign validation; on
  a different workload mix this still produced 16–30% FPR on full test.
- Seeds fixed; gensim 4.4.0, sklearn 1.5.2, numpy 1.26.4 pinned. Doc2vec
  training is single-worker for determinism. Clean-room Docker (Python 3.12.12)
  reproduces the WS12 instance-level balanced F1 0.915, but path-level FP counts
  can drift slightly versus local Python 3.12.13; see
  `docs/independent-verification.md`.

## 6. External validity

- Two Windows versions only; no enterprise scale, no months-long benign drift.
- No adversarial adaptation against this specific detector.
- Thresholds and K tuned on benign validation of the same dataset; cross-dataset
  performance shows this does not automatically transfer.
