# Ablation — WS12 (seed 20261025)

| Path mode | Detector | K | P | R | F1 | FPR | AUROC | AUPRC |
|---|---|---|---|---|---|---|---|---|
| rare | lof | 5 | 0.915 | 1.000 | 0.956 | 0.093 | 0.953 | 0.105 |
| rare | lof | 20 | 0.843 | 1.000 | 0.915 | 0.186 | 0.942 | 0.101 |
| rare | lof | 50 | 0.860 | 1.000 | 0.925 | 0.163 | 0.905 | 0.073 |
| random | lof | 20 | 0.896 | 1.000 | 0.945 | 0.116 | 0.903 | 0.067 |
| rare | ocsvm | 20 | 0.848 | 0.907 | 0.876 | 0.163 | 0.928 | 0.118 |
| rare | iforest | 20 | 0.843 | 1.000 | 0.915 | 0.186 | 0.942 | 0.094 |
| rare | robustcov | 20 | 0.000 | 0.000 | 0.000 | 0.000 | 0.498 | 0.011 |

- `rare+lof K=20` is the main configuration. K is non-monotone: K=5 is best on this trace (F1 0.956, FPR 0.093), K=50 gives F1 0.925 but lower ranking quality (AUROC 0.905). K=50 runtime was 401.7 s.
- **Random paths do not hurt** (F1 0.945, AUROC 0.903 vs 0.942 for rare paths). Because the label is the attack process itself, nearly every path from it is attack-related; the paper labels a mostly-benign victim program instead. This is a methodological limitation of the simulated-data evaluation, not evidence that path selection is useless.
- RobustCovariance collapses (AUROC 0.498): the 100-d embeddings are not elliptically distributed.
- Noise injection is reported separately in `robustness.md` §2 (25/50/75/90% path replacement; recall 1.000/0.791/0.767/0.535).
