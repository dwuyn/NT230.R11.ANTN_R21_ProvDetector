# R21 — Hunting stealthy malware bằng data provenance

**Báo cáo đồ án Research Track NT230.R11.ANTN**

| Hạng mục | Nội dung |
|---|---|
| Đề tài | R21 — Tái lập ProvDetector trên trace công bố |
| Paper neo | Wang et al., *You Are What You Do: Hunting Stealthy Malware via Data Provenance Analysis*, NDSS 2020, DOI `10.14722/ndss.2020.24167` |
| Dataset chính | PKU-ASAL Simulated-Data (Windows 10, Windows Server 2012) |
| Dataset phụ | Ubuntu Sysdig (nhãn heuristic), ProvNinja sample (cross-check) |
| Repo | `NT230.R11.ANTN_R21_ProvDetector` |
| Ngôn ngữ / runtime | Python 3.12, gensim 4.4.0, scikit-learn 1.5.2, numpy 1.26.4 |

> **Tuyên bố phạm vi.** Đây là **tái lập phương pháp** trên một dataset thay thế,
> **không phải** tái lập con số F1 = 0.974 trên dataset enterprise riêng của
> paper (dataset gốc không public). Mọi so sánh với paper chỉ mang nghĩa đối
> chiếu hành vi phương pháp, không phải so sánh số liệu trực tiếp.

---

## 1. Tóm tắt

Đồ án dựng lại pipeline ProvDetector end-to-end: chuẩn hóa provenance từ ETW /
Sysdig → provenance graph theo process instance → chấm regularity score →
chọn top-K causal path hiếm nhất → nhúng path bằng PV-DM Doc2Vec → phát hiện
novelty bằng LOF → quyết định instance theo ngưỡng `t`. Repo có thêm baseline
rule, whitelist, frequency-only, anomaly-score; ablation K / random path /
detector; temporal split; noise injection; cross-dataset; error analysis;
overhead; case study và kiểm tra leakage.

Kết quả chính trên trace mô phỏng:

- **WS12 → WS12** (K=20, t=3, seed 20261025): ProvDetector balanced F1
  **0.915**, AUROC **0.942**; frequency-only F1 **0.935**, AUROC **0.950**.
- **W10 → W10**: ProvDetector F1 **0.779**, AUROC **0.807**; frequency-only
  F1 **0.854**, AUROC **0.863**.
- Qua **5 seed** WS12: ProvDetector F1 **0.931 ± 0.015** (95% CI
  `[0.912, 0.950]`), frequency-only **0.915 ± 0.021** (95% CI
  `[0.890, 0.941]`). Hai CI chồng lấn (0.912–0.941) → **không thể kết luận
  phương pháp nào hơn** in-dataset.
- Cross-dataset yếu: W10→WS12 AUROC 0.728 nhưng path-level AUROC 0.363;
  WS12→W10 AUROC 0.572, FPR 0.963.

Đây là **kết quả âm tính trung thực**: pipeline chạy đúng, nhưng trên trace
mô phỏng với nhãn **attack process** (thay vì victim program như paper), tần
suất edge là baseline rất mạnh; tín hiệu instance-level còn bị chi phối bởi
kích thước graph (`n_paths` AUROC 0.969). Báo cáo không che các điểm này.

---

## 2. Hạng mục 1 — Hiểu đối tượng mã độc và câu hỏi nghiên cứu

### 2.1. Đối tượng

**Stealthy malware** là mã độc giả mạo hoặc lạm dụng process/tool tin cậy để
ẩn payload và duy trì hiện diện: memory injection, process hollowing,
script-based/fileless (Office macro, PowerShell), LOLBin
(`certutil`, `rundll32`, `mshta`, `wmic`). Khác malware truyền thống, nó không
thả binary riêng và chạy trong process hợp pháp, nên file-based AV / signature
/ application whitelist kém hiệu quả.

### 2.2. Bề mặt quan sát

| Entity | Thuộc tính dùng |
|---|---|
| Process | PID, parent PID, image name, host (command line chỉ giữ cho error analysis) |
| File | path đã abstraction (`*:/users/*/`, `/home/*/`) |
| Socket | remote `ip:port`, bỏ endpoint nội bộ |

| Relation | Nguồn → đích |
|---|---|
| `START` | process → process |
| `READ` / `WRITE` / `EXECUTE` | process → file |
| `CONNECT` | process → socket |

Chỉ process là edge source; `Process/Stop` đóng lifetime, không tạo edge.
Graph không có memory, registry, DNS hay IPC (trace ETW không có event loại
này); command line có trong ETW nhưng chỉ giữ ở metadata instance cho error
analysis, không đưa vào path/embedding. Đây là giới hạn telemetry được phân
tích ở `docs/limitations.md`.

### 2.3. TTP → provenance

| TTP (ATT&CK) | Chuỗi kỳ vọng | FP điển hình |
|---|---|---|
| T1059.001 PowerShell | `winword → cmd → powershell` | admin script, CI |
| T1055 / T1055.012 Process Hollowing | không có edge injection; process tin cậy đổi hành vi | app tự update |
| T1218.005/.010/.011 | `excel → certutil → rundll32 → socket` | installer hợp lệ |
| T1047 WMI | `wmiprvse → cmd/powershell` | SCCM / remote admin |
| T1105 Ingress Tool Transfer | `powershell → socket(external)` | updater, telemetry |
| T1204 User Execution | `winword -read-> doc` rồi spawn chain | macro hợp lệ |
| T1574 Hijack Execution Flow | `process -read-> dll` từ vị trí lạ | plugin hợp lệ |

Ghi chú: `certutil.exe` là software **S0160**, không phải sub-technique
T1218; process hollowing trước đây là T1093 (đã revoke), nay là T1055.012.

### 2.4. Câu hỏi nghiên cứu

- **RQ1:** Top-K path hiếm có tập trung vào vùng ground truth của process bị
  chiếm không?
- **RQ2:** Lineage, tần suất edge và nhiễu benign đóng góp thế nào?
- **RQ3:** FP/FN nào chiếm ưu thế, và loại nào do missing-telemetry?
- **RQ4:** Cross-dataset và overhead ở mức nào?

Chi tiết threat model, concept map và label book: `docs/threat-model.md`,
`docs/label-book.md`.

---

## 3. Hạng mục 2 — Tái lập phương pháp

### 3.1. Map paper → code

| Stage trong paper | Cài đặt trong repo |
|---|---|
| Thu thập / chuẩn hóa provenance | `src/ingest/parse_pku.py`, `parse_sysdig.py`, `normalize.py`, `schema.py` |
| Provenance graph theo process | `src/graph/build.py` (`Trace`, `GraphEdges`) |
| Regularity / rarity database | `src/graph/build.py` (`FrequencyDB`) |
| Top-K causal path | `src/select/paths.py` (`select_paths`) |
| Path → câu | `SelectedPath.tokens`, `src/embed/doc2vec.py` |
| PV-DM Doc2Vec | `src/embed/doc2vec.py` (`PathEncoder`) |
| LOF novelty | `src/detect/lof.py`, `src/detect/detectors.py` |
| Instance aggregation `t` | `src/detect/lof.py` (`aggregate_instances`) |
| Baseline | `src/baseline/simple.py`, `experiments/frequency_baseline.py` |
| Protocol / metric | `experiments/protocol.md`, `src/util/metrics.py` |
| Leakage | `src/util/leakage.py`, `scripts/check_leakage.py` |

### 3.2. Pipeline và các adaptation

1. **Instance** = một khoảng `Process/Start` → `Process/Stop`, ghép bằng
   `UniqueProcessKey`; graph mở rộng xuống con/cháu depth 2 (chain
   `victim → shell → payload`), cap 40.000 edge.
2. **Regularity** (thay cho host-frequency của NoDoze/ProvDetector):
   `R(e) = freq_instances(e) · OUT(src_label) · IN(dst_label)`, làm trơn
   `(count+1)/(N+2)`. Lý do: trace single-host, `H(e)` suy biến = 1. Đây là
   adaptation được ghi rõ, không phải công thức gốc.
3. **Path selection**: path time-respecting từ root, tối đa 5 edge; terminal
   edge (file/socket) chấm trực tiếp và chính xác; process chain dùng beam
   300, cap 50.000 expansion; giữ top K=20 theo `∏R(e)` thấp nhất.
4. **Embedding**: câu `P:exe REL F:path ...`; PV-DM Doc2Vec 100 chiều,
   window 3, 100 epoch, `workers=1`; chỉ train trên path benign train.
5. **Detection**: LOF `novelty=True`, `n_neighbors=20`; threshold path hiệu
   chuẩn trên benign validation theo grid quantile `{0.001 … 0.10}` để
   instance FPR ≤ 5%; instance bị flag nếu có ≥ `t=3` path outlier.
6. **Split**: instance-level 70/15/15 benign; anomaly chỉ test; cross-dataset
   dùng 85% benign nguồn để train/val, benign đích test-only. `make check`
   xác nhận không leakage instance giữa train/val/test.

### 3.3. Baseline

| Baseline | Cài đặt | Vai trò |
|---|---|---|
| Rule heuristic | `rule_predict`: UI-heavy root spawn interpreter | tái lập rule baseline paper |
| Whitelist | edge support < 3% benign, cutoff hiệu chuẩn val | tái lập whitelist paper |
| Frequency-only | mean(-log support) trên toàn graph, threshold val | baseline continuous thay whitelist bị suy biến |
| Anomaly-score | min log-rarity của path hiếm nhất | baseline score thuần |

### 3.4. Kết quả path-level và instance-level

**WS12 → WS12** (seed 20261025, K=20, t=3):

| Method (balanced) | P | R | F1 | FPR |
|---|---:|---:|---:|---:|
| ProvDetector | 0.843 | 1.000 | **0.915** | 0.186 |
| Rule | 0.000 | 0.000 | 0.000 | 0.000 |
| Whitelist | 0.768 | 1.000 | 0.869 | 0.302 |
| Anomaly-score | 0.768 | 1.000 | 0.869 | 0.302 |
| Frequency-only | 0.878 | 1.000 | **0.935** | 0.140 |

Full test (3.930 instance, 43 positive): ProvDetector P 0.063 / R 1.000 /
F1 0.118 / FPR 0.165; frequency-only P 0.054 / R 1.000 / F1 0.102 / FPR 0.194.
Path-level: P 0.075 / R 0.985 / F1 0.140; balanced path F1 0.837, path
AUROC 0.831 / AUPRC 0.094.

**W10 → W10** (seed 20261025, K=20, t=3):

| Method (balanced) | P | R | F1 | FPR |
|---|---:|---:|---:|---:|
| ProvDetector | 0.794 | 0.765 | **0.779** | 0.199 |
| Rule | 0.000 | 0.000 | 0.000 | 0.000 |
| Whitelist | 0.000 | 0.000 | 0.000 | 0.000 |
| Anomaly-score | 0.765 | 0.956 | 0.850 | 0.294 |
| Frequency-only | 0.763 | 0.971 | **0.854** | 0.301 |

Full test (3.374 instance, 136 positive): ProvDetector P 0.177 / R 0.765 /
F1 0.288 / FPR 0.149. Path-level: P 0.166 / R 0.320 / F1 0.219; balanced
path F1 0.456, path AUROC 0.846 / AUPRC 0.148.

### 3.5. Đối chiếu paper — tái lập được / không

| Nội dung | Trạng thái |
|---|---|
| Provenance graph process–file–socket | **Tái lập được** |
| Regularity score theo tần suất | **Tái lập được về ý tưởng**; dùng instance frequency thay host frequency |
| Top-K causal path + time ordering | **Tái lập được**, beam-bounded |
| Doc2Vec PV-DM 100-dim | **Tái lập được** (khác version gensim) |
| LOF novelty detection | **Tái lập được** |
| Baseline rule / whitelist / anomaly-score | **Tái lập được** |
| Path-level P/R/F1 = 0.959 / 0.991 / 0.974 | **Không tái lập** — dataset enterprise không public |
| Graph-level t=3 F1 = 0.978 | **Không tái lập** — cùng lý do |
| Victim-program label | **Không tái lập** — PKU labels attack process |
| 306 host / 3 tháng benign | **Không tái lập** — trace lab single-host |
| Memory/registry telemetry | **Không tái lập** — ngoài schema |

---

## 4. Hạng mục 3 — Dataset và chất lượng dữ liệu

### 4.1. Nguồn và license

- **PKU-ASAL Simulated-Data** (`https://github.com/PKU-ASAL/Simulated-Data`),
  license research-only MIT; chỉ dùng cho học thuật, không thương mại.
- **ProvNinja sample-enterprise-data** (BSD-3-Clause), dùng cross-check
  feature/paragraph, không trộn vào train.
- Không tải/chạy malware; dataset chỉ chứa trace.

### 4.2. Thống kê sau parse

| Trace | Edge giữ | Start event | Malicious start | Instance |
|---|---:|---:|---:|---:|
| WS12 benign | 7.191.156 | 4.991 | 0 | 5.033 |
| WS12 anomaly | 1.083.898 | 3.139 | 43 | 3.180 |
| W10 benign | 6.015.438 | 6.021 | 0 | 6.201 |
| W10 anomaly | 1.876.355 | 2.365 | 136 | 2.472 |
| Ubuntu benign | 8.999.638 | n/a | 0 | 69.300 |
| Ubuntu anomaly | 1.278.792 | n/a | 19 (heuristic) | 9.541 |

### 4.3. Nhãn và split

- Windows: `is_warn` trên `Process/Start`; event thuộc instance mang nhãn
  instance. `anomaly.json` có cả process benign (label 0), nên test stream
  thực tế hơn file all-malicious.
- Ubuntu: không có `proc.pid`; instance = `(cmdline, 60 s bucket)`, nhãn
  heuristic từ annotation UTC+8; chỉ 19 positive → **indicative**, không dùng
  cho kết luận chính.
- Split theo instance, không theo event/path; leakage check pass.
- Duplicate audit: WS12 benign 0.066%, WS12 anomaly 1.025%, W10 benign 0.108%,
  W10 anomaly 0.072%; giữ nguyên duplicate vì repeated read là hành vi thật.

### 4.4. Bias / giới hạn dữ liệu

- Single-host, capture ngắn; host-frequency suy biến.
- W10 merge nhiều session, `MSec` không đơn điệu toàn cục; lifetime theo PID
  có thể lệch nếu PID bị tái sử dụng.
- Nhãn attack process, không phải victim program.
- Class imbalance mạnh: 43/3.180 và 136/2.472 positive.
- Sandbox/simulation → kết quả lạc quan so với malware thật.
- Ubuntu labels heuristic.

---

## 5. Hạng mục 4 — Thực nghiệm, phân tích, phản biện

### 5.1. Seed variance (WS12, K=20, t=3)

`make variance` sinh bảng từ 5 seed:

| Seed | Prov F1 | Prov FPR | Prov full F1 | Prov AUROC | Freq F1 | Freq FPR | Freq AUROC |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.945 | 0.116 | 0.133 | 0.943 | 0.905 | 0.209 | 0.950 |
| 2 | 0.935 | 0.140 | 0.140 | 0.955 | 0.935 | 0.140 | 0.951 |
| 3 | 0.945 | 0.116 | 0.145 | 0.950 | 0.887 | 0.256 | 0.952 |
| 4 | 0.915 | 0.186 | 0.114 | 0.948 | 0.915 | 0.186 | 0.951 |
| 20261025 | 0.915 | 0.186 | 0.118 | 0.942 | 0.935 | 0.140 | 0.950 |
| **Mean ± std** | **0.931 ± 0.015** | 0.149 ± 0.035 | 0.130 ± 0.014 | **0.948 ± 0.005** | **0.915 ± 0.021** | 0.186 ± 0.049 | **0.951 ± 0.001** |
| **95% CI** | [0.912, 0.950] | [0.105, 0.193] | [0.113, 0.147] | [0.941, 0.954] | [0.890, 0.941] | [0.125, 0.247] | [0.949, 0.952] |

CI dùng t-interval với `t(0.975, 4)=2.776`. Hai CI F1 chồng lấn; frequency-only
nhỉnh hơn AUROC nhưng khoảng cách rất nhỏ.

### 5.2. Ablation (WS12, seed 20261025)

| Path mode | Detector | K | F1 | FPR | AUROC | AUPRC |
|---|---|---:|---:|---:|---:|---:|
| rare | LOF | 5 | 0.956 | 0.093 | 0.953 | 0.105 |
| rare | LOF | 20 | 0.915 | 0.186 | 0.942 | 0.101 |
| rare | LOF | 50 | 0.925 | 0.163 | 0.905 | 0.073 |
| random | LOF | 20 | 0.945 | 0.116 | 0.903 | 0.067 |
| rare | OCSVM | 20 | 0.876 | 0.163 | 0.928 | 0.118 |
| rare | IsolationForest | 20 | 0.915 | 0.186 | 0.942 | 0.094 |
| rare | RobustCovariance | 20 | 0.000 | 0.000 | 0.498 | 0.011 |

Diễn giải:

- **K không đơn điệu**: K=5 tốt nhất trên trace này; K=50 tăng F1 so với K=20
  nhưng giảm AUROC. Không có bằng chứng K=20 là tối ưu cho mọi trace.
- **Random path không giảm F1** (0.945 vs 0.915) vì nhãn là chính attack
  process; gần như mọi path từ process đó đều liên quan tấn công. Ablation này
  **không kiểm định công bằng** claim “path selection quan trọng” của paper —
  paper label victim program, phần lớn graph là benign.
- RobustCovariance sụp (AUROC 0.498) vì embedding 100-d không phân bố ellipsoid.

### 5.3. Robustness

**Temporal split WS12:** ProvDetector F1 0.905 / AUROC 0.942 so với random
0.915 / 0.942; frequency 0.935. Chênh lệch nằm trong seed spread, không có
drift đo được ở granularity này.

**W10 temporal:** raw JSONL order không monotone, nhưng sorted per-instance
`start` cho timeline liên tục ~28.6 h và split ordered (train max < val min <
test min). Kết quả: ProvDetector F1 0.652 / AUROC 0.750 / recall 0.544 (random:
0.779 / 0.807 / 0.765); frequency-only F1 0.866 / AUROC 0.865 (random: 0.854 /
0.863). Temporal split làm embedding detector giảm rõ, frequency-only ổn định —
phù hợp với drift của embedding theo workload.

**Noise injection (path replacement):**

| Noise | Prov F1 | Prov P | Prov R | Prov FPR | Prov AUROC |
|---:|---:|---:|---:|---:|---:|
| 25% | 0.915 | 0.843 | 1.000 | 0.186 | 0.907 |
| 50% | 0.800 | 0.810 | 0.791 | 0.186 | 0.890 |
| 75% | 0.786 | 0.805 | 0.767 | 0.186 | 0.869 |
| 90% | 0.622 | 0.742 | 0.535 | 0.186 | 0.844 |

Noise chỉ tác động embedding detector; frequency baseline đọc graph gốc nên
không đổi. FPR giữ nguyên vì benign instance không bị chạm.

### 5.4. Cross-dataset

| Train → Test | Prov F1 (balanced) | Prov AUROC | Freq F1 | Freq AUROC | Prov FPR full |
|---|---:|---:|---:|---:|---:|
| WS12 → WS12 | 0.915 | 0.942 | 0.935 | 0.950 | 0.165 |
| W10 → W10 | 0.779 | 0.807 | 0.854 | 0.863 | 0.149 |
| W10 → WS12 | 0.603 | 0.728 | 0.564 | 0.209 | 0.062 |
| WS12 → W10 | 0.675 | 0.572 | 0.667 | 0.488 | 0.963 |

Path-level cross-dataset còn yếu hơn: W10→WS12 AUROC **0.363**, WS12→W10
AUROC **0.427**. Nguyên nhân: vocabulary path, scale regularity và workload
khác giữa hai phiên bản Windows; threshold hiệu chuẩn trên nguồn không chuyển
sang đích. Không thể claim cross-dataset deployment. Riêng W10-source, threshold
LOF có giá trị lớn (`-1.14e7`) do đuôi score của một vài benign val path;
quantile calibration vẫn giữ instance FPR 3.6%, nên không đổi kết luận.

### 5.5. Error analysis

| Run | Positive | Prov FN | FP benign trace | FP full test | Chain recall |
|---|---:|---:|---:|---:|---:|
| WS12→WS12 | 43 | 0 | 27/754 | 642/3,887 | 5/5 = 1.000 |
| W10→W10 | 136 | 32 | 26/926 | 483/3,238 | 37/46 = 0.804 |

**FP taxonomy:** rare-but-benign của process hợp lệ — WS12: `taskhost`,
`taskeng`, `NGenTask`/`ngen`, `wmiprvse`, `svchost`, `googleupdate`, `DllHost`;
W10: `svchost`, `RuntimeBroker`, `pgAdmin4`, `taskhostw`,
`backgroundTaskHost`, `DllHost`, `CompatTelRunner`. Không có FP “file lạ” đơn
thuần.

**FN taxonomy:** short trace (quá ít path, không đủ t=3), mimicry (python /
cscript trùng profile benign), missing-telemetry/dual-use (`rundll32` DLL
load không có memory/registry edge), under-threshold (1–2 outlier path).
W10 FN tập trung ở `powershell`, `netsh`, `python`/`py`, `cscript`,
`rundll32`. Không có FP/FN nào rơi ngoài 4 nhóm label book.

### 5.6. Victim-level evaluation (post-hoc + end-to-end depth 5)

Paper đánh giá **victim program**, còn PKU label **attack process**. Để có ước
lượng đầu tiên mà không rerun pipeline, `experiments/victim_eval.py` relabel
post-hoc: mỗi malicious instance leo parent chain tới **instance benign đầu
tiên** (first non-attack ancestor); negative là benign test + anomaly instance
label 0 không có malicious descendant và không bị tainted.

**Audit nhãn:** PKU-ASAL **không có ground-truth victim program**; chỉ có
`is_warn` trên attack process. Annotation (`occurTime`, `hostIp`, `pCommand`,
`pFilePath`) và `attack_analysis.xls` cũng không có cột victim. Vì vậy đây là
**proxy**, không phải victim-unit tái lập paper; xem
`docs/victim-label-audit.md`.

| Dataset | Victims | Method | P | R | F1 | FPR |
|---|---:|---|---:|---:|---:|---:|
| WS12 | 4 | ProvDetector (balanced) | 0.800 | 1.000 | 0.889 | 0.250 |
| WS12 | 4 | Anomaly-score (balanced) | 0.800 | 1.000 | 0.889 | 0.250 |
| W10 | 56 | ProvDetector (full) | 0.123 | 0.411 | 0.189 | 0.061 |
| W10 | 56 | ProvDetector (balanced) | 0.852 | 0.411 | 0.554 | 0.071 |
| W10 | 56 | Anomaly-score (full) | 0.108 | 1.000 | 0.195 | 0.171 |
| W10 | 56 | Frequency-only (full) | 0.097 | 0.946 | 0.176 | 0.184 |

Diễn giải: victim-level khó hơn attack-process rõ rệt. W10 ProvDetector chỉ
recall 0.411; frequency-only/anomaly-score bắt gần hết victim nhưng FPR cao.
WS12 chỉ có 4 benign ancestor nên metric không ổn định. Bảng trên là **post-hoc
approximation**; phần end-to-end depth 5 bên dưới retrain path selection và
embedding cho victim unit.

Định nghĩa victim ảnh hưởng rất mạnh (W10, balanced ProvDetector):

| Victim mode | Victims | Recall | F1 |
|---|---:|---:|---:|
| first-benign (first non-attack ancestor) | 56 | 0.411 | 0.554 |
| immediate-parent | 77 | 0.519 | 0.650 |
| chain-root | 46 | 0.652 | 0.759 |

WS12 có 4 / 17 / 5 victim tương ứng; metric dao động mạnh và không nên dùng để
kết luận. Vì vậy báo cáo **không chọn một định nghĩa victim duy nhất**; cần
paper-aligned labeling (victim program thật) trước khi so sánh với paper.

**End-to-end victim-mode, W10, graph depth 2 vs 5 (3 seed: 20261025, 1, 2)**:
56 victim, clean negatives 1.490–1.787 tùy depth. Kết quả:

| Method | Depth | Full F1 | Balanced F1 | Recall |
|---|---:|---:|---:|---:|
| ProvDetector | 2 | 0.198 ± 0.010 | 0.638 ± 0.149 | 0.500 |
| ProvDetector | 5 | 0.197 ± 0.026 | 0.522 ± 0.032 | 0.369 |
| Anomaly-score | 2 | 0.282 ± 0.160 | 0.927 ± 0.051 | 1.000 |
| Anomaly-score | 5 | 0.400 ± 0.074 | 0.980 ± 0.027 | 1.000 |

Tăng depth **không cải thiện** ProvDetector (full F1 0.198 → 0.197; balanced
0.638 → 0.522, nhưng CI depth 2 rất rộng). Anomaly-score hưởng lợi rõ (full
F1 0.282 → 0.400; balanced 0.927 → 0.980). Nút thắt nằm ở embedding/LOF,
không phải độ sâu graph. Bảng single-seed và `t` sweep:
`experiments/results/victim-mode-W10-d5.md`; variance:
`experiments/results/victim-mode-seed-variance.md`.

### 5.7. Tín hiệu và nhiễu

`signal-noise.md` cho thấy:

| Feature | Malicious median | Benign median | AUROC |
|---|---:|---:|---:|
| `n_paths` | 19.000 | 3.000 | 0.969 |
| `min_log` | −24.497 | −9.000 | 0.987 |
| `mean_log` | −21.463 | −9.000 | 0.970 |
| `file_edges` | 18.000 | 3.000 | 0.969 |

`n_paths` là **coverage artifact** (graph malicious lớn hơn), không phải
feature deployable. Tín hiệu thật là tổ hợp rare START chain + rare file/socket
sink; benign graph vẫn giữ common-edge core, nên frequency-only cũng mạnh.

### 5.8. Overhead

| Train → Test | Runtime (s) | Train path | Test benign path | Anomaly path |
|---|---:|---:|---:|---:|
| WS12 → WS12 | 150.8 | 13.516 | 2.806 | 17.132 |
| W10 → W10 | 507.9 | 58.434 | 12.668 | 34.456 |
| W10 → WS12 | 684.0 | 58.434 | 99.185 | 58.731 |
| WS12 → W10 | 445.9 | 13.516 | 99.951 | 40.165 |

Ingest 4 trace Windows: 218 s tổng. Code hiện ghi thêm `timings_seconds` cho
từng phase (load trace, frequency DB, path selection, doc2vec train, detector
fit, inference, baselines/metrics) để tránh phải suy từ runtime tổng.

Per-stage (seed 20261025, cold cache):

| Stage | WS12→WS12 (s) | W10→W10 (s) |
|---|---:|---:|
| Load traces | 7.5 | 9.0 |
| Frequency DB build | 5.3 | 3.5 |
| Path selection | 4.0 | 27.9 |
| Doc2Vec training | 37.1 | 145.1 |
| Detector fit + train inference | 35.7 | 149.9 |
| Validation/test/anomaly inference + calibration | 59.6 | 167.9 |
| Baselines + metrics | 1.7 | 4.5 |
| **Total wall time** | **150.8** | **507.9** |

Chi phí chính là Doc2Vec inference (100 epoch/path) và LOF scoring; path
selection rẻ vì terminal edge được chấm trực tiếp. W10 nặng hơn vì có 58k
train path và 46k test path.

### 5.9. Threats to validity

- **Construct:** graph không có memory/registry, không dùng command-line; graph depth 2 và
  edge cap 40k là lựa chọn kỹ thuật.
- **Internal:** threshold và K hiệu chuẩn trên benign validation cùng dataset;
  W10 MSec không đơn điệu; path selection beam-bounded.
- **External:** hai phiên bản Windows, single-host, không có drift dài hạn;
  Ubuntu chỉ indicative.
- **Conclusion:** label attack process làm bài toán dễ hơn paper; kết quả
  không chuyển trực tiếp sang victim-level detection.

---

## 6. Hạng mục 5 — Tái lập, đạo đức, trình bày

### 6.1. Tái lập

```bash
make setup          # uv venv 3.12 + pinned requirements
make env            # ENV OK
make test           # 18 passed
make ingest         # Windows ETW -> data/clean/*.parquet
make ws12           # WS12 -> WS12
make w10            # W10 -> W10
make temporal-w10   # W10 temporal split
make cross          # W10 -> WS12 và WS12 -> W10
make check          # leakage check trên cache
make variance       # 5-seed mean/std/95% CI

# Hoặc container (data mount khi chạy experiment)
docker build -t r21-provdetector .
docker run --rm r21-provdetector

# Local là mặc định; Kaggle runner chỉ optional khi cần offload
# xem kaggle/README.md; push kaggle/r21_provdetector.ipynb với GPU T4 x2
```

Kết quả: `experiments/results/*.json`, `*_predictions.csv`;
bảng tổng hợp: `experiments/results/main-table.md`.
Môi trường pin: `requirements.txt`, `environment.lock`; seed in
`scripts/seed.sh`, `config.yaml`. Các số liệu chính trong báo cáo được sinh lại
bằng code hiện tại; Doc2Vec chạy `workers=1` và seed cố định, nên **instance-level
metric tái lập** (clean-room Docker: balanced F1 0.915). Path-level counts có thể
lệch nhỏ giữa Python patch versions; xem `docs/independent-verification.md`.

### 6.2. An toàn và đạo đức

- Chỉ ingest trace công bố; **không tải/chạy mẫu malware**, không C2, không
  payload.
- Không có dữ liệu cá nhân; path user/home được wildcard.
- License: PKU-ASAL research-only MIT; ProvNinja BSD-3-Clause.
- Không có artifact nguy hiểm trên repo.

### 6.3. Cross-reference rubric → artifact

| Hạng mục | Artifact |
|---|---|
| 1. Đối tượng & RQ | `docs/threat-model.md`, `docs/label-book.md`, `docs/victim-label-audit.md`, §2 |
| 2. Tái lập phương pháp | `src/`, `experiments/protocol.md`, `experiments/results/main-table.md`, §3 |
| 3. Dataset | `docs/data-card.md`, `docs/victim-label-audit.md`, `data/manifest.csv`, `experiments/results/duplicate-check.json`, §4 |
| 4. Thực nghiệm & phân tích | `experiments/results/` (main, ablation, robustness, seed-variance, confusion, error-analysis, victim-level), `docs/limitations.md`, §5 |
| 5. Tái lập / đạo đức / trình bày | `README.md`, `environment.lock`, `Dockerfile`, `docs/checksums.md`, `docs/vm-notes.md`, `docs/independent-verification.md`, `slides/slides.md`, §6 |

### 6.4. Venue note

Đề bài ghi “NDSS 2025”, nhưng paper thực tế là **NDSS 2020** (DOI
`10.14722/ndss.2020.24167`; trang 1 PDF và danh sách accepted papers xác
nhận). Báo cáo dùng đúng venue 2020; ghi chú sai lệch trong
`docs/venue-note.md`.

---

## 7. Kết luận và hướng phát triển

### 7.1. Kết luận

- Pipeline ProvDetector đã được tái lập **end-to-end**, có protocol, leakage
  check, baseline, ablation, cross-dataset, error analysis và overhead.
- Trên trace mô phỏng, **frequency-only ngang hoặc nhỉnh hơn** ProvDetector
  in-dataset; CI 5 seed chồng lấn. Đây là kết quả âm tính có phân tích, không
  phải lỗi triển khai.
- Nguyên nhân chính: nhãn attack process (không phải victim program), graph
  malicious lớn hơn (coverage artifact), và regularity/embedding chưa tách
  được tín hiệu ngoài rarity.
- Repo đủ artifact để người khác chạy lại và kiểm tra từng con số; báo cáo
  không claim F1=0.974 hay SOTA.

### 7.2. Hướng phát triển

1. **Victim-level evaluation**: đã có post-hoc (`victim_eval.py`) và end-to-end
   depth 2/5 (`victim_mode.py`, 3 seed). Kết quả cho thấy graph depth không
   giúp LOF, nhưng giúp path-rarity baseline. Bước tiếp theo cần **ground-truth
   victim program**: hỏi tác giả PKU-ASAL hoặc tự thu lab trace có nhãn victim
   (dataset public hiện không có; xem `docs/victim-label-audit.md`).
2. **Program-level profile** thay vì instance-level để giảm FP updater/daemon.
3. Thêm registry/memory telemetry cho DLL sideload / injection.
4. CI nhiều seed hơn và temporal W10 (khi xử lý được MSec không đơn điệu).
5. Container hóa (Dockerfile) và tự động hóa report/slide.

---

## Phụ lục A — Lệnh tái lập nhanh

```bash
# 1. Môi trường
make setup && make env && make test

# 2. Dữ liệu (cần archive trong data/raw)
make ingest
make ubuntu   # tùy chọn

# 3. Thí nghiệm chính
make ws12
make w10
make cross

# 4. Kiểm tra và tổng hợp
make check
make variance
.venv/bin/python experiments/format_results.py \
  experiments/results/WS12_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_W10_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/W10_WS12_k20_L5_rare_lof_random_noise0_seed20261025.json \
  experiments/results/WS12_W10_k20_L5_rare_lof_random_noise0_seed20261025.json
```

## Phụ lục B — Checklist trung thực học thuật

- [x] Không claim tái lập F1=0.974.
- [x] Ghi rõ dataset thay thế và adaptation regularity.
- [x] Ghi rõ label granularity (attack process vs victim).
- [x] Báo full test + balanced + FPR + AUROC/AUPRC, không dùng accuracy.
- [x] Báo kết quả âm tính và ablation không ủng hộ path selection.
- [x] Không chạy malware; không có artifact nguy hiểm.
- [x] Venue đúng NDSS 2020, ghi chú sai lệch đề bài.
