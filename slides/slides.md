---
marp: true
theme: r21
paginate: true
size: 16:9
---

<!-- _class: title -->
<!-- _paginate: false -->

# Hunting stealthy malware bằng data provenance

**R21 — Tái lập phương pháp ProvDetector trên trace công bố**

NT230.R11.ANTN · Research Track · Cơ chế hoạt động của mã độc

Paper neo: Wang et al., *You Are What You Do*, NDSS 2020

---

## Bài toán: mã độc “ẩn mình” trong process hợp pháp

<div class="cols">
<div>

- Fileless, script, LOLBin, memory injection
- Không thả binary riêng → **AV / signature / whitelist** kém hiệu quả
- Từng hành vi đơn lẻ trông lành tính; **chuỗi nhân quả** mới bất thường

**Ý tưởng ProvDetector:** mỗi process là một đồ thị provenance; chọn các *đường đi hiếm nhất*, nhúng vector, so với hành vi benign.

</div>
<div>

```text
cmd.exe                    (instance 1388)
 └─ agent.exe              (instance 1250, is_warn)
     ├─ CONNECT  124.223.85.207:443
     ├─ cmd.exe  × nhiều lần
     └─ powershell.exe
         ├─ START netsh.exe
         └─ START reg.exe
```

<span class="small muted">Chuỗi thật trong trace WS12; agent.exe là process mang nhãn malicious</span>

</div>
</div>

---

## Phạm vi trung thực và câu hỏi nghiên cứu

<div class="cols">
<div>

**Phạm vi**
- Tái lập **phương pháp** trên PKU-ASAL Simulated-Data (Windows 10, Server 2012)
- Cross-check: ProvNinja, Ubuntu Sysdig
- **Không** tái lập F1 = 0.974 của paper (dataset enterprise không public)

</div>
<div>

**Câu hỏi nghiên cứu**
- **RQ1** Top-K path hiếm có trúng ground truth?
- **RQ2** Lineage / tần suất / nhiễu đóng góp gì?
- **RQ3** FP / FN nào chiếm ưu thế?
- **RQ4** Cross-dataset và overhead ra sao?

</div>
</div>

> Kết quả âm tính được báo cáo trung thực, không che.

---

## Threat model và bề mặt quan sát

<div class="cols">
<div>

**Quan sát được**
- Process: `START`
- File: `READ` · `WRITE` · `EXECUTE`
- Network: `CONNECT`

**Không có trong graph**
- Memory, registry: không có trong telemetry
- Command-line: có trong ETW nhưng chỉ giữ ở metadata cho error analysis
- ⇒ injection thuần gần như **vô hình**

</div>
<div>

**Nhãn và giả định stealth**
- Nhãn Windows: `is_warn` trên `Process/Start` = **attack process**
- Kẻ tấn công dùng công cụ hệ thống (`cmd`, `powershell`, `certutil`…)
- Benign có lớp *rare-but-benign* (NGenTask, svchost) → nguồn FP chính

</div>
</div>

---

<!-- _class: dense -->

## Đối tượng mã độc: TTP → provenance và định nghĩa nhãn

| TTP (ATT&CK) | Chuỗi provenance kỳ vọng | FP điển hình |
|---|---|---|
| T1059.001 PowerShell | `winword → cmd → powershell` | admin script, CI |
| T1218 System Binary Proxy | `excel → certutil → rundll32 → socket` | installer |
| T1047 WMI | `wmiprvse → cmd/powershell` | SCCM, remote admin |
| T1105 Ingress Tool Transfer | `powershell → socket(external)` | updater, telemetry |
| T1055.012 Process Hollowing | **không có cạnh** injection | app tự update |

**Bốn lớp nhãn** (đơn vị = instance; hai lớp cuối chỉ để phân tích, không train / tính metric)

<div class="cols small">
<div>

- `benign`: `is_warn ≠ True` → train / negative
- `stealthy-malicious`: `Process/Start.is_warn = True` → positive

</div>
<div>

- `rare-but-benign`: benign nhưng có path hiếm → nguồn **FP**
- `missing-telemetry`: tấn công không sinh cạnh → nguồn **FN**

</div>
</div>

---

## Dataset

<div class="cols">
<div>

| Trace | Instance | Edge | Malicious |
|---|---:|---:|---:|
| WS12 benign | 5.033 | 7.19M | 0 |
| WS12 anomaly | 3.180 | 1.08M | 43 |
| W10 benign | 6.201 | 6.02M | 0 |
| W10 anomaly | 2.472 | 1.88M | 136 |
| Ubuntu | 78.841 | 10.3M | 19 (heuristic) |

</div>
<div>

- **Instance** = một `Process/Start … Process/Stop`
- Manifest + SHA-256, kiểm tra trùng lặp, data card
- License: PKU-ASAL (research-only MIT), ProvNinja (BSD-3)
- Ubuntu: nhãn heuristic → chỉ **tham khảo**

</div>
</div>

---

<!-- _class: dense -->

## Chất lượng dữ liệu, bias và leakage

<div class="cols">
<div>

**Duplicate audit** (dòng trùng sau chuẩn hóa)

| Bảng event | Trùng | Tỉ lệ |
|---|---:|---:|
| WS12 benign | 4.737 | 0.066% |
| WS12 anomaly | 11.105 | 1.025% |
| W10 benign | 6.525 | 0.108% |
| W10 anomaly | 1.347 | 0.072% |

<span class="small muted">Giữ lại vì đọc lặp là hành vi thật; tỉ lệ quá thấp để giải thích kết quả.</span>

</div>
<div>

- **Mất cân bằng:** positive chỉ 1,4% (WS12) và 5,5% (W10) → báo cáo cả balanced lẫn full
- **Single-host, capture ngắn:** host frequency suy biến
- **W10 gộp nhiều session:** đã sort `start`, verify ranh giới temporal split
- **Mô phỏng:** lạc quan hơn malware thật; **Ubuntu** nhãn heuristic (19 positive)
- **Leakage:** split theo instance, không theo event / path

</div>
</div>

---

## Pipeline

<div class="flow">
<div class="st"><b>Ingest</b>ETW JSONL → Parquet, chuẩn hóa path</div><div class="ar">›</div>
<div class="st"><b>Graph</b>G(p) depth 2, cap 40k</div><div class="ar">›</div>
<div class="st"><b>Select</b>R(e), top-K = 20 rare paths</div><div class="ar">›</div>
<div class="st"><b>Embed</b>PV-DM Doc2Vec 100-d</div><div class="ar">›</div>
<div class="st"><b>Detect</b>LOF, ≥ t = 3 path outlier</div>
</div>

- **Baseline:** rule heuristic · whitelist · frequency-only · anomaly-score · OCSVM / IForest / RobustCov
- **Invariants:** chỉ process là nguồn cạnh; `START` thuộc process cha; `workers=1` + re-seed khi infer (deterministic)

---

<!-- _class: dense -->

## Chọn path hiếm, biểu diễn và protocol

<div class="cols">
<div>

**Regularity (adaptation cho single-host)**

`R(e) = freq_instances(e) · OUT(src) · IN(dst)`

- Gốc dùng host frequency; ở đây `H(e)` suy biến = 1 → ghi rõ là adaptation
- Path time-respecting, ≤ 5 cạnh, beam 300; cạnh terminal chấm trực tiếp

</div>
<div>

**Path → “câu” → vector → LOF**

```text
P:agent START P:powershell START P:netsh EXECUTE
F:c:/windows/system32/netsh.exe
```

- Doc2Vec PV-DM 100-d, chỉ train trên benign; LOF `novelty=True`, k = 20
- Instance bị gắn cờ khi ≥ **t = 3** path outlier (quét t = 1…5)

</div>
</div>

<div class="cols3">
<div class="card"><b>70/15/15</b><small>split benign theo <i>instance</i>; anomaly chỉ test</small></div>
<div class="card"><b>FPR ≤ 5%</b><small>ngưỡng LOF hiệu chuẩn trên benign validation</small></div>
<div class="card"><b>0</b><small>path signature trùng giữa train/val (<code>make check</code>)</small></div>
</div>

---

<!-- _class: dense -->

## Đối chiếu với paper: tái lập được và không tái lập

<div class="cols">
<div>

**Tái lập được (phương pháp)**

- ✅ Provenance graph process–file–socket
- ✅ Regularity theo tần suất *(instance thay cho host)*
- ✅ Top-K causal path có thứ tự thời gian *(beam-bounded)*
- ✅ Doc2Vec PV-DM 100-d *(khác version gensim)*
- ✅ LOF novelty detection
- ✅ Baseline rule / whitelist / anomaly-score

</div>
<div>

**Không tái lập (và lý do)**

- ❌ Path-level F1 **0.974**, graph-level F1 **0.978**: dataset enterprise không public
- ❌ Nhãn **victim program**: PKU-ASAL chỉ gán nhãn attack process
- ❌ 306 host / 3 tháng benign: trace lab single-host
- ❌ Telemetry memory / registry: ngoài schema

</div>
</div>

> Đây là **tái lập phương pháp** trên dataset thay thế; mọi con số phía sau **không so sánh trực tiếp** với paper.

---

## Case study: attack vs benign trên cùng trace WS12

<div class="cols">
<div>

![w:600 center](../experiments/figs/WS12-attack.png)

<span class="small muted">Malicious (instance 1250, `agent`): sinh nhiều `cmd` / `powershell`, nạp hàng chục DLL, kết nối ra ngoài</span>

</div>
<div>

![w:600 center](../experiments/figs/WS12-benign.png)

<span class="small muted">Benign (instance 0, `postgres`): một process, chỉ tương tác với file, không có process con hay socket</span>

</div>
</div>

---

## Kết quả chính (seed 20261025, K = 20, t = 3)

![w:1000 center](img/main.png)

<span class="small muted">Balanced F1. Trên toàn bộ test, F1 thấp hơn nhiều do mất cân bằng lớp (43/3.930 ở WS12; 136/3.374 ở W10).</span>

---

## 5 seed: ProvDetector không vượt frequency-only

![w:1000 center](img/seed.png)

- Hai khoảng tin cậy **chồng lấn** → không kết luận được phương pháp nào hơn in-dataset
- Embedding chỉ có lợi rõ ở chiều **W10 → WS12** (AUROC 0.728 vs 0.209)

---

## Ablation (WS12, seed 20261025)

<div class="cols">
<div>

| Cấu hình | F1 | AUROC |
|---|---:|---:|
| rare LOF **K = 5** | 0.956 | 0.953 |
| rare LOF K = 20 | 0.915 | 0.942 |
| rare LOF K = 50 | 0.925 | 0.905 |
| **random** LOF K = 20 | 0.945 | 0.903 |
| OCSVM | 0.876 | 0.928 |
| IsolationForest | 0.915 | 0.942 |
| RobustCov | 0.000 | 0.498 |

</div>
<div>

- K không đơn điệu; K = 5 vừa rẻ vừa tốt nhất
- **Random path không giảm F1** vì gần như mọi path từ attack process đều liên quan → nhãn quá “dễ”
- RobustCov thất bại (AUROC 0.498 ≈ ngẫu nhiên)

</div>
</div>

---

## Robustness và cross-dataset

<div class="cols">
<div>

![w:600 center](img/noise.png)

</div>
<div>

- **Nhiễu 50%** → recall 1.00 → 0.79; **90%** → 0.54
- **Temporal W10:** Prov F1 0.779 → **0.652**; frequency giữ 0.866 → drift của embedding
- **Cross-dataset yếu:** WS12 → W10 AUROC 0.572, FPR **0.963**

<span class="small muted">Không thể claim khả năng triển khai thực tế.</span>

</div>
</div>

---

## Error analysis

<div class="cols">
<div>

**False positive — rare-but-benign**
- WS12: `taskhost`, `taskeng`, `NGenTask`, `wmiprvse`
- W10: `svchost`, `RuntimeBroker`, `pgAdmin4`, `taskhostw`
- Process hợp lệ nhưng path hiếm trong benign train

</div>
<div>

**False negative**
- Trace ngắn, mimicry, missing telemetry (`rundll32`)
- Dưới ngưỡng t = 3

<div class="cols" style="margin-top:14px">
<div class="card"><b>5/5</b><small>chain recall WS12</small></div>
<div class="card warn"><b>37/46</b><small>chain recall W10 (0.804)</small></div>
</div>

</div>
</div>

---

## Vì sao kết quả “âm tính”?

<div class="cols3">
<div class="card warn"><b>0.969</b><small>AUROC chỉ riêng <code>n_paths</code> — đồ thị malicious lớn hơn (coverage artifact)</small></div>
<div class="card warn"><b>0.987</b><small>AUROC của <code>min_log</code> — frequency đã bắt đủ tín hiệu rarity</small></div>
<div class="card bad"><b>0.411</b><small>recall mức victim (W10, 56 victim) — chỉ là proxy</small></div>
</div>

- Nhãn là **attack process**; paper gán nhãn **victim program** (phần lớn graph là benign) → bài toán khác, khó hơn
- PKU-ASAL không có ground-truth victim; balanced F1 dao động **0.554 – 0.759** tùy định nghĩa victim
- Depth 2 → 5 không cải thiện: full F1 0.198 → 0.197

---

<!-- _class: dense -->

## Threats to validity và giới hạn

<div class="cols">
<div>

**Threats to validity**

- **Construct:** graph không có memory / registry, không dùng command-line; depth 2 và cap 40k là lựa chọn kỹ thuật
- **Internal:** ngưỡng và K hiệu chuẩn trên cùng dataset; path selection beam-bounded
- **External:** 2 bản Windows, single-host, mô phỏng; Ubuntu chỉ tham khảo
- **Conclusion:** nhãn attack process làm bài toán dễ hơn paper → không suy ra được victim-level

</div>
<div>

**Giới hạn theo yêu cầu đề R21**

- **Telemetry:** injection thuần không để lại cạnh → vô hình
- **Privacy:** provenance ghi đường dẫn file, tên user, endpoint mạng; parser đã wildcard `*:/users/*/`, triển khai thật cần chính sách ẩn danh / lưu trữ
- **Workload drift:** temporal W10 F1 0.779 → 0.652; WS12 → W10 FPR 0.963
- **Giả định stealth:** log toàn vẹn, kẻ tấn công lạm dụng LOLBin; **không đánh giá mimicry** chủ động
- **Đạo đức:** chỉ trace công bố, không chạy malware / C2

</div>
</div>

---

<!-- _class: dark -->

## Kết luận

- Pipeline **end-to-end** hoàn chỉnh: ingest → graph → path → embed → LOF, kèm protocol, leakage control, baseline, ablation, cross-dataset, error analysis, overhead (end-to-end WS12 151 s, W10 508 s)
- Trên trace mô phỏng: frequency-only **ngang hoặc nhỉnh hơn** ProvDetector in-dataset (CI chồng lấn); **không** claim F1 = 0.974
- **Tái lập:** `make setup · test · ws12 · variance`, Dockerfile, env lock; clean-room verify balanced F1 **0.915** khớp
- **Hướng tiếp theo:** đánh giá mức victim với nhãn đúng, profile theo program, thu trace Sysmon có kiểm soát

`github.com/dwuyn/NT230.R11.ANTN_R21_ProvDetector` · chi tiết: `docs/report.md`
