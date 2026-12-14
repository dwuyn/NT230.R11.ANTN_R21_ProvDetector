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

Paper neo: Wang et al., *You Are What You Do*, NDSS 2020 <span class="small">(đề ghi NDSS 2025, xem phụ lục A2)</span>

<!--
Xin chào thầy cô và các bạn. Nhóm em trình bày đề tài R21: Hunting stealthy malware bằng data provenance.

Bài báo neo là "You Are What You Do" của Wang và cộng sự, phương pháp tên là ProvDetector. File đề ghi NDSS 2025, nhưng bài báo thực tế đăng ở NDSS 2020, DOI 10.14722/ndss.2020.24167; bằng chứng em để ở phụ lục A2.

Mục tiêu của nhóm là tái lập PHƯƠNG PHÁP trên trace công bố, không phải tái lập con số của paper.
-->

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

<!--
Stealthy malware không thả binary riêng mà chạy bên trong process hợp pháp: macro, PowerShell, các công cụ có sẵn của Windows như certutil, rundll32 (gọi là LOLBin), hoặc inject vào bộ nhớ. Vì không có file lạ nên antivirus dựa trên chữ ký và whitelist gần như không thấy.

Từng hành vi đơn lẻ trông bình thường; cái bất thường là CHUỖI nhân quả. Ví dụ bên phải là chuỗi thật trong trace WS12: cmd khởi chạy agent.exe, là process mang nhãn malicious; agent kết nối ra địa chỉ 124.223.85.207 cổng 443, sinh nhiều cmd và powershell, và powershell gọi tiếp netsh, reg.

ProvDetector khai thác đúng điều này: dựng đồ thị provenance cho mỗi process, chọn các đường đi hiếm nhất, nhúng thành vector rồi so với hành vi benign.
-->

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

<!--
Về phạm vi: dữ liệu gốc của paper là dữ liệu doanh nghiệp riêng, không công bố. Vì vậy nhóm tái lập phương pháp trên PKU-ASAL Simulated-Data, gồm Windows 10 và Windows Server 2012, và cross-check thêm trên ProvNinja và Ubuntu Sysdig. Nhóm không claim lại con số F1 0.974.

Bốn câu hỏi nghiên cứu:
- RQ1: top-K path hiếm có trúng vùng tấn công không;
- RQ2: lineage, tần suất và nhiễu đóng góp gì;
- RQ3: lỗi FP, FN nào chiếm ưu thế;
- RQ4: khả năng chuyển sang dataset khác và chi phí chạy.

Nhóm cũng cam kết báo cáo cả kết quả âm tính.
-->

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

<!--
Bề mặt quan sát gồm ba loại thực thể là process, file, socket, với năm quan hệ: START, READ, WRITE, EXECUTE, CONNECT.

Trace ETW của PKU-ASAL không có event memory hay registry; nhóm đã đếm trên cả 6 file gốc và ra 0. Vì vậy injection thuần gần như vô hình với pipeline. Command-line thì có trong ETW, nhưng pipeline chỉ giữ ở metadata để phân tích lỗi, không đưa vào đồ thị.

Về nhãn: is_warn được gắn trên sự kiện Process/Start, tức nhãn là chính attack process. Giả định stealth là kẻ tấn công dùng công cụ hệ thống. Ngoài ra có một lớp benign hiếm nhưng hợp lệ như NGenTask, svchost; đây sẽ là nguồn FP chính.
-->

---

## Concept map: provenance thấy gì, mù chỗ nào

![w:1180 center](img/concept-map.svg)

<!--
Concept map tóm tắt mối quan hệ giữa đối tượng mã độc và phương pháp.

Bên trái là stealthy malware với các kỹ thuật: injection, script hoặc fileless, LOLBin, và lý do nó né được antivirus hay whitelist.

Nhưng dù né được file AV, mã độc vẫn phải gọi vào OS kernel, nên để lại dấu vết trên ETW; từ đó dựng được provenance graph. Process bị chiếm có graph phần lớn vẫn benign, chỉ vài path hiếm bị lệch; ProvDetector bắt những path đó và cảnh báo.

Phía dưới là điểm mù: memory, registry, DNS không có trong trace, command-line không được dùng. Điểm mù này dẫn tới giới hạn và FP từ admin script, updater, macro hợp lệ.
-->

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

<!--
Bảng này nối kỹ thuật ATT&CK với chuỗi provenance kỳ vọng. Ví dụ:
- T1059.001 PowerShell sinh chuỗi winword → cmd → powershell;
- T1218 dùng certutil, rundll32 rồi kết nối mạng;
- T1105 là powershell kết nối ra ngoài để tải công cụ.

Cột cuối là nguồn FP điển hình: admin script, installer, SCCM, updater. Riêng process hollowing không sinh cạnh nào; đây là ví dụ của missing-telemetry.

Nhãn có bốn lớp: benign và stealthy-malicious dùng để train và tính metric; rare-but-benign và missing-telemetry chỉ dùng để phân tích FP và FN.
-->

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

<!--
Đơn vị đánh giá là instance: một lần chạy từ Process/Start đến Process/Stop.

WS12 có khoảng 5 nghìn instance benign; trace anomaly có 3.180 instance, trong đó chỉ 43 là malicious. W10 có 136 malicious trên 2.472. Ubuntu lớn hơn nhiều nhưng nhãn là heuristic, chỉ 19 positive, nên chỉ để tham khảo.

Mọi file gốc đều có manifest SHA-256 và data card; license là research-only MIT cho PKU-ASAL và BSD-3 cho ProvNinja.
-->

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

<!--
Về chất lượng dữ liệu: tỉ lệ dòng trùng sau chuẩn hóa rất thấp, cao nhất khoảng 1% ở WS12 anomaly. Nhóm giữ lại vì đọc file lặp lại là hành vi thật.

Bias đáng kể nhất là mất cân bằng lớp: positive chỉ 1,4% ở WS12 và 5,5% ở W10, nên nhóm báo cáo cả trên tập cân bằng lẫn toàn bộ tập test.

Trace chỉ có một host nên tần suất theo host suy biến. W10 gộp nhiều session nên nhóm sort theo thời điểm start và kiểm tra ranh giới trước khi chia theo thời gian. Dữ liệu là mô phỏng nên kết quả có thể lạc quan hơn thực tế. Cuối cùng, split luôn theo instance để tránh leakage.
-->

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

<!--
Pipeline gồm năm bước:
1. Ingest: đọc ETW JSONL, chuẩn hóa đường dẫn rồi ghi ra Parquet.
2. Graph: dựng đồ thị cho mỗi process, mở rộng tới con cháu độ sâu 2, tối đa 40 nghìn cạnh.
3. Select: tính độ hiếm và chọn 20 path hiếm nhất.
4. Embed: Doc2Vec PV-DM 100 chiều.
5. Detect: LOF; instance bị gắn cờ khi có từ 3 path bất thường trở lên.

Song song là các baseline: rule, whitelist, frequency-only, anomaly-score và ba detector thay thế. Pipeline chạy deterministic: Doc2Vec dùng một worker và seed lại trước mỗi lần suy luận vector.
-->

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

<!--
Độ hiếm của một cạnh được tính bằng R(e): tần suất theo instance, nhân OUT của nút nguồn và IN của nút đích. Paper gốc dùng tần suất theo host; vì trace chỉ có một host nên thành phần đó luôn bằng 1, nhóm thay bằng tần suất instance và ghi rõ đây là adaptation. Path phải đúng thứ tự thời gian và dài tối đa 5 cạnh.

Mỗi path được viết thành một "câu" như ví dụ, Doc2Vec nhúng câu thành vector, và LOF chỉ học trên dữ liệu benign.

Protocol: chia benign 70/15/15 theo instance, anomaly chỉ dùng để test; ngưỡng LOF được hiệu chuẩn để FPR trên validation không quá 5%; và kiểm tra leakage cho thấy không có path signature nào trùng giữa train và validation.
-->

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

<!--
Trước khi xem kết quả, nhóm muốn nói rõ phần nào tái lập được.

Về phương pháp: provenance graph, regularity, top-K path, Doc2Vec, LOF và các baseline đều tái lập được; các adaptation ghi trong ngoặc.

Không tái lập được: F1 0.974 và 0.978, vì dataset không công bố; nhãn victim program, vì PKU-ASAL chỉ gán nhãn attack process; quy mô 306 host trong 3 tháng; và telemetry memory hay registry.

Vì vậy mọi con số tiếp theo không so sánh trực tiếp với paper.
-->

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

<!--
Đây là hai đồ thị thật trên WS12.

Bên trái là instance 1250, agent.exe, process malicious: nó sinh rất nhiều cmd và powershell, nạp hàng chục DLL hệ thống, và có một kết nối ra ngoài (nút màu xanh lá).

Bên phải là một instance benign, postgres: chỉ một process tương tác với file, không có process con hay socket.

Khác biệt cấu trúc này giải thích vì sao path hiếm tách được hai lớp. Nó cũng gợi ý một vấn đề: đồ thị malicious lớn hơn hẳn. Em sẽ quay lại điểm này ở slide "Vì sao kết quả âm tính".
-->

---

## Kết quả chính (seed 20261025, K = 20, t = 3)

<div class="cols">
<div>

![w:620 center](img/main.png)

<span class="small muted">Balanced F1. Trên toàn bộ test, F1 thấp hơn nhiều do mất cân bằng lớp (43/3.930 ở WS12; 136/3.374 ở W10).</span>

</div>
<div>

**Confusion matrix — ProvDetector** (balanced)

| Train → Test | TN | FP | FN | TP |
|---|---:|---:|---:|---:|
| WS12 → WS12 | 35 | 8 | 0 | 43 |
| W10 → W10 | 109 | 27 | 32 | 104 |
| W10 → WS12 | 42 | 1 | **24** | 19 |
| WS12 → W10 | 5 | **131** | 0 | 136 |

<span class="small muted">Bảng đủ 5 phương pháp: <code>experiments/results/confusion-matrices.md</code></span>

</div>
</div>

<!--
Đây là kết quả chính với seed cố định, K bằng 20, t bằng 3, đo bằng F1 trên tập cân bằng.

Trong cùng dataset, ProvDetector đạt 0.915 ở WS12 và 0.779 ở W10, nhưng frequency-only còn cao hơn: 0.935 và 0.854.

Confusion matrix bên phải cho thấy chi tiết. WS12 không bỏ sót positive nào, có 8 FP. W10 bỏ sót 32 trên 136. Khi chuyển dataset: train W10, test WS12 thì gần như không báo nhầm nhưng bỏ sót 24 trên 43; train WS12, test W10 thì gắn cờ gần như tất cả, 131 trên 136 instance benign.

Trên toàn bộ tập test không cân bằng, F1 thấp hơn nhiều vì positive rất ít.
-->

---

## 5 seed: ProvDetector không vượt frequency-only

![w:1000 center](img/seed.png)

- Hai khoảng tin cậy **chồng lấn** → không kết luận được phương pháp nào hơn in-dataset
- Embedding chỉ có lợi rõ ở chiều **W10 → WS12** (AUROC 0.728 vs 0.209)

<!--
Để chắc kết quả không phải do một seed may mắn, nhóm chạy 5 seed trên WS12.

ProvDetector đạt trung bình 0.931, khoảng tin cậy 95% từ 0.912 đến 0.950. Frequency-only đạt 0.915, từ 0.890 đến 0.941.

Hai khoảng chồng lấn nhau, nên không thể nói phương pháp nào tốt hơn trong cùng dataset. Lợi thế rõ duy nhất của embedding là chiều W10 sang WS12: AUROC 0.728 so với 0.209 của frequency-only.
-->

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

<!--
Ablation trên WS12.

K không đơn điệu: K bằng 5 lại tốt nhất, F1 0.956, mà còn rẻ hơn.

Điều đáng chú ý là thay path hiếm bằng path ngẫu nhiên không làm giảm F1, vẫn 0.945. Lý do: nhãn là chính attack process, nên gần như mọi path từ nó đều liên quan tấn công. Bài toán này dễ hơn của paper, nơi process bị chiếm có graph phần lớn vẫn benign.

Về detector: OCSVM và IsolationForest tương đương LOF; RobustCovariance thất bại, AUROC 0.498, xấp xỉ đoán ngẫu nhiên.
-->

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

<!--
Phần này kiểm tra độ bền.

Khi thay dần path malicious bằng path benign, recall giữ 1.0 ở mức 25%, giảm còn 0.79 ở 50% và 0.54 ở 90%.

Khi chia theo thời gian trên W10, F1 của ProvDetector giảm từ 0.779 xuống 0.652, trong khi frequency-only giữ ở 0.866. Như vậy embedding nhạy với workload drift.

Cross-dataset yếu: WS12 sang W10 AUROC chỉ 0.572 và FPR 0.963. Vì vậy nhóm không claim khả năng triển khai thực tế.
-->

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

<!--
Phân tích lỗi.

FP chủ yếu thuộc lớp rare-but-benign: các process hệ thống hợp lệ như taskhost, NGenTask, wmiprvse trên WS12; svchost, RuntimeBroker, pgAdmin trên W10. Chúng hợp lệ nhưng hiếm trong dữ liệu train.

FN gồm: trace quá ngắn; hành vi giống benign; thiếu telemetry, như rundll32; và các trường hợp chỉ có một hai path bất thường, dưới ngưỡng t bằng 3.

Nếu tính theo chuỗi tấn công, tức chỉ cần bắt được một process trong chuỗi, recall là 5 trên 5 ở WS12 và 37 trên 46 ở W10.
-->

---

<!-- _class: dense -->

## Vì sao kết quả “âm tính”?

<div class="cols">
<div>

**Bảng đặc trưng** (WS12: 43 malicious, 754 benign)

| Đặc trưng | Malicious | Benign | AUROC |
|---|---:|---:|---:|
| `min_log` (path hiếm nhất) | −24.5 | −9.0 | **0.987** |
| `mean_log` | −21.5 | −9.0 | 0.970 |
| `n_paths` | 19 | 3 | 0.969 |
| `start_edges` | 0 | 0 | 0.655 |

<span class="small muted">Median từng lớp; nguồn <code>experiments/results/signal-noise.md</code></span>

</div>
<div>

- Chỉ riêng **độ hiếm** (`min_log`) đã tách gần hết → frequency-only không thua
- `n_paths` cao là **coverage artifact**: graph malicious lớn hơn, không dùng được khi triển khai
- Nhãn là **attack process**; paper gán nhãn **victim program** (graph phần lớn benign) → bài toán khác, khó hơn
- Victim proxy: recall W10 **0.411**; F1 **0.554 – 0.759** tùy định nghĩa; depth 2 → 5 không cải thiện

</div>
</div>

<!--
Vậy vì sao kết quả âm tính?

Bảng đặc trưng cho thấy chỉ riêng min_log, tức độ hiếm của path hiếm nhất, đã đạt AUROC 0.987. Tín hiệu rarity đã đủ mạnh, nên frequency-only không thua ProvDetector.

n_paths cũng đạt 0.969, nhưng đó là coverage artifact: đồ thị malicious đơn giản là lớn hơn, và đặc trưng này không dùng được khi triển khai thật.

Nguyên nhân gốc là nhãn: PKU-ASAL gán nhãn attack process, còn paper gán nhãn victim program có graph phần lớn benign. Nhóm đã thử đánh giá theo victim bằng proxy: recall chỉ 0.411 ở W10, F1 dao động từ 0.554 đến 0.759 tùy định nghĩa victim; tăng độ sâu đồ thị từ 2 lên 5 cũng không cải thiện.
-->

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

<!--
Threats to validity:
- Construct: đồ thị không có memory, registry và không dùng command-line; độ sâu 2 và giới hạn 40 nghìn cạnh là lựa chọn kỹ thuật.
- Internal: ngưỡng và K được hiệu chuẩn trên cùng dataset.
- External: chỉ hai bản Windows, một host, dữ liệu mô phỏng.
- Conclusion: vì nhãn là attack process, kết quả không suy ra được cho mức victim.

Các giới hạn theo yêu cầu của đề:
- Telemetry: thiếu memory nên injection thuần vô hình.
- Privacy: provenance ghi đường dẫn, tên user, địa chỉ mạng; parser đã ẩn tên user, nhưng triển khai thật cần chính sách ẩn danh và lưu trữ.
- Workload drift: như đã thấy ở temporal và cross-dataset.
- Giả định stealth: log toàn vẹn, và nhóm chưa đánh giá mimicry chủ động.

Về đạo đức: nhóm chỉ dùng trace công bố, không chạy malware.
-->

---

<!-- _class: dark -->

## Kết luận

- Pipeline **end-to-end** hoàn chỉnh: ingest → graph → path → embed → LOF, kèm protocol, leakage control, baseline, ablation, cross-dataset, error analysis, overhead (end-to-end WS12 151 s, W10 508 s)
- Trên trace mô phỏng: frequency-only **ngang hoặc nhỉnh hơn** ProvDetector in-dataset (CI chồng lấn); **không** claim F1 = 0.974
- **Tái lập:** `make setup · test · ws12 · variance`, Dockerfile, env lock; clean-room verify balanced F1 **0.915** khớp
- **Hướng tiếp theo:** đánh giá mức victim với nhãn đúng, profile theo program, thu trace Sysmon có kiểm soát

`github.com/dwuyn/NT230.R11.ANTN_R21_ProvDetector` · chi tiết: `docs/report.md`

<!--
Tóm lại, nhóm đã tái lập end-to-end pipeline ProvDetector với đầy đủ protocol, kiểm soát leakage, baseline, ablation, cross-dataset, phân tích lỗi và đo overhead: chạy WS12 mất khoảng 2 phút rưỡi, W10 khoảng 8 phút rưỡi.

Trên trace mô phỏng, frequency-only ngang hoặc nhỉnh hơn ProvDetector trong cùng dataset, và nhóm không claim con số của paper.

Kết quả tái lập được: có Makefile, Docker, lockfile, và một lần chạy clean-room cho lại đúng F1 0.915.

Hướng tiếp theo là đánh giá theo victim với nhãn đúng, xây profile theo chương trình, và thu trace Sysmon có kiểm soát.

Em xin cảm ơn, mời thầy cô và các bạn đặt câu hỏi.
-->

---

<!-- _class: dense -->

## Phụ lục A1 — Overhead theo giai đoạn

<div class="cols">
<div>

| Giai đoạn (giây, seed 20261025) | WS12→WS12 | W10→W10 |
|---|---:|---:|
| Load trace | 7.5 | 9.0 |
| Frequency DB | 5.3 | 3.5 |
| Chọn path | 4.0 | 27.9 |
| Train Doc2Vec | 37.1 | 145.1 |
| Detector fit + train inference | 35.7 | 149.9 |
| Val / test / anomaly inference + hiệu chuẩn | 59.6 | 167.9 |
| Baseline + metric | 1.7 | 4.5 |
| **Tổng** | **150.8** | **507.9** |

</div>
<div>

| Hạng mục | Giá trị |
|---|---:|
| Ingest 4 trace Windows | 218 s |
| Parse Ubuntu (10.5 GB JSON) | ~4 phút |
| Raw + JSON giải nén | 17 GB |
| Parquet chuẩn hóa | 143 MB |
| Path cache (K = 20) | 165 MB |

- Chi phí chính: Doc2Vec inference và LOF scoring
- Chọn path rẻ vì cạnh terminal chấm trực tiếp
- Máy: 16 vCPU, 14 GB RAM

</div>
</div>

<!--
Slide phụ lục, chỉ mở khi được hỏi về chi phí.

Tổng thời gian chạy WS12 là 151 giây, W10 là 508 giây. Phần tốn nhất là Doc2Vec, gồm train và suy luận vector cho từng path, cùng với LOF scoring. Chọn path rất rẻ vì cạnh tới file hoặc socket được chấm điểm trực tiếp. W10 nặng hơn vì có 58 nghìn path train.

Về lưu trữ: dữ liệu gốc 17 GB, sau chuẩn hóa còn 143 MB Parquet.
-->

---

<!-- _class: dense -->

## Phụ lục A2 — Cross-check ProvNinja, Ubuntu và venue

<div class="cols">
<div>

**ProvNinja sample** — tỉ lệ path bị gắn cờ

| Tập | Path | Gắn cờ |
|---|---:|---:|
| benign test | 2.348 | 5.2% |
| anomaly | 266 | 21.8% |
| gadget | 268 | 97.0% |

<span class="small muted">Chỉ kiểm tra pipeline chạy trên dữ liệu khác; ngưỡng hiệu chuẩn ≈ 5% benign</span>

**Ubuntu Sysdig** (nhãn heuristic, 19 positive)

| Phương pháp | F1 | AUROC |
|---|---:|---:|
| ProvDetector | **0.174** | 0.747 |
| Frequency-only | 0.625 | 0.692 |
| Anomaly-score | 0.686 | 0.710 |

</div>
<div>

**Venue: NDSS 2020, không phải 2025**

- Trang 1 PDF: *NDSS Symposium 2020, 23–26 Feb 2020, San Diego*
- DOI `10.14722/ndss.2020.24167`
- Trang NDSS: PDF `2020/02/24167-paper.pdf`
- Danh sách NDSS 2025 không có bài trùng tên

<span class="small muted">Chi tiết: <code>docs/venue-note.md</code></span>

</div>
</div>

<!--
Slide phụ lục, mở khi được hỏi về dataset phụ hoặc venue.

ProvNinja: đây chỉ là sample nhỏ để kiểm tra pipeline chạy được trên dữ liệu khác. Với ngưỡng hiệu chuẩn khoảng 5% trên benign, khoảng 22% path anomaly và 97% path gadget bị gắn cờ.

Ubuntu: nhãn là heuristic, chỉ 19 positive. Ở đây ProvDetector rất yếu, F1 0.174, vì không có PID nên instance được ghép theo command-line trong 60 giây; với định nghĩa instance này, ngưỡng t bằng 3 trở nên quá chặt. Frequency-only và anomaly-score tốt hơn. Kết quả này chỉ để tham khảo, không phải kết luận trên Linux.

Venue: file đề ghi NDSS 2025, nhưng PDF, DOI và trang NDSS đều xác nhận bài đăng ở NDSS 2020.
-->
