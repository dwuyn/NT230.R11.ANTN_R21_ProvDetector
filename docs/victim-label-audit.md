# Victim-label audit — PKU-ASAL Simulated-Data

Mục tiêu: xác định có ground truth **victim program** trong PKU-ASAL để so sánh
trực tiếp với paper hay không.

## Bằng chứng đã kiểm tra

1. **Schema Process/Start** (`config.py` của dataset):
   - Các field: `MSec`, `PID`, `PName`, `ProcessID`, `ParentID`, `PPName`,
     `ImageFileName`, `UniqueProcessKey`, `CommandLine`, `is_warn`.
   - `is_warn` là nhãn duy nhất; nó đánh dấu **attack process**, không có field
     `victim`, `victim_program`, `is_victim`, hay `label` khác.

2. **Attack annotation** (`doc/SimulatedW10-attack/*/attack_annotation/A*.txt`,
   `doc/SimulatedWS12-attack/attack_annotation/A*.txt`):
   - Nội dung chỉ có `occurTime`, `hostIp`, `pCommand`, `pFilePath`.
   - Không có process ID, image name của victim, hay ánh xạ command → victim.

3. **Attack analysis** (`attack_analysis.xls`):
   - Cột: `Attack phase`, `Attack command`, `Attack steps`.
   - Không có cột victim program.

4. **Code gốc của dataset** (`tools.py`):
   - Hàm `graph_add_node_mgr` lưu `attack_process[t_node] = CommandLine` khi
     `row['is_warn'] == 'True'`.
   - Không có biến/nhãn victim.

5. **Paper**: victim program labels đến từ 23 chương trình đích trong môi
   trường enterprise/Cuckoo của paper, không được phát hành cùng PKU-ASAL.

## Kết luận

**Không có ground-truth victim program trong PKU-ASAL.** Vì vậy không thể tái
lập chính xác đơn vị đánh giá victim-program của paper trên dataset này.

Các định nghĩa đã dùng chỉ là **proxy**:

| Proxy | Ý nghĩa | Hạn chế |
|---|---|---|
| `first-benign` | ancestor benign đầu tiên của attack process | Có thể là `unknown`/`cmd`, không phải chương trình bị khai thác thật |
| `immediate-parent` | parent trực tiếp | Có thể cũng là attack process |
| `chain-root` | gốc chuỗi spawn | Có thể là process hệ thống, không phải victim |

Vì vậy báo cáo dùng các proxy này như **phân tích độ nhạy**, không claim
paper-aligned victim-level. Muốn so sánh trực tiếp với paper cần dataset có
nhãn victim program (không public) hoặc tự gán nhãn bằng ground truth của môi
trường thu thập.

## Hệ quả cho báo cáo

- Không được viết “victim-level tái lập paper”.
- Chỉ được viết “victim-level proxy; kết quả phụ thuộc định nghĩa victim”.
- W10 first-benign: 56 victim; WS12: 4 victim — quá ít để kết luận.
