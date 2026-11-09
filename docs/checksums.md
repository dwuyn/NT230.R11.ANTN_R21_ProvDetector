# Checksums

`data/manifest.csv` là nguồn chuẩn: mỗi dòng gồm `path,bytes,sha256` cho:

- 3 archive gốc PKU-ASAL (`SimulatedW10.zip`, `SimulatedWS12.zip`,
  `SimulatedUbuntu.zip`);
- 3 archive lồng (`win10.zip`, `hw20.zip`, `hw17.zip`);
- 4 file JSON đã giải nén và dùng để parse (W10/WS12 benign+anomaly);
- 6 CSV ProvNinja (`*-fv.csv`, `*-paragraph.csv`).

Kiểm tra từ repo root bằng script (manifest là CSV, không phải định dạng
`sha256sum -c`):

```bash
python - <<'PY'
import csv, hashlib
for row in csv.DictReader(open('data/manifest.csv')):
    h = hashlib.sha256()
    with open(row['path'], 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            h.update(chunk)
    assert h.hexdigest() == row['sha256'], row['path']
print('all checksums OK')
PY
```

Ubuntu đã giải nén và parse; manifest phủ archive gốc/lồng, JSON Windows
benign+anomaly, JSON Ubuntu `hw17`, annotations và 6 CSV ProvNinja.
