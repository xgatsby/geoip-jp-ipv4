# Arsitektur — GeoIP Japan IPv4

Arsitektur mengikuti prinsip **KISS & YAGNI** dengan pemisahan batas modul yang jelas sesuai PRD/TDS v1.0 ([docx.md](../docx.md)).

## Alur Pipeline

**Inbox → Raw → Staging → Normalized → Reconciled → Master → Output SRS**

```mermaid
flowchart LR
    A["Inbox\n(data/inbox/unclassified)"] -->|Immutable copy| B["Raw\n(data/raw/*)"]
    B -->|ZIP / GZ / TAR| C["Staging\n(data/staging/extracted)"]
    C --> D["Normalized\n(data/normalized)"]
    D --> E["Reconciled\n(data/reconciled)"]
    E -->|Lolos kebijakan kualitas| F["Master\n(data/master)"]
    F --> G["Output sing-box\n(output/sing-box/*.json, *.srs)"]
    B -.-> Q["Quarantine\n(data/quarantine/*)"]
    C -.-> R["Reports\n(data/reports/source-audit)"]
    E -.-> R
```

## Pembagian Folder Data

| Folder | Fungsi |
| ------ | ------ |
| `data/inbox/unclassified/` | File download yang belum diperiksa (tidak diubah/dihapus). |
| `data/raw/` | Salinan sumber asli yang sudah diidentifikasi (**immutable**). |
| `data/staging/extracted/` | Hasil ekstraksi arsip ZIP, GZ, dan TAR serta hasil pemrosesan awal sebelum lolos validasi/master. |
| `data/normalized/` | Hasil konversi ke format data standar. |
| `data/reconciled/` | Hasil perbandingan dan penggabungan lintas sumber. |
| `data/master/` | Database GeoIP Jepang IPv4 utama (hanya data yang lolos kebijakan kualitas & rekonsiliasi). |
| `data/reports/` | Laporan pemeriksaan sumber (`source-audit/`) dan kualitas data. |
| `output/sing-box/` | Hasil akhir JSON dan SRS. |

## Modul (`src/`)

| Paket | Tanggung Jawab |
| ----- | -------------- |
| `src/models` | Struktur data domain dan konstanta status/keputusan. |
| `src/config` | Memuat `config/sources.yaml` & `config/validation.yaml` serta mencocokkan path ke sumber. |
| `src/file_detection` | Deteksi signature file (MMDB marker, ZIP, GZIP, SQLite, SRS, JSON, RIR, TSV, CSV, CIDR) dan ekstraksi ZIP/GZIP aman (zip-slip, ukuran, rasio kompresi). |
| `src/ingestion` | Pemindaian `data/inbox/unclassified/`, hashing SHA-256, staging, karantina, laporan `latest-intake.json`. |
| `src/parsers` | Antarmuka `Parser` seragam untuk CSV/TSV, JSON/NDJSON/sing-box JSON, TXT/CIDR, RIR delegated-extended, dan MMDB (`maxminddb-golang`). |
| `src/validation` | Inspeksi sampel isi, pemeriksaan metadata/lisensi/freshness, keputusan klasifikasi, laporan `latest-validation.json`. |
| `src/normalization` | Filter IPv4-only, konversi range IP (dotted, integer, atau start+count) menjadi CIDR kanonik via `go4.org/netipx`, filter special-use IPv4, deduplikasi. |
| `src/reconciliation` | Operasi himpunan `IPSet` untuk memisahkan `corroborated`, `single_source`, dan `conflict`, serta enrichment `allocation_country` & `origin_asn`. |
| `src/compiler` | Filtering kebijakan rilis, penggabungan CIDR minimal, pembuatan JSON sing-box headless rule-set, kompilasi `.srs` via CLI resmi `sing-box`, dan `manifest.json`. |
