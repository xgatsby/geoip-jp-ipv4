# GeoIP Japan IPv4

Pipeline berbasis Go untuk pengumpulan, deteksi format aktual, validasi sumber, normalisasi CIDR, rekonsiliasi lintas sumber, dan kompilasi rule-set GeoIP khusus **Jepang (IPv4)** untuk **sing-box** (`.json` dan `.srs`).

Spesifikasi produk dan rancangan teknis lengkap mengacu pada [docx.md](./docx.md) (PRD/TDS v1.0).

## Prasyarat

- Go 1.27+ (`go1.27.5 windows/amd64`)
- Opsional: binary `sing-box` di `PATH` (atau diatur di `config/validation.yaml` -> `release.singbox_binary`) untuk mengompilasi `.json` menjadi binary `.srs`.

## Struktur Proyek

```text
GeoIP Japan IPv4/
├── cmd/geoip-jp/              # Entry point CLI
├── config/
│   ├── sources.yaml           # Registry sumber, peran, lisensi, freshness
│   └── validation.yaml        # Kebijakan intake, validasi, rekonsiliasi, rilis
├── data/
│   ├── inbox/unclassified/    # File masuk sebelum klasifikasi
│   ├── quarantine/            # unknown-format, insufficient-metadata, needs-review
│   ├── raw/                   # Salinan sumber asli teridentifikasi (immutable)
│   ├── staging/
│   │   └── extracted/         # Hasil ekstraksi ZIP, GZ, TAR & staging awal
│   ├── normalized/            # IPv4 CIDR kanonik per sumber
│   ├── reconciled/            # Hasil perbandingan, penggabungan & konflik
│   ├── master/                # Master dataset (hanya lolos kualitas & rekonsiliasi)
│   └── reports/source-audit/  # Audit intake, validasi & kualitas data
├── src/
│   ├── config/                # Loader YAML & pencocokan sumber
│   ├── models/                # Definisi tipe data domain
│   ├── file_detection/        # Deteksi signature aktual & ekstraksi ZIP/GZIP aman
│   ├── ingestion/             # Pemindaian inbox, SHA-256, karantina
│   ├── parsers/               # CSV, TSV, JSON, TXT/CIDR, RIR delegated, MMDB
│   ├── validation/            # Klasifikasi ACCEPT_PRIMARY/SUPPORT, REVIEW, REJECT
│   ├── normalization/         # Filter IPv4, konversi range->CIDR, deduplikasi
│   ├── reconciliation/        # Perbandingan lintas sumber & laporan kualitas
│   └── compiler/              # Generator sing-box JSON, compile .srs, manifest.json
├── tests/                     # Pengujian Go (IPv4, CIDR, duplikasi, konflik, sing-box)
├── docs/                      # Dokumentasi arsitektur, sumber, metodologi, changelog
├── output/sing-box/           # geoip-jp-ipv4.json, .srs, manifest.json
└── logs/                      # Log eksekusi pipeline
```

## Penggunaan Cepat

```powershell
# Cek status sumber, inbox, dan karantina
go run ./cmd/geoip-jp status

# 1. Periksa file baru di data/inbox/unclassified/
go run ./cmd/geoip-jp intake

# 2. Validasi seluruh file di data/raw/ dan data/staging/
go run ./cmd/geoip-jp validate

# 3. Jalankan pipeline penuh (validate -> parse -> normalize -> reconcile -> compile)
go run ./cmd/geoip-jp build --release-version v1.0.0

# 4. Kompilasi ulang dari master CSV yang sudah ada
go run ./cmd/geoip-jp compile --release-version v1.0.0

# Jalankan seluruh pengujian
go test -v ./tests/...
```

## Prinsip Desain

- **Format-aware ingestion:** mendeteksi format berdasarkan magic bytes/struktur, bukan ekstensi file.
- **Strict IPv4 Japan scope:** IPv6 dan alamat special-use (RFC 1918, loopback, multicast, dsb.) difilter dari output.
- **Evidence separation:** data alokasi RIR dan ASN diperlakukan sebagai bukti pendukung (`ACCEPT_SUPPORT`), bukan klaim geolokasi utama.
- **Auditability:** setiap file dihitung SHA-256, setiap keputusan dicatat alasannya, dan setiap prefix master memiliki provenance.
- **Source agreement != accuracy:** laporan mengukur kesepakatan antarpenyedia, bukan mengklaim akurasi geografis 100%.
