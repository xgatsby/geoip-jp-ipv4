# Changelog

## v1.0.0-scaffold (2026-12-23)

- Inisialisasi struktur proyek Go (`go1.27.5`) sesuai PRD/TDS v1.0 dan penyesuaian folder `inbox/` + `quarantine/`.
- Menambahkan konfigurasi `config/sources.yaml` dan `config/validation.yaml`.
- Implementasi modul inti: `models`, `config`, `file_detection`, `ingestion`, `parsers` (CSV/TSV, JSON, TXT/CIDR, RIR delegated, MMDB), `validation`, `normalization`, `reconciliation`, dan `compiler`.
- Menambahkan CLI `cmd/geoip-jp` (`intake`, `validate`, `build`, `compile`, `status`).
- Menambahkan suite pengujian di `tests/` dan dokumentasi di `docs/`.
