# Sumber Data — GeoIP Japan IPv4

Konfigurasi aktif seluruh sumber berada di [config/sources.yaml](../config/sources.yaml).

## Kategori & Peran

| Kategori | Peran yang Diizinkan | Contoh Sumber | Catatan |
| -------- | -------------------- | ------------- | ------- |
| `geolocation` | `primary` / `secondary` | MaxMind GeoLite2 Country, DB-IP Lite, IP2Location LITE, IPinfo | Wajib memiliki IPv4, mapping negara, dan record `JP`. |
| `network` | `supporting` | IPtoASN | Hanya untuk `origin_asn`; dilarang dijadikan bukti lokasi JP. |
| `registry` | `supporting` | NRO, APNIC, JPNIC | Hanya untuk `allocation_country` (data registrasi bukan geolokasi fisik). |
| `geofeed` | `supporting` | RFC 8805 operator feeds | Opsional (Could Have). |
| `routing` | `supporting` | RIPE RIS, RouteViews | Opsional (Could Have). |
| `anycast` | `supporting` | LACeS | Atribut analisis saja; bukan alasan otomatis menghapus prefix. |

## Status Lisensi

Setiap sumber wajib menetapkan `license_status`:

- `verified`: ketentuan lisensi telah dipastikan mengizinkan penggunaan dan distribusi target.
- `restricted`: terdapat kewajiban atribusi, EULA, atau batasan redistribusi (diizinkan untuk build lokal jika `allow_restricted_license: true`).
- `unknown`: belum diverifikasi; otomatis diarahkan ke `REVIEW` sampai maintainer memperbarui status.

## Format yang Belum Didukung Parser MVP

File berformat `.srs`, `.mrs`, `.dat` (skema binary tak dikenal), `.sqlite`, dan binary lain tanpa signature dikenal tidak dipaksa diparsing. File akan dikarantina di `data/quarantine/unknown-format/`.
