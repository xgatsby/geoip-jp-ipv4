# Metodologi Normalisasi, Rekonsiliasi & Validasi

## 1. Normalisasi IPv4 CIDR

- Hanya alamat/prefix IPv4 yang diterima; IPv6 difilter dan dicatat pada metrik `ipv6_filtered`.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) di-unmap jika ada dalam input, sedangkan IPv6 murni ditolak.
- Rentang IP (dotted `start_ip`/`end_ip`, integer decimal gaya IP2Location, atau `start_ip` + `ip_count` gaya RIR) dikonversi menjadi daftar CIDR minimal menggunakan `go4.org/netipx`.
- Blok special-use IPv4 (RFC 1122, RFC 1918, RFC 3927, RFC 6598, TEST-NET, multicast, reserved) dikeluarkan apabila `exclude_special_use_ipv4: true`.
- Duplikasi prefix per sumber dihapus dan hasil diurutkan secara deterministik.

## 2. Kebijakan Klasifikasi Prefix JP

Untuk setiap sub-prefix IPv4 yang diklaim `JP` oleh sumber `primary`, operasi himpunan `netipx.IPSet` membandingkannya terhadap seluruh sumber `secondary`:

1. **`corroborated`**: primary = `JP`, minimal satu secondary = `JP`, dan tidak ada secondary yang menyatakan negara lain.
2. **`single_source`**: primary = `JP`, dan tidak ada secondary yang mencakup sub-prefix tersebut.
3. **`conflict`**: primary = `JP`, tetapi minimal satu secondary menyatakan negara selain `JP`. Pada mode rilis ketat (`include_conflict: false`), prefix ini dikeluarkan dari output sing-box dan dicatat di `data/reconciled/conflicts.json`.

Data `registry` (APNIC/NRO/JPNIC) dan `network` (IPtoASN) tidak pernah membuat prefix `JP` baru; keduanya hanya mengisi kolom enrichment `allocation_country` dan `origin_asn`.

## 3. Source Agreement vs Geolocation Accuracy

`source_agreement_pct` pada `quality-report.json` dihitung sebagai:

$$\text{source\_agreement\_pct} = \frac{\text{corroborated}}{\text{corroborated} + \text{conflict}} \times 100$$

Metrik ini hanya mengukur **kesepakatan antarsumber**, bukan akurasi lokasi fisik sebenarnya. Klaim akurasi geografis memerlukan ground truth independen.
