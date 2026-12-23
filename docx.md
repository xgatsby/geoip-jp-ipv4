# **1. Project definition**

# **GeoIP Japan IPv4**

Project direction

**Professional · Advanced · Production-Ready**

Sistem pengumpulan, pemeriksaan, pengolahan, validasi, dan kompilasi sumber data geolokasi IPv4 global untuk menghasilkan database GeoIP khusus Jepang yang kompatibel dengan sing-box binary rule-set (`.srs`).

**Prinsip desain:** Focused scope, evidence-based data, advanced validation, maintainable engineering.

## **A. Masalah — apa yang ingin diselesaikan?**

Saat ini, database GeoIP tersedia dari berbagai penyedia dan sumber dengan format, struktur, cakupan, kualitas, lisensi, serta jadwal pembaruan yang berbeda.

Permasalahan yang ingin diselesaikan:

1. Tidak semua sumber yang ditemukan benar-benar merupakan database geolokasi IP.
2. Format file beragam, seperti CSV, MMDB, DAT, MRS, SRS, ASN, JSON, dan format lainnya.
3. Tidak semua database memberikan informasi IPv4 dan klasifikasi negara.
4. Sumber yang berbeda dapat menghasilkan klasifikasi negara yang berbeda untuk prefix yang sama.
5. Data alokasi IP, ASN, routing, dan geolokasi sering kali disalahartikan sebagai jenis informasi yang sama.
6. Data dapat kedaluwarsa.
7. Menghasilkan `.srs` saja tidak menjamin kualitas klasifikasi GeoIP.

**Masalah inti:** Bagaimana membangun GeoIP Japan IPv4 yang mampu menerima berbagai format yang relevan, melakukan validasi dan menghasilkan rule-set sing-box.

## **B. Pengguna — siapa yang mengalami masalah?**

Pengguna utama adalah:

**Developer / maintainer GeoIP Japan IPv4**, yaitu orang yang bertanggung jawab mencari sumber data, mengelola file unduhan, menjalankan pipeline, mengevaluasi hasil, dan menerbitkan database.

Pengguna akhir adalah:

**Pengguna sing-box** yang menggunakan hasil `geoip-jp-ipv4.srs` dalam konfigurasi routing atau rule-set mereka.

Tidak diperlukan sistem multi-user, akun pengguna, dashboard administrasi, atau layanan SaaS pada tahap awal. Proyek ini dapat dimulai sebagai aplikasi pipeline lokal yang dijalankan melalui command line.

## **C. Solusi — satu atau dua kalimat**

Membangun pipeline GeoIP yang dapat mengidentifikasi dan memeriksa berbagai file sumber berdasarkan format sebenarnya, struktur data, isi, provenance, lisensi, dan relevansinya terhadap IPv4 Jepang.

Data yang lolos pemeriksaan akan dinormalisasi, dibandingkan, divalidasi, dan dikompilasi menjadi sing-box `.srs`, sedangkan data yang tidak memenuhi syarat akan dikarantina atau ditolak dengan alasan yang tercatat.

## **D. Fitur MVP — maksimal lima fitur inti**

Saya menetapkan lima fitur berikut sebagai MVP. Fitur ini bukan berarti sistemnya sederhana secara dangkal; setiap fitur mempunyai tanggung jawab teknis yang jelas.

| No. | Fitur inti                           | Fungsi                                                                             |
| --- | ------------------------------------ | ---------------------------------------------------------------------------------- |
| 1   | Source Intake & File Detection       | Menerima file unduhan dan mengidentifikasi format aktualnya.                       |
| 2   | Source Validation & Classification   | Memeriksa isi, struktur, IPv4, country, provenance, serta kelayakan sumber.        |
| 3   | GeoIP Normalization & Reconciliation | Mengubah data menjadi CIDR konsisten, membandingkan sumber, dan menangani konflik. |
| 4   | Master Database & Quality Assurance  | Menyimpan hasil, metadata sumber, laporan, serta pengujian kualitas.               |
| 5   | sing-box SRS Compiler                | Menghasilkan JSON dan binary `.srs` serta menguji hasilnya.                        |

Lima fitur tersebut sudah mewakili keseluruhan kebutuhan utama tanpa memecah sistem menjadi terlalu banyak komponen kecil.

## **E. Bukan Tujuan — hal yang sengaja tidak dibuat**

Bagian ini sangat penting untuk mencegah proyek berkembang tanpa batas.

| Bukan tujuan                                                       | Alasan                                                                                            |
| ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| GeoIP universal seluruh dunia sebagai produk akhir                 | Ruang lingkup hanya Japan IPv4. Sumbernya boleh global, tetapi output hanya Jepang.               |
| Database IPv6                                                      | Tidak termasuk kebutuhan proyek.                                                                  |
| Geolokasi tingkat kota                                             | Fokus pada klasifikasi negara Jepang.                                                             |
| Sistem ISP, residential, mobile, hosting, proxy, dan VPN detection | Klasifikasi tersebut merupakan produk berbeda dan membutuhkan sumber serta metodologi tersendiri. |
| Mendukung seluruh format file di Internet                          | Tidak realistis dan tidak diperlukan.                                                             |
| Membuat parser sendiri untuk semua binary                          | Gunakan parser atau tool yang tersedia apabila dapat dipercaya.                                   |
| Sistem pemetaan topologi Internet global                           | Terlalu jauh dari kebutuhan utama.                                                                |
| Menjamin akurasi 100%                                              | Tidak dapat dipertanggungjawabkan tanpa ground truth yang memadai.                                |
| Dashboard web dan SaaS                                             | Tidak memberikan nilai langsung bagi MVP.                                                         |
| Otomatis menerima semua file hasil pencarian                       | Setiap sumber tetap harus melewati pemeriksaan.                                                   |

Satu pengecualian penting: file IPv6 atau domain boleh ditemukan dan diperiksa identitasnya, tetapi tidak boleh masuk ke hasil GeoIP Japan IPv4.



## **F. Ukuran sukses — indikator yang dapat diuji**

Saya mengusulkan ukuran keberhasilan berikut.

| Indikator             | Kriteria penerimaan                                                 |
| --------------------- | ------------------------------------------------------------------- |
| File identification   | Format aktual dikenali atau dinyatakan unsupported.                 |
| Source validation     | Setiap file memperoleh keputusan dan alasan.                        |
| IPv4 filtering        | Tidak ada IPv6 pada output.                                         |
| Japan classification  | Setiap prefix memenuhi kebijakan klasifikasi JP.                    |
| Data provenance       | Setiap record dapat ditelusuri ke sumbernya.                        |
| Normalization         | Rentang IP dapat dikonversi ke CIDR valid.                          |
| Duplicate detection   | Tidak ada duplikasi yang tidak diperlukan.                          |
| Conflict handling     | Konflik tercatat dan ditangani sesuai aturan.                       |
| Reproducibility       | Input dan konfigurasi yang sama menghasilkan output yang konsisten. |
| SRS compilation       | JSON berhasil dikompilasi menjadi `.srs`.                           |
| Runtime compatibility | `.srs` berhasil dimuat dan diuji oleh sing-box target.              |
| Reporting             | Setiap build menghasilkan laporan kualitas dan metadata rilis.      |

Ada dua hal yang tidak boleh dicampur:

- **Source agreement:** seberapa banyak penyedia yang sepakat tentang lokasi sebuah prefix.
- **Geolocation accuracy:** seberapa tepat hasil tersebut dibandingkan lokasi sebenarnya.

Kita dapat mengukur source agreement sejak MVP. Klaim akurasi geografis membutuhkan ground truth independen. Tidak boleh menganggap konsensus beberapa vendor otomatis sebagai bukti kebenaran.

## **H. Risiko — bagian yang masih perlu dikuasai**

| Risiko                             | Dampak                               | Penanganan                                             |
| ---------------------------------- | ------------------------------------ | ------------------------------------------------------ |
| Binary format tidak dikenal        | File gagal dibaca                    | Karantina dan identifikasi sebelum membuat parser.     |
| Informasi sumber tidak jelas       | Asal data tidak dapat dipercaya      | Periksa penerbit, URL, metadata, dan histori.          |
| Lisensi tidak sesuai               | Distribusi dapat melanggar ketentuan | Catat status lisensi dan batasi penggunaan.            |
| Konflik antarsumber                | Klasifikasi tidak konsisten          | Gunakan aturan reconciliation.                         |
| Data kedaluwarsa                   | Prefix salah atau tertinggal         | Catat tanggal snapshot dan pantau pembaruan.           |
| Data registrasi dianggap geolokasi | Salah klasifikasi negara             | Pisahkan geolocation evidence dan allocation evidence. |
| ASN dianggap lokasi                | Kesimpulan geografis tidak tepat     | ASN hanya sebagai enrichment.                          |
| Anycast dianggap satu lokasi       | Interpretasi lokasi keliru           | Beri penanda dan kebijakan tersendiri.                 |
| Perubahan format penyedia          | Pipeline gagal                       | Versi parser dan pengujian schema.                     |
| Tidak mempunyai ground truth       | Akurasi tidak dapat dibuktikan       | Batasi klaim kualitas pada metrik yang memang diukur.  |

Menurut saya, risiko terbesar bukan pada proses kompilasi `.srs`, melainkan pada kualitas dan interpretasi data sumber.

# **2. Design — rancangan teknis produk**


Saya mengusulkan satu pipeline utama. Tidak perlu membuat banyak service atau sistem independen.

## **GeoIP Japan IPv4 — System Design**

**External Data Sources**

GeoIP · ASN · RIR · Geofeed · BGP · Anycast

**Source Intake**

Inbox · Metadata · File identification · Integrity

**Source Validation**

Schema · IPv4 · Country · License · Provenance

**Accepted**

Primary / Supporting

**Quarantine**

Review / Reject

**Normalization & Reconciliation**

IPv4 CIDR · Deduplication · Cross-source comparison · Conflict handling

**Master GeoIP Japan IPv4**

Canonical data · Provenance · Quality status

**Quality Assurance & Compiler**

Validation · Regression · JSON generation · SRS compilation

Production

**geoip-jp-ipv4.srs**

sing-box

### **Aturan klasifikasi sumber**

Ini adalah kebijakan yang perlu ditentukan sebelum implementasi.

| Hasil pemeriksaan                                               | Keputusan                  | Penggunaan                                |
| --------------------------------------------------------------- | -------------------------- | ----------------------------------------- |
| Geolokasi IPv4 dengan country mapping, sumber dan lisensi jelas | Accept — Primary Candidate | Sumber GeoIP utama                        |
| ASN, routing, RIR allocation, atau geofeed                      | Accept — Supporting        | Bukti pendukung                           |
| CIDR dengan label JP tetapi metodologi tidak jelas              | Review                     | Belum boleh dianggap geolokasi terpercaya |
| Binary yang belum dikenal                                       | Quarantine                 | Menunggu identifikasi                     |
| Format rusak atau tidak berkaitan dengan IP                     | Reject                     | Tidak digunakan                           |

Penting: sistem dapat memastikan struktur file, kemampuan parsing, keberadaan field, dan kesesuaian terhadap kebijakan. Sistem tidak dapat memastikan lokasi fisik sebuah IP hanya dari isi file. Hal tersebut memerlukan pembuktian tambahan.

### **Kebijakan klasifikasi prefix JP**

Saya mengusulkan default yang konservatif tetapi tidak terlalu membatasi cakupan:

1. Geolokasi dari sumber utama menjadi dasar klasifikasi.
2. Sumber geolokasi kedua digunakan sebagai pembanding.
3. Jika kedua sumber menyatakan JP, prefix ditandai `corroborated`.
4. Jika sumber utama menyatakan JP tetapi sumber kedua tidak memiliki data, prefix dapat dipertahankan sebagai `single_source`.
5. Jika salah satu menyatakan JP dan yang lainnya menyatakan negara berbeda, tandai `conflict` dan keluarkan dari rilis ketat sampai ditinjau.
6. Data alokasi Jepang atau ASN Jepang saja tidak cukup untuk membuat klaim geolokasi JP.
7. Data anycast menjadi atribut analisis, bukan alasan otomatis untuk menghapus prefix.

Kebijakan ini menjadikan hasil dapat diaudit dan menghindari keputusan tersembunyi.

## **Struktur data utama**

Tidak perlu membangun database dengan puluhan tabel. Master dataset cukup menyimpan atribut inti seperti berikut:

| Field                | Kegunaan                                |
| -------------------- | --------------------------------------- |
| `prefix`             | Rentang IPv4 dalam CIDR                 |
| `country_code`       | Kode negara `JP`                        |
| `primary_source`     | Sumber geolokasi utama                  |
| `secondary_source`   | Sumber pembanding                       |
| `evidence_status`    | Corroborated / Single-source / Conflict |
| `allocation_country` | Informasi registrasi, jika tersedia     |
| `origin_asn`         | ASN, jika tersedia                      |
| `first_seen`         | Pertama kali ditemukan                  |
| `last_updated`       | Pembaruan data                          |
| `validation_status`  | Hasil pemeriksaan                       |
| `source_version`     | Snapshot dataset                        |

Sebagai penyimpanan awal, gunakan satu format master tabular, misalnya Parquet atau CSV. Tidak perlu langsung memasang PostgreSQL.

# **3. Feature prioritization — MoSCoW**

Kita perlu membedakan fitur yang benar-benar diperlukan dengan fitur yang hanya berguna dalam pengembangan berikutnya.

## **Must Have — wajib untuk MVP**

Fitur tanpa ini membuat proyek belum memenuhi tujuan utamanya.

| Fitur                                 | Alasan                                                           |
| ------------------------------------- | ---------------------------------------------------------------- |
| Source intake                         | Harus bisa menerima file sumber yang diunduh secara manual.      |
| File format detection                 | Harus memeriksa format sebenarnya.                               |
| Parser CSV, TSV, JSON, MMDB, TXT/CIDR | Format umum yang relevan harus dapat diproses.                   |
| ZIP dan GZIP extraction               | Arsip sumber harus dapat dibuka secara aman.                     |
| Source validation                     | Harus mengetahui isi, struktur, dan relevansi file.              |
| Source classification                 | Harus dapat menentukan Primary, Supporting, Review, atau Reject. |
| IPv4 dan JP extraction                | Tujuan utama proyek.                                             |
| CIDR normalization                    | Menyeragamkan data IP.                                           |
| Multi-source comparison               | Mengetahui kesesuaian dan perbedaan sumber geolokasi.            |
| Conflict reporting                    | Mengetahui prefix yang hasilnya berbeda.                         |
| Provenance                            | Mengetahui asal dan versi data.                                  |
| Master database                       | Menyimpan data hasil pengolahan.                                 |
| SRS compilation dan testing           | Menghasilkan output yang benar-benar dapat digunakan.            |

Catatan: parser untuk format binary yang belum dikenal bukan kewajiban MVP. Jika tidak dapat dikenali dengan aman, file tersebut harus dikarantina.

## **Should Have — sebaiknya ada setelah fondasi MVP**

Fitur-fitur berikut meningkatkan kematangan dan efisiensi sistem.

| Fitur                             | Nilai                                   |
| --------------------------------- | --------------------------------------- |
| Otomatisasi download sumber resmi | Mengurangi pekerjaan manual.            |
| Dataset change detection          | Mengetahui perubahan prefix antarversi. |
| ASN enrichment                    | Memperkaya informasi jaringan.          |
| RIR allocation comparison         | Memeriksa informasi alokasi IP.         |
| Automated regression testing      | Mendeteksi penurunan kualitas.          |
| Release manifest dan checksum     | Mempermudah verifikasi distribusi.      |
| Source freshness monitoring       | Mengawasi keterlambatan pembaruan.      |

## **Could Have — fitur advanced opsional**

Fitur ini boleh dikembangkan jika terdapat kebutuhan dan sumber yang benar-benar memberikan nilai.

| Fitur               | Pertimbangan                                                            |
| ------------------- | ----------------------------------------------------------------------- |
| MRS parser          | Berguna apabila ada rule-set yang relevan dan perlu diekstrak CIDR-nya. |
| SRS parser          | Berguna untuk memeriksa atau mengekstrak rule-set sing-box lain.        |
| DAT parser          | Berdasarkan format yang berhasil diidentifikasi.                        |
| Geofeed integration | Memperoleh klaim lokasi dari operator.                                  |
| BGP verification    | Memeriksa status pengumuman dan origin ASN.                             |
| LACeS integration   | Menandai prefix anycast.                                                |
| CAIDA / RIPE IPmap  | Analisis infrastruktur lebih lanjut.                                    |
| Web dashboard       | Mempermudah inspeksi jika kebutuhan sudah muncul.                       |

Untuk MRS dan SRS, kita tidak perlu langsung membuat parser sendiri. Gunakan tool resmi atau library yang sesuai jika memang tersedia.

## **Won't Have — sengaja tidak dibuat**

| Fitur                                        | Keputusan         |
| -------------------------------------------- | ----------------- |
| GeoIP global sebagai produk akhir            | Tidak dibuat.     |
| IPv6                                         | Tidak dibuat.     |
| Geolokasi city-level                         | Tidak dibuat.     |
| Parser universal untuk seluruh binary        | Tidak dibuat.     |
| Sistem prediksi lokasi IP menggunakan AI     | Tidak dibuat.     |
| Sistem pemetaan seluruh topologi Internet    | Tidak dibuat.     |
| Real-time global BGP analytics               | Tidak dibuat.     |
| Database proxy, VPN, residential, dan mobile | Tidak dibuat.     |
| Jaminan akurasi 100%                         | Tidak dijanjikan. |

**Mengapa pembagian ini rasional?**

Karena fitur Must secara langsung membangun produk yang dijanjikan. Should meningkatkan operasionalnya. Could memperluas kemampuan jika ada manfaat yang terbukti. Won't menjaga agar proyek tidak kehilangan fokus.

# **4. User stories dan acceptance criteria**

User story menjelaskan kebutuhan dari sudut pandang pengguna, sedangkan acceptance criteria menentukan kondisi yang harus terpenuhi agar fitur dianggap selesai.

Saya menyarankan lima user story yang sesuai dengan lima fitur MVP.

### **US-01 — Source Intake & File Detection**

**User story**

Sebagai maintainer, saya ingin memasukkan file database dari berbagai sumber dan format agar proyek dapat mengidentifikasi isi sebenarnya tanpa bergantung pada ekstensi file.

**Acceptance criteria:**

- File dapat dimasukkan melalui folder `data/inbox/`.
- Sistem menghitung checksum SHA-256.
- Sistem mendeteksi signature dan format aktual, tidak hanya membaca ekstensi.
- File ZIP dan GZIP dapat diproses dengan batas ukuran dan keamanan ekstraksi.
- Format yang didukung diarahkan ke parser yang sesuai.
- File yang tidak dikenal ditempatkan di quarantine.
- File tidak pernah dieksekusi hanya karena berasal dari hasil download.

**Contoh pengujian:** file bernama `database.dat` ternyata merupakan ZIP. Sistem harus mengenalinya sebagai arsip ZIP, bukan memaksakan parser DAT.

### **US-02 — Source Validation & Classification**

**User story**

Sebagai maintainer, saya ingin mengetahui apakah suatu file layak menjadi sumber utama, sumber pendukung, perlu ditinjau, atau harus ditolak.

**Acceptance criteria:**

- Sistem dapat memeriksa struktur dan field yang tersedia.
- Sistem mengetahui apakah data berisi IPv4, IPv6, CIDR, ASN, country mapping, atau domain.
- Sistem memeriksa metadata sumber dan tanggal dataset jika tersedia.
- Sistem mencatat status lisensi, termasuk `verified`, `restricted`, atau `unknown`.
- Sistem menghasilkan salah satu keputusan:
  - `ACCEPT_PRIMARY`
  - `ACCEPT_SUPPORT`
  - `REVIEW`
  - `REJECT`
- Setiap keputusan mempunyai alasan yang dapat dibaca.

**Contoh pengujian:** file ASN yang hanya berisi IP range dan nomor ASN tidak boleh diterima sebagai sumber geolokasi utama hanya karena nama filenya mengandung kata GeoIP.

### **US-03 — GeoIP Normalization & Reconciliation**

**User story**

Sebagai maintainer, saya ingin seluruh data sumber dinormalisasi dan dibandingkan sehingga dapat menghasilkan klasifikasi IPv4 Jepang yang konsisten.

**Acceptance criteria:**

- IPv6 tidak masuk ke pipeline output IPv4.
- Rentang IP dapat dikonversi menjadi CIDR valid.
- Record di luar country `JP` tidak masuk output.
- Prefix yang duplikat ditangani.
- Overlap yang berpotensi menimbulkan konflik terdeteksi.
- Perbandingan antarpenyedia dapat menghasilkan status `corroborated`, `single_source`, atau `conflict`.
- Data konflik tidak otomatis masuk ke rilis ketat.
- Informasi asal masing-masing record tetap terlacak.

**Contoh pengujian:** MaxMind menyatakan prefix JP, sedangkan sumber pembanding menyatakan US. Sistem menandainya sebagai konflik, bukan memasukkannya secara otomatis.

### **US-04 — Master Database & Quality Assurance**

**User story**

Sebagai maintainer, saya ingin menyimpan hasil klasifikasi dan laporan kualitas sehingga database dapat diaudit dan dibangun ulang.

**Acceptance criteria:**

- Master database memiliki skema yang konsisten.
- Setiap prefix mempunyai provenance.
- Statistik prefix, jumlah alamat, dan konflik dapat dilaporkan.
- Dataset yang sama dengan konfigurasi yang sama menghasilkan data master yang konsisten.
- Perubahan terhadap snapshot sebelumnya dapat diketahui.
- Hasil build mempunyai laporan dan histori versi.

### **US-05 — sing-box SRS Compiler**

**User story**

Sebagai pengguna sing-box, saya ingin memperoleh file `.srs` yang valid agar dapat menggunakannya dalam konfigurasi rule-set.

**Acceptance criteria:**

- Master dataset difilter sesuai kebijakan rilis.
- JSON source rule-set dihasilkan sesuai format sing-box target.
- JSON berhasil dikompilasi menggunakan compiler yang sesuai.
- File `.srs` berhasil dimuat oleh sing-box target.
- Pengujian menggunakan alamat IP yang diketahui memberikan hasil matching yang sesuai dengan isi rule-set.
- File mempunyai versi, checksum, dan changelog.

# **5. KISS dan YAGNI — bagaimana menerapkannya tanpa mengorbankan kualitas?**

Ini bagian yang menurut saya paling penting untuk memastikan seluruh rancangan tidak berubah menjadi proyek yang terlalu kompleks.

## **KISS — Keep It Simple, Stupid**

Prinsipnya bukan mengurangi validasi, melainkan menghindari implementasi yang rumit apabila terdapat solusi standar yang sudah memadai.

Contohnya:

| Kebutuhan            | Pendekatan yang disarankan   | Hindari                                   |
| -------------------- | ---------------------------- | ----------------------------------------- |
| Membaca MMDB         | Library MMDB yang terpercaya | Membuat binary reader sendiri             |
| Memproses CIDR       | Library IP address standar   | Membuat algoritma IP sendiri tanpa alasan |
| Membaca CSV          | CSV parser                   | Membangun parser CSV sendiri              |
| Mengenali format     | Signature + parser detection | Menebak format berdasarkan nama file      |
| Membandingkan sumber | Aturan deterministik         | AI untuk menentukan semua konflik         |
| Kompilasi SRS        | Compiler sing-box resmi      | Membuat compiler sendiri                  |
| Penyimpanan          | Satu master dataset          | Banyak database server tanpa kebutuhan    |

Kita tetap melakukan validasi yang ketat, tetapi implementasinya menggunakan komponen yang sudah teruji.

## **YAGNI — You Aren't Gonna Need It**

Jangan membangun fitur hanya karena mungkin dibutuhkan di masa depan.

Contohnya:

- Kita belum membutuhkan dukungan semua jenis DAT.
- Kita belum membutuhkan parser MRS jika belum ada sumber MRS yang relevan.
- Kita belum membutuhkan BGP collector sendiri.
- Kita belum membutuhkan dashboard.
- Kita belum membutuhkan database server.
- Kita belum membutuhkan sistem AI untuk prediksi lokasi.

Namun, kita tetap menyiapkan arsitektur yang memungkinkan penambahan parser atau sumber baru tanpa mengubah seluruh pipeline.

Perbedaannya:

**Extensible architecture bukan berarti harus mengimplementasikan seluruh kemungkinan sejak awal.**

Cukup buat batas yang jelas antara file detection, parser, validation, dan normalization.

# **6. Definisi keputusan penerimaan file**

Ada satu aspek yang ingin saya tetapkan secara eksplisit karena merupakan karakter khusus proyek Anda.

Sistem harus mampu menjawab pertanyaan berikut ketika menerima file baru:

**"Apakah file ini dapat memberikan informasi yang relevan untuk membangun GeoIP Japan IPv4, dan dalam kapasitas apa?"**

Keputusannya tidak boleh ambigu.

| Pertanyaan pemeriksaan                      | Hasil yang dapat dipastikan     |
| ------------------------------------------- | ------------------------------- |
| Apakah format file dikenali?                | Ya / Tidak                      |
| Apakah file dapat dibaca?                   | Ya / Tidak                      |
| Apakah struktur datanya sesuai?             | Ya / Tidak                      |
| Apakah berisi data alamat IP?               | Ya / Tidak                      |
| Apakah memiliki IPv4?                       | Ya / Tidak                      |
| Apakah mempunyai country mapping?           | Ya / Tidak                      |
| Apakah terdapat data JP?                    | Ya / Tidak                      |
| Apakah informasi sumber diketahui?          | Ya / Tidak                      |
| Apakah lisensinya mengizinkan penggunaan?   | Verified / Restricted / Unknown |
| Apakah layak menjadi sumber utama?          | Ya / Tidak / Review             |
| Apakah bermanfaat sebagai sumber pendukung? | Ya / Tidak / Review             |

Sistem dapat memastikan fakta-fakta struktural tersebut melalui pemeriksaan otomatis.

Namun, ada batas penting: sistem tidak dapat memastikan bahwa seluruh klaim lokasi geografis benar hanya berdasarkan struktur dan isi file. Kebenaran geografis tetap membutuhkan verifikasi eksternal yang memadai.

Ini bukan kelemahan desain. Justru ini pembagian tanggung jawab yang benar.

# **7. Definition of Done — kapan MVP dianggap selesai?**

Saya mengusulkan persyaratan final berikut.

## **MVP Completion Criteria**

0 dari 11 kriteria terpenuhi

0%

File sumber dapat dimasukkan secara manual melalui inbox.

File dapat diidentifikasi berdasarkan format aktualnya.

File dapat diterima, dikarantina, atau ditolak dengan alasan yang jelas.

Setidaknya satu sumber geolokasi utama dan satu sumber pembanding telah digunakan.

Data dapat difilter menjadi IPv4 dengan country code JP.

CIDR dan konflik data dapat diperiksa.

Master database menyimpan provenance dan metadata sumber.

Laporan kualitas dapat dihasilkan.

JSON rule-set dapat dikompilasi menjadi .srs.

File .srs berhasil diuji pada versi sing-box target.

Hasil build memiliki versi dan checksum.

Reset checklist

Checklist ini merupakan kriteria penerimaan proyek, bukan klaim bahwa pekerjaan tersebut sudah dilakukan.

# **8. Penilaian akhir saya terhadap rancangan ini**

Saya akan membedakan tiga hal.

| Pendekatan                    | Karakteristik                                                                                                      |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Terlalu sederhana             | Hanya mengunduh CSV, mengambil JP, dan membuat SRS tanpa validasi memadai.                                         |
| Terlalu kompleks              | Membuat sistem universal untuk seluruh format binary, BGP global, topologi Internet, AI, dan dashboard sejak awal. |
| Pendekatan yang kita tetapkan | Pipeline terfokus dengan source validation, multi-source intelligence, reconciliation, QA, dan SRS compiler.       |

Rekomendasi saya

Pendekatan ketiga adalah arah yang perlu kita gunakan.

Kita tetap memiliki standar advanced melalui komponen yang memberikan nilai langsung:

- Multi-source geolocation.
- Source inspection dan validation.
- Format-aware ingestion.
- Conflict resolution.
- Provenance.
- CIDR normalization.
- Quality assurance.
- Automated maintenance.
- sing-box compatibility testing.

Tetapi kita tidak harus memiliki semua parser binary, semua sumber routing, dan seluruh fitur analisis jaringan pada versi pertama.

**Prinsip yang perlu menjadi pedoman permanen proyek ini:**

> Build only what is necessary, but engineer everything that matters.

Maksudnya, kita membatasi jumlah fitur, tetapi tidak mengorbankan kualitas implementasi fitur yang memang diperlukan.

## **9. Keputusan yang saya sarankan untuk dikunci**

Saya menyarankan dokumen di atas dijadikan dasar **GeoIP Japan IPv4 — Product Requirements & Technical Design Specification (PRD/TDS) v1.0**.

Ada beberapa hal yang sengaja belum saya putuskan secara sepihak: bahasa pemrograman final, sumber primer dan pembanding final, kebijakan lisensi setiap sumber, serta spesifikasi perangkat. Semua itu perlu dipastikan sebelum implementasi.

Langkah berikutnya yang paling tepat adalah menerjemahkan spesifikasi ini menjadi struktur folder final, konfigurasi `sources.yaml` dan `validation.yaml`, serta rancangan modul program. Dengan demikian, kita mulai menulis kode berdasarkan keputusan teknis yang sudah jelas, bukan mengubah arsitektur setiap kali menemukan sumber database baru.