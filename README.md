# Secure QR — Aplikasi Web Enkripsi & Dekripsi QR Code Berbasis AES-256

**Secure QR** adalah aplikasi web kriptografi berbasis browser untuk mengenkripsi pesan atau data teks sensitif menggunakan algoritma **AES-256-CBC (14 ronde, 1 layer)** yang ditulis **manual dari nol** tanpa library kriptografi eksternal, lalu mengkodekannya menjadi **QR Code**.

Ketika Secure QR Code dipindai menggunakan kamera HP atau scanner QR biasa, hasil yang muncul hanyalah teks ciphertext acak berawalan `SQR1:...` yang tidak bermakna. Pesan asli hanya dapat dibaca kembali melalui halaman **Decrypt** pada aplikasi ini dengan memasukkan **Key** yang sama seperti saat enkripsi.

---

## Daftar Isi

- [Fitur Utama](#fitur-utama)
- [Arsitektur & Metode Kriptografi (AES-256-CBC)](#arsitektur--metode-kriptografi-aes-256-cbc)
- [Cara Penggunaan](#cara-penggunaan)
- [Instalasi & Menjalankan Lokal](#instalasi--menjalankan-lokal)
- [Pengujian Otomatis (Unit & Integration Tests)](#pengujian-otomatis-unit--integration-tests)
- [Deploy ke GitHub Pages / Vercel](#deploy-ke-github-pages--vercel)
- [Teknologi & Struktur Proyek](#teknologi--struktur-proyek)

---

## Fitur Utama

- **Enkripsi ke Secure QR Code (`Encrypt`):**
  - Input plaintext bebas (UTF-8, termasuk karakter simbol & emoji) hingga **1.500 byte** dengan indikator kepadatan QR Code otomatis (*Low / Medium / High*).
  - Mendukung 2 mode kunci 256-bit: **Passphrase** (teks bebas) dan **Raw Hex (64 karakter)**.
  - Indikator kekuatan key (*entropy estimation*) serta tombol tampil/sembunyikan key.
  - Generasi gambar QR Code PNG resolusi tajam (skala integer ≥ 4 px/modul) dengan bingkai putih (*quiet zone*) agar mudah dipindai kamera maupun dibaca ulang via upload gambar.
  - Tombol **Download PNG**, **Copy Payload**, dan shortcut **Test in Decrypt Tab**.
  - **AES-256 Process Inspector:** visualisasi interaktif matriks state **4×4 heksadesimal** blok pertama dari tahap *Input*, *Initial AddRoundKey*, hingga **Ronde 1–14**.
- **Dekripsi Secure QR Code (`Decrypt`):**
  - **Auto-Load dari Tab Encrypt:** QR Code dan payload `SQR1:...` hasil enkripsi otomatis diteruskan secara langsung di dalam kode saat berpindah ke tab **Decrypt** (tanpa perlu salin-tempel manual).
  - **Upload Image:** pilih atau *drag-and-drop* file PNG/JPG/WebP dengan pratinjau gambar QR langsung di kotak unggah beserta tombol ganti/hapus gambar.
  - **Live Camera:** pemindaian QR langsung dari kamera laptop/HP, mendukung **pemilihan kamera bawaan maupun kamera USB/eksternal** (*dropdown Select Camera* & tombol *Switch Camera*), serta **snapshot otomatis** saat QR berhasil terpindai.
  - Menampilkan **Raw QR Content (Ciphertext)** dan **IV (Hex)** terlebih dahulu sebelum didekripsi.
  - Penolakan otomatis untuk QR biasa (non-`SQR1:`), key yang salah, maupun ciphertext yang dimodifikasi/rusak.
- **Tema 2 Mode (`Light` / `Dark`):**
  - Toggle langsung di header dengan penyimpanan preferensi otomatis di `localStorage` (mode **Light** untuk keterbacaan optimal di proyektor kelas, mode **Dark** untuk kenyamanan layar).
- **100% Client-Side & Offline-Ready:**
  - Seluruh proses enkripsi, dekripsi, generasi QR, dan pemindaian QR berjalan lokal di browser tanpa mengirim data ke server mana pun.

---

## Arsitektur & Metode Kriptografi (AES-256-CBC)

Aplikasi ini menerapkan **1 layer enkripsi simetris murni** menggunakan **AES-256 mode CBC** sesuai standar **NIST FIPS 197** yang diimplementasikan secara manual di [`src/crypto/aes256.ts`](src/crypto/aes256.ts).

| Parameter | Spesifikasi |
|---|---|
| Algoritma | **AES-256** (*Advanced Encryption Standard*, 1 layer) |
| Ukuran Blok | 128 bit (16 byte, matriks state 4×4 byte) |
| Ukuran Kunci | 256 bit (32 byte) |
| Jumlah Ronde | **14 ronde** (`Nk = 8`, `Nb = 4`, `Nr = 14`) |
| Mode Operasi | **CBC** (*Cipher Block Chaining*) |
| Initialization Vector (IV) | 16 byte acak (`crypto.getRandomValues`) pada setiap enkripsi |
| Padding | **PKCS#7** (kelipatan 16 byte) |
| Format Payload QR | `SQR1:<Base64(IV_16_bytes \|\| Ciphertext_bytes)>` |
| Kapasitas Plaintext | Maksimal **1.500 byte UTF-8** (rekomendasi nyaman ≤ 1.000 byte) |

### Tahapan Transformasi AES-256 (Manual)
1. **Key Expansion (`keyExpansion`):** Memperluas kunci utama 32 byte menjadi 15 *round key* (240 byte) menggunakan `RotWord`, `SubWord`, `Rcon`, serta transformasi `SubWord` tambahan khusus AES-256 pada indeks word kelipatan 8 + 4.
2. **Initial Round (Ronde 0):** `AddRoundKey` (XOR state awal dengan round key ke-0).
3. **Ronde 1 sampai 13:** `SubBytes` (substitusi S-Box 256-byte) → `ShiftRows` (geser siklik baris) → `MixColumns` (perkalian matriks pada Galois Field $GF(2^8)$ modulo polinomial `0x11b`) → `AddRoundKey`.
4. **Ronde 14 (Final):** `SubBytes` → `ShiftRows` → `AddRoundKey` (tanpa `MixColumns`).

### Normalisasi Kunci & Validasi
- **Mode Passphrase:** Passphrase UTF-8 bebas dinormalisasi menjadi tepat 32 byte (256 bit) memakai implementasi manual **SHA-256 (NIST FIPS 180-4)** di [`src/crypto/sha256.ts`](src/crypto/sha256.ts). SHA-256 hanya digunakan untuk *key sizing*, bukan sebagai layer enkripsi tambahan.
- **Mode Raw Hex (64):** Menerima tepat 64 karakter heksadesimal (32 byte) secara langsung tanpa hashing.
- **Deteksi Kunci Salah & Kerusakan Data:** Saat dekripsi, aplikasi memvalidasi awalan `SQR1:`, struktur Base64, panjang blok kelipatan 16 byte, validasi ketat **PKCS#7 unpadding**, serta **strict UTF-8 decoding**. *(Catatan akademis: karena tetap 1 layer murni tanpa layer autentikasi MAC/AEAD terpisah, modifikasi bit pada IV merupakan keterbatasan teoretis bawaan mode CBC murni).*

---

## Cara Penggunaan

### 1. Enkripsi Pesan ke Secure QR Code (`Encrypt`)
1. Buka tab **Encrypt**.
2. Ketik pesan atau data teks pada kolom **Plaintext** (maksimal 1.500 byte UTF-8).
3. Pilih mode kunci pada bagian **Key**:
   - **Passphrase:** masukkan kata sandi / kalimat rahasia bebas.
   - **Raw Hex (64):** masukkan tepat 64 karakter heksadesimal (`0-9`, `a-f`).
4. Klik tombol **Encrypt & Generate QR**.
5. Pada panel **QR Output**, Anda dapat:
   - Memindai QR langsung memakai kamera HP biasa untuk membuktikan isi QR hanya berupa ciphertext acak `SQR1:...`.
   - Klik **Download PNG** untuk menyimpan gambar QR Code.
   - Klik **Copy Payload** untuk menyalin string ciphertext.
   - Klik **Test in Decrypt Tab** untuk langsung mengirim payload ke tab Dekripsi.
   - Klik **Open Inspector** di panel **AES-256 Process Inspector** untuk melihat matriks 4×4 tiap ronde (Ronde 0–14).

### 2. Dekripsi Secure QR Code (`Decrypt`)
1. Buka tab **Decrypt** (jika baru saja mengenkripsi di tab **Encrypt**, gambar QR dan payload `SQR1:...` otomatis langsung termuat dengan status **Auto-loaded from Encrypt**).
2. Untuk menguji QR Code lain, pilih sumber input pada panel **QR Code Source**:
   - **Upload Image:** klik atau tarik file gambar QR (`.png`, `.jpg`, `.webp`) ke kotak unggah. Pratinjau gambar QR akan langsung tampil bersama status pembacaan.
   - **Live Camera:** klik **Start Camera**, arahkan QR Code ke kotak pemindai. Jika menggunakan webcam USB/eksternal, pilih perangkat kamera dari dropdown **Select Camera** atau klik **Switch Camera**. Saat QR terbaca, kamera berhenti otomatis dan menampilkan **snapshot tangkapan QR**.
3. Periksa isi mentah ciphertext (`SQR1:...`) dan IV yang terdeteksi di bagian **Raw QR Content (Ciphertext)**.
4. Pada panel **Decrypt Message (AES-256-CBC)**, pilih mode kunci yang sama (`Passphrase` atau `Raw Hex (64)`), masukkan **Key**, lalu klik **Decrypt Message**.
5. Jika key sesuai, teks asli akan muncul pada kolom **Decrypted Plaintext** dan dapat disalin dengan tombol **Copy Plaintext**.

### 3. Mengganti Tema (`Light` / `Dark`)
- Klik tombol **Light** / **Dark** di pojok kanan atas header untuk beralih antara mode terang dan mode gelap kapan saja.

---

## Instalasi & Menjalankan Lokal

### Prasyarat
- **Node.js** versi 20 atau lebih baru
- **npm** versi 10 atau lebih baru

### Langkah Instalasi

```bash
# 1. Clone repository
git clone https://github.com/roniakbarr16/Secure-QR.git
cd Secure-QR

# 2. Install dependensi
npm install

# 3. Jalankan development server (http://localhost:5173)
npm run dev
```

### Perintah Lainnya

```bash
# Menjalankan seluruh unit & integration tests
npm test

# Menjalankan build produksi (output di folder dist/)
npm run build

# Pratinjau hasil build produksi secara lokal
npm run preview
```

---

## Pengujian Otomatis (Unit & Integration Tests)

Proyek ini dilengkapi **39 pengujian otomatis** (Vitest + Testing Library) yang dapat dijalankan lewat `npm test`:

- **`src/crypto/__tests__/aes256.test.ts`:** Verifikasi bit-per-bit terhadap *test vector* resmi **NIST FIPS 197 Appendix C.3** (AES-256 encrypt & decrypt: `8ea2b7ca516745bfeafc49904b496089`), validasi 16 snapshot *round trace* 4×4, pengujian batas blok PKCS#7 (0, 15, 16, 17, 32 byte), round-trip UTF-8/emoji, dan penolakan kunci salah.
- **`src/crypto/__tests__/sha256.test.ts`:** Verifikasi terhadap *test vector* resmi **NIST FIPS 180-4**, normalisasi passphrase UTF-8, validasi Raw Hex 64 karakter, dan estimasi kekuatan key.
- **`src/crypto/__tests__/payload.test.ts`:** Pengujian codec `SQR1:`, batas kapasitas 1.500 byte UTF-8 (termasuk multi-byte Unicode), penolakan QR biasa non-`SQR1:`, penolakan kunci salah, dan penolakan ciphertext yang dimodifikasi.
- **`src/qr/__tests__/qrCodec.test.ts`:** Pengujian generasi QR PNG hingga kepadatan penuh 1.500 byte serta verifikasi *round-trip* dekode `PNG → jsQR`.
- **`src/components/__tests__/EncryptDecryptFlow.test.tsx`:** Pengujian integrasi antarmuka lengkap (toggle Light/Dark, alur Encrypt → Inspector → Decrypt, error key salah & QR non-SQR1, pratinjau upload gambar, pemilihan kamera eksternal, dan snapshot Live Camera).

---

## Deploy ke GitHub Pages / Vercel

Konfigurasi [`vite.config.ts`](vite.config.ts) sudah menggunakan `base: './'`, sehingga hasil build statis (`dist/`) dapat langsung dideploy tanpa backend:

- **Vercel / Netlify:** hubungkan repository GitHub ini → Build Command `npm run build` → Output Directory `dist`.
- **GitHub Pages:** jalankan `npm run build` dan publikasikan folder `dist/` melalui GitHub Actions / Pages.
- Deployment pada GitHub Pages atau Vercel otomatis menyediakan **HTTPS**, sehingga fitur **Live Camera** langsung berfungsi pada laptop maupun perangkat mobile.

---

## Teknologi & Struktur Proyek

- **Frontend:** React 19, TypeScript, Vite, Lucide Icons
- **QR Engine (Offline):** `qrcode` (generator PNG), `jsqr` (dekoder gambar & frame kamera)
- **Testing:** Vitest, React Testing Library, jsdom
- **Kriptografi:** Implementasi manual murni TypeScript (nol library kripto eksternal)

```text
Secure-QR/
├── index.html
├── package.json
├── vite.config.ts
├── vitest.config.ts
├── tsconfig.json
└── src/
    ├── main.tsx
    ├── App.tsx
    ├── styles.css
    ├── crypto/
    │   ├── aes256.ts           # AES-256-CBC manual (NIST FIPS 197) + 14-round trace
    │   ├── sha256.ts           # SHA-256 manual (NIST FIPS 180-4) untuk key sizing passphrase
    │   ├── keyUtils.ts         # Konversi hex/byte, derivasi key 256-bit, kekuatan key
    │   ├── payload.ts          # Codec SQR1:<Base64(IV||CT)> & validasi ketat PKCS#7 + UTF-8
    │   └── __tests__/
    ├── qr/
    │   ├── qrCodec.ts          # Generator QR PNG (integer scaling) & dekoder jsQR offline
    │   └── __tests__/
    ├── components/
    │   ├── EncryptTab.tsx      # Halaman Enkripsi & generasi QR
    │   ├── DecryptTab.tsx      # Halaman Dekripsi (Auto-Load, Upload Image, Multi-Camera Live)
    │   ├── AesTraceModal.tsx   # Inspektor matriks state 4×4 (Ronde 0–14)
    │   ├── QrCard.tsx          # Kartu pratinjau QR PNG + Download/Copy/Handoff
    │   └── __tests__/
    └── test/
        ├── setup.ts
        └── smoke.test.tsx
```
