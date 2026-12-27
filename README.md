# LoaderX — CI build

Injector file-patch untuk iOS. Build + codesign dilakukan di macOS runner
GitHub Actions, jadi binary yang keluar punya signature lengkap (bukan
tambalan) dan bisa ditimpa ESign/Sideloadly.

## Cara pakai

1. Buat repo baru di GitHub (public atau private, keduanya gratis).
2. Upload semua file di folder ini ke repo tersebut, termasuk folder
   `.github/workflows/build.yml`.
3. Buka tab **Actions** → pilih **Build LoaderX IPA** → **Run workflow**.
4. Tunggu ~2-3 menit. Buka run yang selesai.
5. Download artifact **LoaderX-ipa** → isinya `LoaderX_unsigned.ipa`.
6. Sign dengan ESign seperti biasa.

## Kalau build gagal

Buka step yang merah di Actions. Log lengkapnya ada di sana.
Artifact **build-log** juga menyimpan `build/` dan `out/`.

## Konfigurasi target di device

Setelah app terpasang, isi lewat Files app:

```
On My iPhone/LoaderX/
├── config.json
└── payloads/<file pengganti>
```

`config.json`:

```json
{
  "loader_name": "LOADERX",
  "targets": [
    {
      "id": "t1",
      "display": "NAMA TAMPIL",
      "bundle": "com.bundle.id",
      "files": [
        {
          "rel": "Documents/path/relatif/file.lua",
          "payload": "file.lua",
          "sha256": ""
        }
      ]
    }
  ]
}
```

- `rel`     : path relatif terhadap Data container app target
- `payload` : nama file di folder `payloads/`
- `sha256`  : opsional, kalau diisi dan tidak cocok file TIDAK ditulis

## Yang dilakukan app

- **Scan** — resolve Data container target (scan metadata.plist, lalu MCM API)
- **Apply** — validasi path, verifikasi sha256, backup file asli, tulis
- **Restore** — balik semua dari journal, hapus file baru
- **Auto-patch** — cek tiap 3 detik, apply saat target terdeteksi
- **Kernel stage** — manual, hanya kalau `KExploit.framework` ada di bundle

## Catatan

Tanpa entitlement lintas-container, iOS menolak akses ke container app lain.
App tetap jalan dan tetap bisa patch container miliknya sendiri.
Kernel stage tidak dibundel di repo ini.
