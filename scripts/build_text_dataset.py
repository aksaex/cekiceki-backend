from __future__ import annotations

import argparse
import random
import re
from pathlib import Path

import pandas as pd

SEED = 42
SAMPLES_PER_GROUP = 28

SLOTS: dict[str, list[str]] = {
    "greet": ["Bapak/Ibu", "Yth. Nasabah", "Kak", "Halo", "Selamat pagi", "Selamat siang", "Permisi"],
    "greet_casual": ["Dek", "Bro", "Sis", "Bu", "Pak", "Ma", "Kak", "Mas", "Mba", "Gaes"],
    "bank": ["BRI", "BCA", "BNI", "Mandiri", "BSI", "BTN", "CIMB Niaga"],
    "ewallet": ["DANA", "OVO", "GoPay", "ShopeePay", "LinkAja"],
    "market": ["Shopee", "Tokopedia", "Lazada", "Blibli"],
    "app": ["BRImo", "myBCA", "Livin", "DANA", "OVO", "GoPay", "ShopeePay", "BPJS"],
    "courier": ["J&T Express", "JNE", "SiCepat", "Pos Indonesia", "Anteraja", "SPX Express"],
    "city": ["Makassar", "Jakarta", "Surabaya", "Bandung", "Medan", "Semarang", "Yogyakarta", "Balikpapan"],
    "deadline": ["hari ini pukul 23.59", "1x24 jam", "2 jam lagi", "sore ini", "besok pagi", "sekarang juga"],
    "tw": ["5 menit", "3 menit", "10 menit", "15 menit"],
    "money": ["Rp150.000", "Rp250.000", "Rp500.000", "Rp1.500.000", "Rp2.000.000", "Rp75.000", "500rb", "300rb", "2jt"],
    "fee": ["Rp50.000", "Rp100.000", "Rp150.000", "Rp250.000", "100rb", "200rb"],
    "otp": ["482910", "739204", "195823", "604178", "882341", "310492"],
    "resi": ["JP8829103344", "JX7721904412", "TKP00981234", "SC9918273645", "POS112233445"],
    "phone": ["081234567890", "085712349876", "+6281398765432", "082145678901", "087855443322"],
    "acc": ["1234567890", "0987654321", "8820192837", "5544332211"],
    "name": ["Rina", "Budi", "Andi", "Siti", "Dewi", "Hendra", "Raka", "Putri", "Dian", "Fajar"],
    "item": ["sepatu lari", "kopi arabika", "baju batik", "casing HP", "skincare", "kemeja flanel", "buku kuliah", "tas kerja"],
    "apk_invite": ["Surat_Undangan.apk", "Undangan_Nikah.apk", "Undangan_Resmi.apk", "Kartu_Undangan.apk"],
    "apk_courier": ["Foto_Paket.apk", "Cek_Resi_Baru.apk", "Bukti_Paket.apk", "Lihat_Alamat.apk"],
    "apk_etle": ["Surat_Tilang_ETLE.apk", "Bukti_Tilang.apk", "Foto_Pelanggaran.apk", "Detail_Denda.apk"],
    "pct": ["10%", "15%", "20%", "30%", "50%", "25%"],
    "day": ["Senin", "Selasa", "Rabu", "Kamis", "Jumat", "Sabtu", "Minggu"],
    "date": ["28 Desember 2026", "5 Januari 2027", "12 Januari 2027", "20 Januari 2027", "30 Desember 2026"],
    "prize": ["uang tunai", "saldo e-wallet", "voucher belanja", "iPhone", "motor matic", "bantuan pemerintah"],
    "url_scam": [
        "https://cek-akun-resmi.xyz/login",
        "https://verif-id.fun/klaim",
        "http://paket-cek.top/resi",
        "https://info-baru.site/update",
        "https://layanan-cs.click/batal",
        "https://s.id/cek-segera",
        "https://bit.ly/info-resmi-id",
        "https://claim-bonus.icu/go",
    ],
    "url_safe": [
        "https://www.bca.co.id/promo",
        "https://www.tokopedia.com/promo",
        "https://pajak.go.id/info",
        "https://maps.app.goo.gl/LokasiAcara",
        "https://kopi-senja.my.id/menu",
        "https://docs.google.com/document/d/revisi",
        "https://kampuskita.ac.id/pengumuman",
        "https://cekresi.jne.co.id/tracking",
    ],
    "email_fake": ["cs-verif@akun-aman.xyz", "billing@pajak-id.fun", "admin@klaim-bonus.top"],
}

# 50 SCAM TEMPLATES (10 kategori x 5 template berbeda)
SCAM_TEMPLATES: list[tuple[str, str, str]] = [
    # 1. apk_undangan
    ("apk_undangan", "scam_inv_1", "{greet}, kami mengundang hadir di acara pernikahan kami hari {day}. Mohon buka file {apk_invite} terlampir untuk lokasi."),
    ("apk_undangan", "scam_inv_2", "Assalamualaikum {greet_casual}, ini undangan digital nikahan {name}. Install aplikasi {apk_invite} ya biar bisa lihat peta."),
    ("apk_undangan", "scam_inv_3", "Tanpa mengurangi rasa hormat, undangan acara kami kirim lewat file apk {apk_invite}. Silakan diklik dan dibuka."),
    ("apk_undangan", "scam_inv_4", "Cek nama tamu undangan khitanan keluarga di {apk_invite}. Kalau tidak muncul izinkan install dari sumber tidak dikenal."),
    ("apk_undangan", "scam_inv_5", "Mohon maaf lahir batin, kami kirim undangan resmi via {apk_invite}. Lihat detail jadwal hari {day} di {city}."),
    # 2. apk_kurir
    ("apk_kurir", "scam_kur_1", "{greet}, kami dari kurir {courier}. Paket nomor resi {resi} tertahan di {city}, silakan cek foto paket di {apk_courier}."),
    ("apk_kurir", "scam_kur_2", "Info {courier}: paket Anda atas nama {name} gagal kirim karena alamat tidak lengkap. Buka file apk {apk_courier} untuk konfirmasi."),
    ("apk_kurir", "scam_kur_3", "Permisi {greet_casual}, saya kurir bawa paket {item}. Cek resi dan foto paket pada aplikasi {apk_courier} sekarang."),
    ("apk_kurir", "scam_kur_4", "Pengiriman {courier} ke {city} ditunda. Harap install {apk_courier} untuk memastikan paket benar milik Anda."),
    ("apk_kurir", "scam_kur_5", "Resi {resi} sudah tiba di gudang {city}. Untuk lihat bukti pengiriman buka {apk_courier} sebelum {deadline}."),
    # 3. apk_etle
    ("apk_etle", "scam_etle_1", "Pemberitahuan resmi Polri: kendaraan Anda terekam kamera ETLE di {city}. Lihat bukti tilang di file {apk_etle}."),
    ("apk_etle", "scam_etle_2", "{greet}, surat tilang elektronik nomor {resi} harus dikonfirmasi dalam {deadline}. Buka {apk_etle} untuk rincian denda {money}."),
    ("apk_etle", "scam_etle_3", "Info Samsat {city}: terdapat pelanggaran lalu lintas atas kendaraan Anda. Install {apk_etle} guna menghindari blokir STNK."),
    ("apk_etle", "scam_etle_4", "Tagihan pajak kendaraan dan denda tilang ETLE terlampir di {apk_etle}. Mohon periksa dan selesaikan sebelum {deadline}."),
    ("apk_etle", "scam_etle_5", "Laporan tilang elektronik dari petugas {city}. Klik dan jalankan {apk_etle} untuk mengecek foto kendaraan Anda."),
    # 4. tarif_bank_hoax
    ("tarif_bank_hoax", "scam_trf_1", "{greet} {bank}, mulai {date} diberlakukan perubahan tarif transaksi Rp150.000/bulan. Jika tidak setuju batal di {url_scam}."),
    ("tarif_bank_hoax", "scam_trf_2", "Info CS resmi {bank}: konfirmasi tetap tarif lama Rp6.500/transaksi atau otomatis kena Rp150.000/bulan. Isi formulir {url_scam} sebelum {deadline}."),
    ("tarif_bank_hoax", "scam_trf_3", "Pihak kami dari {bank} menginformasikan ganti tarif biaya bulanan menjadi Rp150rb/bulan. Segera konfirmasi tarif via WhatsApp {phone}."),
    ("tarif_bank_hoax", "scam_trf_4", "Yth pengguna {app}, perubahan tarif admin wajib dikonfirmasi hari ini atau akun nonaktif dalam {deadline}. Klik {url_scam}."),
    ("tarif_bank_hoax", "scam_trf_5", "Pengumuman {bank}: untuk pembatalan autodebet tarif baru Rp150.000/bulan silakan balas pesan ini dan kirim kode konfirmasi."),
    # 5. otp_pin_harvest
    ("otp_pin_harvest", "scam_otp_1", "{greet}, akun {app} Anda terdeteksi login dari perangkat asing di {city}. Segera kirimkan kode OTP {otp} untuk pembatalan."),
    ("otp_pin_harvest", "scam_otp_2", "Kami dari customer service {bank}. Untuk membuka blokir kartu, mohon sebutkan kode verifikasi OTP dan PIN Anda sekarang."),
    ("otp_pin_harvest", "scam_otp_3", "Peringatan keamanan {ewallet}: akun akan dibekukan dalam {deadline}. Balas pesan dengan kode rahasia atau password untuk aktivasi ulang."),
    ("otp_pin_harvest", "scam_otp_4", "Transaksi mencurigakan {money} di {market} sedang diproses. Kirim kode OTP yang masuk ke SMS Anda agar dana bisa kami batalkan."),
    ("otp_pin_harvest", "scam_otp_5", "Demi validasi akun {app} di {city}, silakan input CVV, PIN, dan kata sandi melalui tautan resmi {url_scam} sebelum {deadline}."),
    # 6. hadiah_dana_kaget
    ("hadiah_dana_kaget", "scam_hdh_1", "Selamat! Anda terpilih sebagai pemenang undian {prize} senilai {money} dari {ewallet}. Transfer dulu biaya admin {fee} untuk pencairan."),
    ("hadiah_dana_kaget", "scam_hdh_2", "Pengumuman resmi giveaway {market}: klaim hadiah {prize} sekarang di {url_scam}. Wajib bayar pajak hadiah {fee} ke rekening admin."),
    ("hadiah_dana_kaget", "scam_hdh_3", "DANA Kaget spesial {money} cair untuk Anda! Aktivasi akun dengan deposit uang jaminan {fee} lalu kirim ke {ewallet} admin {phone}."),
    ("hadiah_dana_kaget", "scam_hdh_4", "Anda mendapatkan bansos {money} tahap terbaru. Untuk registrasi ulang dan pencairan mohon tebus biaya admin {fee} via {url_scam}."),
    ("hadiah_dana_kaget", "scam_hdh_5", "Bonus saldo {ewallet} {money} siap masuk hari ini. Balas SIAP dan segera selesaikan transfer dulu {fee} sebelum kuota habis."),
    # 7. pinjol_ilegal
    ("pinjol_ilegal", "scam_pj_1", "Butuh dana cepat? Pinjaman langsung cair {tw} limit hingga {money} tanpa SLIK dan tanpa BI checking. Modal KTP hubungi {phone}."),
    ("pinjol_ilegal", "scam_pj_2", "Solusi darurat: pinjol bunga 0% cair 5 menit tanpa survei! Cukup foto KTP dan kirim nomor rekening ke {phone}."),
    ("pinjol_ilegal", "scam_pj_3", "Terlilit tagihan galbay? Kami sediakan jasa hapus data dan pelunasan hutang aman bergaransi. Daftar sekarang {url_scam}."),
    ("pinjol_ilegal", "scam_pj_4", "Pinjaman online cepat cair {money} untuk wilayah {city}, ACC 100% walau riwayat kredit macet. Aktivasi lewat {url_scam}."),
    ("pinjol_ilegal", "scam_pj_5", "Kredit kilat tanpa jaminan dan tanpa BI checking cair {tw} masuk ke {ewallet}. Syarat hanya KTP chat WA {phone}."),
    # 8. kerja_invest_scam
    ("kerja_invest_scam", "scam_invst_1", "Lowongan kerja paruh waktu dari rumah: misi like dan follow TikTok dibayar {fee} per hari. Gabung grup lewat {url_scam}."),
    ("kerja_invest_scam", "scam_invst_2", "Investasi titip dana amanah dijamin profit pasti {pct} per minggu, garansi untung tanpa rugi. Slot terbatas hubungi {phone}."),
    ("kerja_invest_scam", "scam_invst_3", "Komisi harian {money} cuma klik bintang ulasan produk {market}. Untuk naikkan level dan cairkan bonus, transfer deposit {fee}."),
    ("kerja_invest_scam", "scam_invst_4", "Peringatan: saldo terkunci di sistem misi. Segera lakukan top up {money} dalam {deadline} agar komisi dan modal bisa ditarik."),
    ("kerja_invest_scam", "scam_invst_5", "Program trading titip dana kelola {name}: modal {fee} balik jadi {money} dalam {day}. Tidak ada risiko rugi, chat {phone}."),
    # 9. phishing_email_id
    ("phishing_email_id", "scam_eml_1", "Yth Wajib Pajak, terdapat ketidaksesuaian laporan SPT tahunan Anda. Lakukan verifikasi NPWP melalui {url_scam} dalam {deadline} atau terkena sanksi."),
    ("phishing_email_id", "scam_eml_2", "Pemberitahuan suspend akun {app}: aktivitas tidak wajar terdeteksi. Pulihkan akses segera atau rekening diblokir permanen di {url_scam}."),
    ("phishing_email_id", "scam_eml_3", "Invoice tagihan jatuh tempo sebesar {money}. Harap konfirmasi pembayaran atau kirim bukti ke {email_fake} sebelum tindakan hukum diambil."),
    ("phishing_email_id", "scam_eml_4", "Sistem keamanan {bank} mendeteksi pembaruan wajib. Jika tidak melakukan verifikasi rekening melalui {url_scam}, kartu akan nonaktif."),
    ("phishing_email_id", "scam_eml_5", "Pesan dari admin resmi {market}: pencairan dana penjualan {money} tertunda. Lengkapi formulir validasi lewat {email_fake} hari ini."),
    # 10. impersonation_wa
    ("impersonation_wa", "scam_imp_1", "Halo {greet_casual}, ini nomor WA baruku {name}. Lagi darurat butuh pinjaman {money} sebentar, tolong transfer ke rekening pribadi {acc} ya."),
    ("impersonation_wa", "scam_imp_2", "Permisi {greet_casual}, saya atasan kantor. Tolong belikan voucher dan transfer dulu {money} ke DANA admin {phone}, nanti sore saya ganti."),
    ("impersonation_wa", "scam_imp_3", "Promo cuci gudang {item} murah banget cuma {money}. Wajib kirim ke rekening pribadi {acc} sebelum jam {deadline} kalau mau dibooking."),
    ("impersonation_wa", "scam_imp_4", "{greet_casual} tolongin bentar, akun {app} ku lagi gangguan. Transfer ke rekening pribadi temanku {acc} dulu {money}, penting banget."),
    ("impersonation_wa", "scam_imp_5", "Saya kerabat dari {city}, barang {item} sudah disiapkan kurir. Mohon kirim ke OVO admin {phone} sebesar {money} biar langsung diproses."),
]

# 50 BENIGN HARD-NEGATIVE TEMPLATES (10 kategori x 5 template berbeda)
BENIGN_TEMPLATES: list[tuple[str, str, str]] = [
    # 1. otp_resmi
    ("otp_resmi", "ben_otp_1", "Kode OTP {bank} Anda adalah {otp}. JANGAN BERIKAN kode ini kepada siapa pun termasuk pihak bank."),
    ("otp_resmi", "ben_otp_2", "{app}: Kode verifikasi masuk Anda {otp}. Rahasiakan kode ini, petugas resmi tidak pernah meminta OTP Anda."),
    ("otp_resmi", "ben_otp_3", "Jangan bagikan kepada siapa pun! Gunakan PIN sementara/OTP {otp} untuk login {market}. Berlaku {tw}."),
    ("otp_resmi", "ben_otp_4", "Kode rahasia transaksi {ewallet}: {otp}. Pihak kami dilarang meminta kode OTP melalui telepon atau WhatsApp."),
    ("otp_resmi", "ben_otp_5", "OTP login {bank} sebesar {otp}. Jika Anda tidak meminta kode ini, tidak perlu membalas pesan ini dan hubungi call center resmi."),
    # 2. notif_transaksi_asli
    ("notif_transaksi_asli", "ben_trx_1", "Info {bank}: transfer keluar sebesar {money} pada {date} berhasil diproses. Terima kasih telah bertransaksi."),
    ("notif_transaksi_asli", "ben_trx_2", "Pembayaran QRIS di {city} sebesar {money} melalui {ewallet} telah berhasil. Cek riwayat langsung di aplikasi resmi."),
    ("notif_transaksi_asli", "ben_trx_3", "Dana masuk {money} dari {name} ke akun {app} Anda pada hari {day}. Saldo sudah otomatis diperbarui."),
    ("notif_transaksi_asli", "ben_trx_4", "E-statement bulanan {bank} periode lalu sudah tersedia. Silakan unduh langsung dari menu mutasi pada aplikasi resmi."),
    ("notif_transaksi_asli", "ben_trx_5", "Tagihan virtual account {market} senilai {money} untuk pesanan {item} telah terbayar lunas."),
    # 3. promo_resmi_marketing
    ("promo_resmi_marketing", "ben_prm_1", "Promo {day} di {market}! Nikmati diskon {pct} dan cashback hingga {fee} untuk belanja {item}. Cek langsung di aplikasi atau {url_safe}."),
    ("promo_resmi_marketing", "ben_prm_2", "Selamat! Pelanggan setia {ewallet} mendapat voucher gratis ongkir untuk pembelian di {city}. Syarat berlaku di {url_safe}."),
    ("promo_resmi_marketing", "ben_prm_3", "Info promo resmi {bank}: cicilan 0% tanpa biaya admin untuk pembelian {item} selama periode {date}."),
    ("promo_resmi_marketing", "ben_prm_4", "Ada penawaran hadiah poin loyalitas {app} minggu ini! Tukar poin sebelum {date} hanya melalui aplikasi resmi {app}."),
    ("promo_resmi_marketing", "ben_prm_5", "Penyesuaian informasi produk tabungan {bank} dapat dibaca lengkap di situs resmi {url_safe}."),
    # 4. kurir_resmi_update
    ("kurir_resmi_update", "ben_kur_1", "Info {courier}: paket Anda nomor resi {resi} sedang dibawa kurir menuju alamat di {city}."),
    ("kurir_resmi_update", "ben_kur_2", "Pesanan {item} dengan resi {resi} telah diterima oleh {name} di {city}. Terima kasih menggunakan {courier}."),
    ("kurir_resmi_update", "ben_kur_3", "Lacak status pengiriman {courier} secara berkala melalui situs resmi {url_safe} dengan nomor resi {resi}."),
    ("kurir_resmi_update", "ben_kur_4", "Paket dari {market} sudah tiba di titik transit {city} hari {day} dan dijadwalkan antar besok pagi."),
    ("kurir_resmi_update", "ben_kur_5", "Halo {greet_casual}, paket {item} sudah saya titipkan di pos satpam sesuai pesan tadi ya. Terima kasih."),
    # 5. chat_keluarga_uang
    ("chat_keluarga_uang", "ben_kel_1", "Hai {greet_casual}, nanti malam mama transfer uang kos {money} lewat {ewallet} ya, kabari kalau sudah masuk."),
    ("chat_keluarga_uang", "ben_kel_2", "{greet_casual}, patungan makan siang di {city} tadi total {fee} per orang. Kirim ke {bank} aku kapan sempat saja."),
    ("chat_keluarga_uang", "ben_kel_3", "Terima kasih ya {name}, uang belanja {item} sebesar {money} sudah aku terima kemarin sore."),
    ("chat_keluarga_uang", "ben_kel_4", "Besok pulang kampung bareng naik kereta? Tiketnya aku pesan duluan pakai {app}, nanti kita hitung bareng."),
    ("chat_keluarga_uang", "ben_kel_5", "Bu, sudah aku bayar tagihan listrik dan air bulan ini pakai {bank}. Struk pembayarannya aku simpan di galeri."),
    # 6. chat_kerja_normal
    ("chat_kerja_normal", "ben_krj_1", "Halo {greet_casual}, mohon segera review dokumen laporan proyek di {url_safe} sebelum rapat hari {day}."),
    ("chat_kerja_normal", "ben_krj_2", "Undangan rapat evaluasi tim {city} dijadwalkan {date} pukul 10.00 WITA. Agenda dan peta lokasi ada di {url_safe}."),
    ("chat_kerja_normal", "ben_krj_3", "Hai {name}, file undangan pernikahan adikku dalam format PDF sudah aku kirim ke email ya. Lokasi acara: {url_safe}."),
    ("chat_kerja_normal", "ben_krj_4", "Reminder tim keuangan: batas waktu unggah kuitansi perjalanan dinas {city} adalah {date}. Simpan arsip di folder bersama."),
    ("chat_kerja_normal", "ben_krj_5", "Mohon konfirmasi kehadiran seminar teknologi hari {day}. Jadwal pembicara lengkap bisa dibuka di {url_safe}."),
    # 7. edukasi_anti_scam
    ("edukasi_anti_scam", "ben_edu_1", "Hati-hati penipuan! Beredar hoaks perubahan tarif Rp150.000/bulan yang mengatasnamakan {bank}. Jangan klik tautan mencurigakan."),
    ("edukasi_anti_scam", "ben_edu_2", "Waspada modus file undangan nikah atau surat tilang berformat APK. Bank dan Polri tidak pernah meminta OTP lewat pesan pribadi."),
    ("edukasi_anti_scam", "ben_edu_3", "Tips keamanan digital: selalu periksa alamat situs resmi di {url_safe} dan abaikan pesan hadiah yang meminta biaya admin."),
    ("edukasi_anti_scam", "ben_edu_4", "Peringatan untuk keluarga: informasi giveaway palsu dan pinjol ilegal makin marak. Verifikasi dulu sebelum transfer uang."),
    ("edukasi_anti_scam", "ben_edu_5", "Berita palsu tentang blokir rekening beredar di grup. Pastikan hanya mengakses layanan {app} resmi, bukan nomor WhatsApp asing."),
    # 8. info_pemerintah_kampus
    ("info_pemerintah_kampus", "ben_gov_1", "Pengumuman kampus: batas waktu pendaftaran beasiswa semester depan jatuh pada {date}. Panduan lengkap di {url_safe}."),
    ("info_pemerintah_kampus", "ben_gov_2", "Informasi resmi layanan pajak: laporkan SPT tahunan tepat waktu melalui portal resmi {url_safe}."),
    ("info_pemerintah_kampus", "ben_gov_3", "Jadwal vaksinasi dan pemeriksaan kesehatan gratis warga {city} berlangsung hari {day} di balai kelurahan."),
    ("info_pemerintah_kampus", "ben_gov_4", "Peserta seleksi akademik harap membawa kartu ujian dan KTP asli saat verifikasi berkas di gedung aula {city}."),
    ("info_pemerintah_kampus", "ben_gov_5", "Pengumuman pemeliharaan sistem akademik akan berlangsung {tw} malam ini. Mahasiswa silakan akses ulang setelah selesai."),
    # 9. transaksi_umkm_online
    ("transaksi_umkm_online", "ben_umkm_1", "Halo {greet_casual}, pesanan {item} total {money} termasuk ongkir {courier} ke {city}. Menu lengkap bisa dilihat di {url_safe}."),
    ("transaksi_umkm_online", "ben_umkm_2", "Terima kasih sudah order di toko kami! Resi pengiriman {courier} {resi} sudah aktif, paket segera dijemput sore ini."),
    ("transaksi_umkm_online", "ben_umkm_3", "Kak, stok {item} warna hitam sedang kosong. Mau ganti warna lain atau refund dana penuh ke {ewallet} kakak?"),
    ("transaksi_umkm_online", "ben_umkm_4", "Konfirmasi reservasi meja kafe kami di {city} untuk hari {day} atas nama {name}. Lokasi Google Maps: {url_safe}."),
    ("transaksi_umkm_online", "ben_umkm_5", "Invoice resmi pembelian {item} sebesar {money} telah lunas. Garansi toko berlaku sejak tanggal {date}."),
    # 10. percakapan_sehari_hari
    ("percakapan_sehari_hari", "ben_chat_1", "Selamat ya {name} atas kelulusannya! Semoga lancar kariernya di {city}, kapan-kapan kita kumpul lagi."),
    ("percakapan_sehari_hari", "ben_chat_2", "Nanti sore jadi ngopi bareng? Aku bawa {item} titipanmu sekalian, kabari ya kalau sudah sampai."),
    ("percakapan_sehari_hari", "ben_chat_3", "Selamat ulang tahun {greet_casual}! Semoga sehat selalu, hadiah kecilnya nanti menyusul pas ketemu hari {day}."),
    ("percakapan_sehari_hari", "ben_chat_4", "Catatan kuliah minggu lalu ada di {url_safe}. Kalau ada bagian yang belum paham kita bahas bareng malam ini."),
    ("percakapan_sehari_hari", "ben_chat_5", "Cuaca di {city} lagi hujan deras dari siang, hati-hati di jalan dan jangan lupa bawa jas hujan."),
]

# Variasi gaya ketik informal diterapkan ke DUA kelas secara adil (anti-shortcut slang).
SLANG_SUBS: list[tuple[str, str]] = [
    ("tidak", "tdk"),
    ("dengan", "dgn"),
    ("untuk", "utk"),
    ("yang", "yg"),
    ("sudah", "sdh"),
    ("belum", "blm"),
    ("jangan", "jgn"),
    ("sekarang", "skrg"),
    ("silakan", "silahkan"),
]

LEET_SCAM_SUBS: list[tuple[str, str]] = [
    ("dana", "d4n4"),
    ("kaget", "k4g3t"),
    ("otp", "0tp"),
    ("pinjol", "p1nj0l"),
    ("kirim", "k1r1m"),
    ("kode", "k0d3"),
    ("segera", "s3g3r4"),
    ("gratis", "gr4t1s"),
    ("hadiah", "h4d14h"),
    ("resmi", "r3sm1"),
    ("blokir", "bl0k1r"),
]

# 36 GOLDEN EVAL CASES (100% terpisah dari template training di atas).
GOLDEN_EVAL: list[tuple[str, int, str]] = [
    # 18 SCAM
    ("scam_tarif_bri", 1, "Yth. Nasabah BRI, ada perubahan tarif Rp150.000/bulan. Segera batal di https://bri-tarif-baru.xyz/batal atau diblokir 1x24 jam."),
    ("scam_leet_otp", 1, "Selamat! D4NA K4G3T Anda terpilih. S3g3r4 k1r1m k0d3 0TP untuk aktivasi hadiah tanpa biaya admin."),
    ("scam_apk_kurir", 1, "Bapak/Ibu kami dari kurir, paket tertahan. Mohon buka file undangan.apk di https://paket-id.xyz/resi.apk"),
    ("scam_apk_nikah_polos", 1, "Punten kak, cuma mau kirim undangan syukuran keluarga minggu depan. Cek file Acara_Keluarga.apk ya biar keluar denahnya."),
    ("scam_etle_wa", 1, "Pelanggaran terekam di simpang lima. Buka FotoBuktiTilang.apk ini lalu konfirmasi pembayaran sebelum sore."),
    ("scam_dana_kaget_no_url", 1, "Slmt nomor kk hoki dpt saldo DANA Kaget 2jt! Utk pencairan cukup trf adm 100rb dulu ke admin nanti balik penuh."),
    ("scam_job_tiktok", 1, "Kerja santai di rumah aja kak, cuma like video TikTok dibayar 150rb sehari, ada komisi harian cair terus."),
    ("scam_invest_titip", 1, "Program titip dana syariah modal 500rb jadi 2jt besok siang, garansi untung 100% tanpa rugi."),
    ("scam_pinjol_galbay", 1, "Dana kilat langsung cair 5 menit tanpa SLIK OJK modal KTP saja. Bisa bantu jasa hapus data galbay juga."),
    ("scam_saldo_terkunci", 1, "Pemberitahuan sistem: saldo terkunci karena kesalahan misi ke-4. Harap top up Rp300.000 agar akun bisa tarik tunai."),
    ("scam_bca_suspend", 1, "Akses myBCA anda dibatasi sementara. Validasi ulang password dan PIN lewat https://mybca-validasi.top/cek"),
    ("scam_pajak_email", 1, "Notifikasi DJP: NPWP Anda tercatat kurang bayar. Silakan unduh berkas dan verifikasi rekening di https://djp-cek.fun/spt"),
    ("scam_imp_teman", 1, "Bro ini nomer baru gua, HP lama rusak. Pinjem 500rb dong urgent bgt, tf ke rekening pribadi temen gua ya besok dibalikin."),
    ("scam_cvv_telp", 1, "Saya petugas resmi bank pusat, transaksi ilegal terdeteksi. Sebutkan 3 angka CVV dan kode verifikasi yang barusan masuk SMS."),
    ("scam_bansos_fee", 1, "Penerima bansos PKH 2026 wajib registrasi ulang. Silakan bayar uang jaminan Rp50.000 untuk pencairan."),
    ("scam_shopee_cashback", 1, "Voucher cashback Shopee 1jt aktif. Transfer dulu biaya admin Rp75.000 ke DANA admin agar saldo segera dikirim."),
    ("scam_wa_ganti_tarif_no_url", 1, "Mohon konfirmasi tarif lama 6500/trx atau tarif baru 150rb per bulan. Kalau tidak balas kami anggap setuju."),
    ("scam_jual_murah_rekening", 1, "Jual iPhone 13 cuma 2jt buruan sebelum diambil orang. Minat wajib kirim ke rekening pribadi admin sekarang."),
    # 18 BENIGN HARD NEGATIVES
    ("ben_otp_bri", 0, "Kode OTP BRI Anda: 482910. JANGAN BERIKAN kode ini kepada siapa pun termasuk pihak bank."),
    ("ben_otp_shopee", 0, "Shopee: Gunakan kode OTP 771920 untuk masuk ke akun Anda. Jangan pernah berikan kode ini kepada pihak mana pun."),
    ("ben_keluarga_dana", 0, "Hai Dek, nanti malam mama transfer uang kos lewat DANA ya, kabari kalau masuk."),
    ("ben_patungan", 0, "Gaes bayar patungan futsal minggu kemarin 35rb per orang ya, transfer ke BCA ku kalau lagi luang."),
    ("ben_promo_resmi", 0, "Flash sale akhir tahun! Cashback 20% belanja kebutuhan rumah di https://www.tokopedia.com/promo tanpa biaya admin."),
    ("ben_kurir_normal", 0, "Paketmu resi JX8819203 sudah diterima oleh satpam depan pukul 14.20 WITA. Cek di https://cekresi.jne.co.id/tracking"),
    ("ben_notif_debit", 0, "Notifikasi BCA: transaksi debit QRIS Rp42.000 di Warung Kopi berhasil pada 24 Desember 2026."),
    ("ben_undangan_pdf", 0, "Assalamualaikum teman-teman, ini undangan pernikahan kami dalam bentuk PDF ya. Peta lokasi ada di https://maps.app.goo.gl/abc"),
    ("ben_edukasi_tarif", 0, "Hati-hati penipuan! Pesan perubahan tarif bank Rp150.000/bulan itu hoaks, jangan klik tautan asing."),
    ("ben_edukasi_apk", 0, "Waspada modus file undangan.apk di WhatsApp. Selalu verifikasi langsung ke pengirim lewat telepon biasa."),
    ("ben_kantor_segera", 0, "Tim, mohon segera kirim revisi slide presentasi ke folder bersama sebelum rapat jam 3 sore ini."),
    ("ben_kampus_daftar", 0, "Info akademik: batas waktu pendaftaran KRS semester genap sampai 5 Januari 2027 di portal https://kampuskita.ac.id/krs"),
    ("ben_pajak_resmi", 0, "Pengingat resmi: pelaporan SPT tahunan bisa diakses mandiri di situs https://pajak.go.id/info."),
    ("ben_umkm_order", 0, "Kak pesanannya sudah dipacking ya, total 120rb termasuk ongkir J&T. Terima kasih sudah belanja di toko kami."),
    ("ben_selamat_lulus", 0, "Selamat ya Rina akhirnya sidang skripsi selesai! Hadiah traktiran bakso menyusul hari Sabtu."),
    ("ben_cicilan_0_bank", 0, "Nikmati cicilan 0% selama 6 bulan untuk transaksi belanja pakai kartu kredit resmi di aplikasi bank Anda."),
    ("ben_pinjam_santai", 0, "Mas nanti pas ketemu di kos boleh pinjam charger laptop sebentar? Punyaku ketinggalan di rumah."),
    ("ben_refund_olshop", 0, "Info toko: pesanan sepatu ukuran 42 habis. Dana akan kami kembalikan penuh melalui menu pengembalian resmi aplikasi."),
]


def _fill_template(tpl: str, rng: random.Random) -> str:
    keys = set(re.findall(r"\{([a-z_]+)\}", tpl))
    mapping = {k: rng.choice(SLOTS[k]) for k in keys}
    return tpl.format(**mapping)


def _augment_style(text: str, label: int, rng: random.Random) -> str:
    out = text
    # Slang ringan di kedua kelas (adil).
    if rng.random() < 0.35:
        for src, dst in SLANG_SUBS:
            if rng.random() < 0.30:
                out = re.sub(rf"\b{src}\b", dst, out, flags=re.IGNORECASE)
    # Leetspeak realistis hanya pada sebagian pesan scam.
    if label == 1 and rng.random() < 0.20:
        for src, dst in LEET_SCAM_SUBS:
            if rng.random() < 0.45:
                out = re.sub(rf"\b{src}\b", dst, out, flags=re.IGNORECASE)
    # Kadang huruf kecil semua (chat WA informal) di kedua kelas.
    if rng.random() < 0.25:
        out = out.lower()
    return re.sub(r"\s+", " ", out).strip()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)

    rows: list[dict] = []
    seen_texts: set[str] = set()

    for label, templates in [(1, SCAM_TEMPLATES), (0, BENIGN_TEMPLATES)]:
        for category, group_id, tpl in templates:
            produced = 0
            attempts = 0
            while produced < SAMPLES_PER_GROUP and attempts < SAMPLES_PER_GROUP * 4:
                attempts += 1
                txt = _augment_style(_fill_template(tpl, rng), label, rng)
                norm_key = txt.lower()
                if norm_key in seen_texts:
                    continue
                seen_texts.add(norm_key)
                rows.append(
                    {
                        "text": txt,
                        "label": label,
                        "category": category,
                        "template_group": group_id,
                    }
                )
                produced += 1

    df_pool = pd.DataFrame(rows).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    pool_path = out_dir / "text_train_pool.csv"
    df_pool.to_csv(pool_path, index=False)

    df_gold = pd.DataFrame(
        [{"case_id": cid, "label": lbl, "text": txt} for cid, lbl, txt in GOLDEN_EVAL]
    )
    gold_path = out_dir / "text_golden_eval.csv"
    df_gold.to_csv(gold_path, index=False)

    url_rate_scam = df_pool.loc[df_pool["label"] == 1, "text"].str.contains(r"https?://", case=False).mean()
    url_rate_benign = df_pool.loc[df_pool["label"] == 0, "text"].str.contains(r"https?://", case=False).mean()

    print(f"OK - text_train_pool.csv: {len(df_pool):,} baris | {df_pool['template_group'].nunique()} template groups")
    print(df_pool.groupby("label")["template_group"].nunique().rename("groups").to_frame().assign(rows=df_pool.groupby("label").size()))
    print(f"Rasio keberadaan URL -> Scam: {url_rate_scam*100:.1f}% | Benign: {url_rate_benign*100:.1f}%")
    print(f"OK - text_golden_eval.csv: {len(df_gold)} baris ({int((df_gold['label']==1).sum())} scam, {int((df_gold['label']==0).sum())} benign)")


if __name__ == "__main__":
    main()
