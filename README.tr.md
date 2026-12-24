# AmcacheParser

[English](README.md) · **Türkçe**

AmcacheParser, Windows'un Amcache'e (`C:\Windows\AppCompat\Programs\Amcache.hve`) kaydettiği dosyaları, diskteki durumları ve dijital imzalarıyla birlikte gösterir. FiveM ve diğer oyunlarda manuel PC kontrolü için yapıldı.

made by Nors

## Kullanım
`build\AmcacheParser.exe`'yi çalıştır. Windows yönetici izni ister, çünkü Amcache korunan bir sistem dosyasıdır. Windows 10 veya 11 (64 bit) yeterli, başka bir şey gerekmez.

## Neler gösterir
- **Executed Time**: Windows'un dosyayı Amcache'e yazdığı saat, genelde ilk çalıştırma ya da bir tarama. Tarama birçok dosyayı aynı saniyede yazar ve eski kayıtların saatini de yeniler. Bu yüzden aynı saniyedeki satırlar o anda çalıştırılmış sayılmaz. Amcache kesin çalıştırma saatini tutmaz.
- **Status**: On disk (diskte), Modified (değişmiş) veya Not on disk (diskte yok).
- **Signature**: Signed (imzalı), Unsigned (imzasız) veya Invalid (geçersiz). İmzalayanın adı detaylarda yazar.
- **Path**: Dosyanın bulunduğu yer. Sürücüler (`.sys`) de listededir.
- **SHA1**: Windows'un kaydettiği hash, kaydetmediyse boştur. 30 MB'tan büyük dosyalarda sadece ilk 30 MB'ı kapsar.
- **Dosya detayları** (dosyaya sağ tık > **Show details**): boyut, yayıncı ve sürüm gibi Windows'un o dosya için kaydettiği tüm değerler ve diskteki dosyanın son değiştirilme tarihi.

Ayrıca Amcache'in log dosyalarındaki son değişiklikleri uygular, Amcache'ten silinmiş kayıtları kurtarır, eski Windows 7/8 formatını ve yeni Windows 11 sürümlerindeki `Inventory*.db` dosyalarını okur.

## Filtreler
Açık olan filtreler birlikte çalışır: **On disk** + **Unsigned**, diskte olan imzasız dosyaları gösterir.

| Filtre | Ne gösterir |
|---|---|
| Modified | Diskteki dosya, Amcache'in kaydettiği dosya değil (SHA1'i değişmiş). Normal güncellemeler de buna yol açar |
| Unsigned | Geçerli dijital imzası olmayan dosyalar |
| On disk | Hâlâ yerinde duran dosyalar |
| Not on disk | Silinmiş, taşınmış, adı değişmiş veya takılı olmayan bir diskteki dosyalar |
| Since logon | Kullanıcının son oturum açışından beri kaydedilen dosyalar |
| Renamed | Dosyanın içindeki orijinal ad (OriginalFileName) şimdiki adından farklı. Kurulum dosyaları ve bazı normal programlar da çıkar |
| Recovered | Amcache'ten silinmiş ama kurtarılabilen kayıtlar. Windows da eski kayıtları kendisi siler |

**Not on disk** dosyanın kendisiyle, **Recovered** ise kaydıyla ilgilidir: ilkinde dosya yok, ikincisinde kayıt Amcache'ten silinmiş. İkisi birlikte açıkken hem dosyası hem kaydı gitmiş olanları görürsün.

**Close drivers** sürücüleri listeden çıkarır, **Show drivers** geri getirir.

Arama kutusu bir dosyanın tüm değerlerinde arar.

## Amcache Bypass
**Amcache Bypass** butonu, Amcache'in silindiğine, sıfırlandığına veya kayıt tutmasının engellendiğine dair izleri arar:

| Kontrol | Neye bakar |
|---|---|
| Amcache deleted | Diskin değişiklik kaydında (change journal) `Amcache.hve` silinmiş veya adı değiştirilmiş mi. Kaydın ne kadar geriye gittiği detayda yazar |
| Amcache created again | Dosya Windows kurulumundan daha mı yeni |
| Record history | Kayıt çok mu az, en eskisi Windows'tan çok mu yeni |
| Recording stopped | Son 7 günde yeni kayıt var mı |
| Log files missing | `Amcache.hve.LOG1` ve `.LOG2` yerinde mi |
| Recording service | Program Uyumluluk Yardımcısı servisi (PcaSvc) |
| Scan task | Microsoft Compatibility Appraiser görevi |
| Turned off by policy | Registry'deki AppCompat ayarları |

FAIL net bir işarettir, WARN "yakından bak" demektir. Tweak ve debloat programları da bunların bazılarını kapatır. Kopyalanmış bir Amcache klasörü açıkken bu buton görünmez.

## Kontroller
- Sıralamak için sütun başlığına tıkla. Sütunu genişletmek için iki başlığın arasındaki çizgiyi, detay panelini büyütmek için üstündeki çizgiyi sürükle.
- Dosyaya sağ tıklayınca detaylarını gösterebilir, detaylarını, adını, yolunu veya SHA1'ini kopyalayabilir, klasörünü veya özelliklerini açabilirsin. **View on VirusTotal**, SHA1'in VirusTotal sayfasını tarayıcıda açar, dosyanın kendisi yüklenmez. 30 MB'tan büyük dosyalarda kapalıdır, çünkü kayıtlı SHA1 dosyanın tamamının hash'i değildir. Çift tıklamak da klasörü açar.
- Detay satırını kopyalamak için sağ tıkla.
- Tuşlar: F5 yenile · Ctrl+F ara · Ctrl+C seçili dosyayı kopyala · Yukarı / Aşağı / PgUp / PgDn / Home / End gezin · Esc menüyü kapat, aramayı temizle veya detayları kapat.
- `AmcacheParser.exe <klasör>`, bu bilgisayarınki yerine kopyalanmış bir Amcache klasörünü okur.

AmcacheParser beklenmedik şekilde kapanırsa exe'nin yanına `AmcacheParser-error.txt` yazar.

## Kaynak kod
- `src/core`: registry hive, log ve SQLite okuyucuları, dosya kayıtlarının listesi.
- `src/win`: canlı Amcache'i okuma, imzalar, bypass kontrolleri ve pencere.
- `tests/selftest.cpp`: `src/core` testleri.

## Derleme
Üçüncü taraf kütüphane kullanmaz, sadece Windows'un kendisini kullanır. MinGW-w64 ile `build.bat` (Windows) veya `./build_mingw.sh` (Linux) çalıştır.
