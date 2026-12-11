# ARGUS

[![CI](https://github.com/Memati8383/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/Memati8383/argus/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-purple.svg)](CHANGELOG.md)
[![Typed](https://img.shields.io/badge/typing-py.typed-informational.svg)](arguskit/py.typed)

**All-in-one Recon & Gathering Unified Suite** — Windows, Linux ve WSL Kali üzerinde çalışan; OSINT, hesap keşfi, saldırı yüzeyi taraması, proxy yönetimi, sistem keşfi ve günlük güvenlik araçlarını tek bir Türkçe/İngilizce konsolda birleştiren modüler bir komut satırı uygulaması.

ARGUS sıfır zorunlu Python bağımlılığıyla çalışır. Tüm ağ erişimi tek bir katmandan (`arguskit.net`) geçer; böylece proxy, zaman aşımı, yeniden deneme, TLS, DNS-over-HTTPS ve `--dry-run` davranışı bütün modüllerde tutarlı kalır.

<p align="center">
  <img src="docs/argus-demo.gif" alt="ARGUS tanıtımı — açılış, domain taraması, modüller, fail-closed proxy, raporlar ve kalite kapıları" width="600">
</p>

> **Yasal uyarı**
>
> ARGUS yalnızca **sahibi olduğunuz** veya **yazılı izin aldığınız** sistemlerde, servislerde ve hesaplarda kullanılmak üzere tasarlanmıştır. Yetkisiz tarama, erişim denemesi, veri toplama veya gizlilik ihlali birçok ülkede suçtur. Kullandığınız üçüncü taraf servislerin kullanım koşullarına ve yerel mevzuata uymak tamamen kullanıcının sorumluluğundadır. Ayrıntılar için [SECURITY.md](SECURITY.md).

---

## İçindekiler

- [Öne çıkanlar](#ozellikler)
- [Gereksinimler ve platform desteği](#gereksinimler)
- [Kurulum](#kurulum)
- [Hızlı başlangıç](#hizli-baslangic)
- [CLI referansı](#cli-referansi)
- [Modül rehberi](#modul-rehberi)
  - [OSINT Intelligence](#osint)
  - [Account Checker](#accounts)
  - [WebScan / Attack Surface](#webscan)
  - [Utilities](#utils)
  - [Proxy Manager](#proxies)
  - [System Recon](#sysrecon)
  - [Settings & History](#settings)
  - [Kali Arsenal](#kali)
- [Veri ve yapılandırma](#veri-ve-yapilandirma)
- [Mimari](#mimari)
- [Python API](#python-api)
- [Güvenlik](#guvenlik)
- [Testler ve kalite kapıları](#testler)
- [Sorun giderme](#sorun-giderme)
- [Sınırlamalar](#sinirlamalar)
- [Katkı](#katki)
- [Lisans](#lisans)

---

<a id="ozellikler"></a>
## Öne çıkanlar

- **8 ana modül:** OSINT Intelligence, Account Checker, Attack Surface / WebScan, Utilities, Proxy Manager, System Recon, Settings & History, Kali Arsenal.
- **107 yerleşik hesap sitesi** ve sınırsız özel site tanımı; toplu kullanıcı adı taraması.
- **Domain, IP, telefon, e-posta, kişi, dork ve tam profil** taramaları.
- **crt.sh + DNS + Wayback + JavaScript** tabanlı otomatik recon pipeline'ı; endpoint, secret ve parametre keşfi.
- **HTTP/HTTPS ve yerleşik SOCKS4/SOCKS5** desteği (PySocks gerekmez), kimlik doğrulamalı proxy'ler, sağlık testi ve rotasyon politikaları.
- **Fail-closed proxy:** proxy modu açıkken kullanılabilir proxy yoksa istek doğrudan internete kaçmaz.
- **Zero-runtime-dependency:** yalnızca Python standart kütüphanesi; isteğe bağlı `phonenumbers` desteği.
- **Otomasyon dostu:** `--json`, `--output`, `--quiet`, `--dry-run`, `--yes` ve anlamlı çıkış kodları.
- **İzole profiller:** `ARGUS_HOME` veya Python `runtime.AppContext` ile ayrı veri dizinleri.
- **Güvenli çıktı:** atomik yazma, POSIX'te `600` dosya izinleri, log/raporlarda kimlik bilgisi maskeleme, workspace yol kaçışı ve HTML kaçışı koruması.
- **Windows / Linux / WSL Kali** için platforma duyarlı terminal, sistem komutları ve araç tespiti.
- **176 test + 15 subtest**, `ruff`, `mypy`, `bandit`, `pip-audit`, `coverage` ve çoklu işletim sistemi CI.

---

<a id="gereksinimler"></a>
## Gereksinimler ve platform desteği

| Bileşen | Gereksinim |
| --- | --- |
| Python | **3.10+** (3.10, 3.11, 3.12, 3.13 CI'da; 3.14 WSL Kali'de doğrulandı) |
| İşletim sistemi | Windows 10/11, Linux, WSL2 (Kali önerilir), macOS (CI'da test edilir) |
| Zorunlu Python paketi | **Yok** — yalnızca standart kütüphane |
| İsteğe bağlı Python paketi | `phonenumbers` (telefon taşıyıcı/bölge/saat dilimi) |
| Terminal | UTF-8 destekli terminal; Windows'ta **Windows Terminal** önerilir |
| Ağ | İnternet erişimi (tarama türüne göre değişir) |

**Platform notları**

- **Windows:** Yerel PowerShell komutları kullanılır. Kali Arsenal menüsü yerel Windows'ta gizlenir; WSL Kali içinde görünür.
- **Linux / WSL Kali:** `ip`, `ss`, `ufw`/`nft` gibi yerel araçlar kullanılır. Kali Arsenal ve harici araç sarmalayıcıları burada etkindir.
- **macOS:** Test paketi CI'da çalışır; `sysrecon` çıktıları POSIX araçlarının mevcudiyetine bağlıdır.
- **Kali araçları** Python bağımlılığı değildir; yalnızca kuruluysa kullanılır. Eksik araçlar için ARGUS anlaşılır bir uyarı verir.

---

<a id="kurulum"></a>
## Kurulum

### Kaynaktan (önerilen)

```bash
git clone https://github.com/Memati8383/argus.git
cd argus

python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / WSL:
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e .
```

Kurulumdan sonra `argus` komutu PATH'e girer. Sanal ortam kullanmadan da çalıştırabilirsiniz:

```bash
python -m arguskit
python argus.py
```

### Wheel / sdist ile

```bash
python -m pip install .
# veya izole bir CLI kurulumu:
pipx install .
```

### İsteğe bağlı özellikler

```bash
# Telefon analizi: geçerlilik, numara tipi, taşıyıcı, bölge, saat dilimi, E.164
python -m pip install -e ".[phone]"

# Geliştirme ve kalite araçları
python -m pip install -e ".[dev]"
```

### WSL Kali üzerinde

```bash
# Windows tarafındaki repoyu WSL'den çalıştırın (kurulum gerekmez):
cd /mnt/c/Users/<kullanici>/Desktop/osint/argus
python3 argus.py --version
python3 argus.py --kali
```

Kali araçlarını topluca kurmak için:

```bash
sudo apt update
sudo apt install -y kali-tools-information-gathering
# veya seçili araçlar:
sudo apt install -y nmap whois dnsutils whatweb ffuf nuclei \
  theharvester amass sherlock recon-ng nikto gobuster subfinder \
  sqlmap dnsenum macchanger proxychains4
```

> Paket adları Kali sürümüne göre değişebilir. `nuclei`, `ffuf`, `subfinder` gibi araçlar bazı sürümlerde `go install` ile kurulur.

### Kurulumu doğrulama

```bash
argus --version
# ARGUS 1.0.0

python -m arguskit --help
```

---

<a id="hizli-baslangic"></a>
## Hızlı başlangıç

### İnteraktif konsol

```bash
argus
```

Ana menü:

```text
1) OSINT Intelligence
2) Account Checker Suite
3) Attack Surface & Web/Vuln Scanners
4) Utilities Toolkit
5) Proxy Manager
6) Native System Recon
7) Settings & History
8) Kali Linux Arsenal        # yalnızca Linux / WSL
9) Geliştirici
0) Çıkış
```

Doğrudan bir modülü açmak:

```bash
argus --osint
argus --accounts
argus --webscan
argus --utils
argus --proxies
argus --sysrecon
argus --settings
argus --kali
```

### Tek seferlik (non-interactive) taramalar

```bash
# Domain istihbaratı
argus --scan domain --target example.com --json

# JSON'u jq ile işleme
argus --scan domain --target example.com --json | jq '.dns'

# IP istihbaratı
argus --scan ip --target 1.1.1.1 --json

# Telefon
argus --scan phone --target "+905551112233" --json

# Kullanıcı adı (107 yerleşik site)
argus --scan username --target johndoe --json

# E-posta (MX/SPF/DMARC + Gravatar + HIBP)
argus --scan email --target user@example.com --json

# Kişi pivotu
argus --scan person --target "John Doe" --json

# Google dork taraması
argus --scan dork --target example.com --json

# Hedef tipini otomatik algılayan tam profil
argus --scan full --target example.com --json
```

Dosyaya yazma ve sessiz çıktı:

```bash
argus --scan username --target johndoe --output rapor.json
argus --scan domain --target example.com --json --quiet
```

Ağ isteği atmadan akışı deneme:

```bash
argus --scan full --target example.com --dry-run --json
```

> `--dry-run` hiçbir ağ isteği göndermez. Bazı modüller yine de yerel rapor/geçmiş dosyası oluşturabilir.

---

<a id="cli-referansi"></a>
## CLI referansı

### Global bayraklar

| Bayrak | Açıklama |
| --- | --- |
| `--version` | Sürümü yazdırır ve çıkar. |
| `--help` | Yardım metnini gösterir. |
| `--no-color` | ANSI renklerini kapatır. |
| `--no-animation` | Açılış animasyonunu atlar. |
| `--osint` | OSINT Intelligence modülünü açar. |
| `--accounts` | Account Checker modülünü açar. |
| `--webscan` | WebScan / Attack Surface modülünü açar. |
| `--utils` | Utilities Toolkit'i açar. |
| `--proxies` | Proxy Manager'ı açar. |
| `--sysrecon` | System Recon modülünü açar. |
| `--settings` | Ayarlar ve geçmiş menüsünü açar. |
| `--kali` | Kali Arsenal menüsünü açar (Kali/WSL). |
| `--scan ACTION` | Tek seferlik tarama; `--target` zorunludur. |
| `--target VALUE` | Tarama hedefi. |
| `--json` | stdout'a makine okunabilir JSON yazar. |
| `--quiet` | Banner, animasyon ve ilerleme çıktısını susturur; sonuç JSON'u yine yazılır. |
| `--output PATH` | Sonucu JSON olarak dosyaya yazar. |
| `--verbose` | Debug loglarını stderr ve `~/.argus/argus.log` dosyasına yazar. |
| `--dry-run` | Hiçbir ağ isteği göndermez. |
| `--yes` | Onay sorularını otomatik `evet` kabul eder. |
| `--threads N` | Geçici iş parçacığı sayısı; **1–64** aralığına sıkıştırılır. |
| `--timeout N` | Geçici ağ zaman aşımı (saniye); **1–300** aralığına sıkıştırılır. |

> `--threads`, `--timeout` ve `--dry-run` yalnızca o çalıştırma için geçerlidir; diske kaydedilmez.

### `--scan` değerleri

| Değer | Çalışan fonksiyon | Beklenen hedef | Çıktı |
| --- | --- | --- | --- |
| `domain` | `osint.domain_report` | Alan adı (`example.com`) | DNS, WHOIS/RDAP, HTTP, TLS, subdomain, well-known |
| `ip` | `osint.ip_report` | IPv4 / IPv6 | Geo/ASN, portlar, DNSBL, pivot linkler, opsiyonel API'ler |
| `phone` | `osint.phone_report` | Telefon (`+90...`) | Ülke, geçerlilik, tip, taşıyıcı, bölge, pivot linkler |
| `username` | `accounts.scan` | Kullanıcı adı | Site bazlı durum ve bulgular |
| `email` | `accounts.email_report` | E-posta | DNS, Gravatar, HIBP, probe, linkler |
| `person` | `osint.person_report` | Ad soyad | Kullanıcı adı varyantları ve pivot linkler |
| `dork` | `osint.dork_report` | Domain / anahtar kelime | 10 kategoride dork URL'leri |
| `full` | `osint.full_profile` | Herhangi bir hedef | Hedef tipine göre birleşik profil |

### Çıkış kodları

| Kod | Anlam |
| --- | --- |
| `0` | Başarılı. |
| `1` | Çalışma hatası veya geçersiz hedef/payload (`error` alanı döndü). |
| `2` | Geçersiz argüman; örneğin bilinmeyen `--scan` değeri veya `--target` eksikliği. |
| `130` | Tarama sırasında `Ctrl+C`. |

### Ortam değişkenleri

| Değişken | Etki |
| --- | --- |
| `ARGUS_HOME` | Tüm profil dizinini (`settings`, `config`, `reports`, `workspaces`, `cache`, loglar, `proxies.json`, `sites.json`) taşır. |
| `NO_COLOR` | Standart renk kapatma değişkeni. |
| `ARGUS_NO_COLOR` | Renkleri kapatır. |
| `ARGUS_NO_ANIM` | Açılış animasyonunu atlar. |
| `ARGUS_NO_CLEAR` | Ekran temizlemeyi kapatır. |
| `ARGUS_YES` | Onay sorularını otomatik evet kabul eder (`--yes` tarafından da ayarlanır). |

---

<a id="modul-rehberi"></a>
## Modül rehberi

<a id="osint"></a>
### 1) OSINT Intelligence

| Alt menü | Ne yapar |
| --- | --- |
| 1. Domain intelligence | DoH ile A/AAAA/MX/NS/TXT/SOA/CNAME/CAA, WHOIS, RDAP, HTTP başlıkları, TLS sertifikası, crt.sh subdomain'leri ve `.well-known` yolları. |
| 2. IP intelligence | Geo/ASN bilgisi, seçili port taraması, DNSBL kontrolü, pivot linkleri; anahtar varsa Shodan ve VirusTotal zenginleştirmesi. |
| 3. Phone intelligence | `+` formatı, ülke kodu, isteğe bağlı `phonenumbers` (geçerlilik, tip, taşıyıcı, bölge, saat dilimi, E.164), isteğe bağlı Numverify ve WhatsApp/Telegram/Truecaller/Google linkleri. |
| 4. Email intelligence | Sözdizimi, MX/SPF/DMARC/null-MX, Gravatar, HIBP (anahtar varsa), isteğe bağlı servis probe'ları ve Holehe. |
| 5. Username taraması | 107 yerleşik sitede hesap varlığı; `present`, `possible`, `absent`, `blocked`, `unknown`, `error` durumları. |
| 6. Person pivot | Türkçe karakter dönüşümü ve ad-soyad varyantları; kullanıcı adı adayları ve profil linkleri. |
| 7. Google dorks | `general`, `documents`, `secrets`, `login`, `infra`, `cloud`, `social`, `emails`, `errors`, `cameras`. |
| 8. Full profile | Hedefi otomatik sınıflandırır (domain/IP/telefon/e-posta/kullanıcı adı) ve ilgili taramaları birleştirir. |

**Domain raporu** şunları döndürür: `dns`, `geo`, `whois`, `whois_raw` (ilk 4000 karakter), `rdap`, `http`, `tls`, `subdomains`, `wellknown`. Rapor otomatik olarak JSON + Markdown kaydedilir.

**Telefon ülke kodu** varsayılan olarak `90` (Türkiye) seçilidir; `+` ile başlayan numaralarda uluslararası format korunur.

**İsteğe bağlı API'ler** yalnızca anahtar tanımlıysa çalışır ve anahtar yoksa tarama sessizce atlanır:

| Servis | Anahtar | Katkı |
| --- | --- | --- |
| Shodan | `api_keys.shodan` | Açık portlar, organizasyon, ISP, işletim sistemi, bilinen CVE'ler |
| VirusTotal | `api_keys.virustotal` | IP itibarı, ASN sahibi, zararlı/şüpheli sayıları |
| Numverify | `api_keys.numverify` | Telefon geçerliliği, hat tipi, taşıyıcı, konum |
| HIBP | `api_keys.hibp` | E-posta breach kayıtları (Have I Been Pwned v3) |

<a id="accounts"></a>
### 2) Account Checker Suite

| Alt menü | Ne yapar |
| --- | --- |
| 1. Username taraması | Tek hedefi 107 yerleşik sitede paralel tarar. |
| 2. Toplu username taraması | Bir dosyadan kullanıcı adı listesi alır ve sonuçları toplu işler. |
| 3. Email intelligence | MX/SPF/DMARC, Gravatar, HIBP, isteğe bağlı probe'lar. |
| 4. Email servis probe | Duolingo, Mozilla Accounts ve X (Twitter) için "kayıt var mı" işaretlerini kontrol eder; sonuçlar **doğrulanmamış** heuristic'tir. |
| 5. Site listesi | Yerleşik ve özel siteleri listeler. |
| 6. Custom site ekle | `{u}` yer tutucusu içeren `http(s)` URL şablonu ekler. |

- Özel siteler `~/.argus/sites.json` dosyasında saklanır; yalnızca `http://` ve `https://` şablonları kabul edilir.
- `sherlock` kuruluysa 2500+ site için ek tarama yapılabilir.
- `holehe` kuruluysa e-posta servis kaydı için ek kontrol yapılabilir.
- HIBP anahtarı yoksa sonuç `skipped` olarak döner; sahte/geçersiz anahtar temiz bir `http 401` mesajıyla raporlanır.
- Site davranışları zamanla değişebilir; `possible` ve `unknown` sonuçları kesin kanıt değildir.

<a id="webscan"></a>
### 3) Attack Surface & Web/Vuln Scanners

| Alt menü | Ne yapar |
| --- | --- |
| 1. Fingerprint | Server, `X-Powered-By`, başlık, teknoloji imzaları, WAF işaretleri ve çerezler. |
| 2. Security headers audit | 9 güvenlik başlığını ve çerez bayraklarını denetler. |
| 3. TLS raporu | Sertifika konusu/issuer, SAN'lar, geçerlilik süresi, kalan gün, seri numarası. |
| 4. Exposed paths | 89 hassas yol (`.git`, `.env`, backup, admin, config vb.). |
| 5. Directory brute | 282 dahili kelime veya özel wordlist ile dizin keşfi. |
| 6. Port scan | 112 yaygın port + banner yakalama. |
| 7. Subdomain enum | crt.sh + 204 kelimelik DNS brute; wildcard DNS tespiti. |
| 8. CORS / open redirect | CORS yanlış yapılandırması ve açık yönlendirme kontrolleri. |
| 9. Full scan | Fingerprint + header + TLS + WAF + metod + CORS + redirect; derin modda path ve subdomain. |
| 10. External tools | Kurulu harici araçları çalıştırır. |
| 11. Wayback + JS endpoint | Arşiv URL'leri, JS endpoint/secret ve parametre keşfi. |

**Harici araç sarmalayıcıları:** `nuclei`, `httpx`, `katana`, `naabu`, `subfinder`, `dalfox`, `nikto`, `sqlmap`, `wpscan`, `whatweb`, `gobuster`, `ffuf`, `amass`, `theHarvester`. Araç yoksa ARGUS kurulum ipucu gösterir; çökmez.

**HTTP metodları:** `OPTIONS` yanıtı başarısız olsa bile `Allow` / `Access-Control-Allow-Methods` başlığı normal GET yanıtından okunur.

**Raporlama:** her tarama `~/.argus/reports/` altına zaman damgalı JSON + Markdown olarak yazılır; `full_scan` ayrıca özet Markdown üretir.

<a id="pipeline"></a>
#### Recon pipeline (Wayback + JavaScript)

1. `crt.sh` ile subdomain keşfi.
2. Toplu DNS çözümlemesi (`batch_resolve`) ve canlı host listesi.
3. Wayback CDX API ile arşiv URL'leri (varsayılan limit 200).
4. Arşivdeki `.js` dosyalarından (en fazla 30) endpoint çıkarımı.
5. AWS access key, JWT ve genel API anahtarı/secret desenleri taraması.
6. Parametreleri XSS / SQLi / SSRF / diğer kovalarına ayırma.
7. `~/.argus/workspaces/<hedef>/pipeline_report.{json,md,html}` çıktısı.

> Wayback, crt.sh ve hedef siteler dış servislerdir; sonuçlar ağ durumuna ve rate limit'lere göre değişebilir.

<a id="utils"></a>
### 4) Utilities Toolkit

| Alt menü | İşlemler |
| --- | --- |
| 1. Encode / decode | Base64, Base32, URL, hex, binary, ROT13, ROT47, Morse, HTML entity, punycode, reverse, leet. |
| 2. Hash | MD5, SHA-1, SHA-256, SHA-512. |
| 3. Hash tanıma | Uzunluk/prefix tabanlı tahmin. |
| 4. JWT decode | Header ve payload (imza doğrulaması yapmaz). |
| 5. IOC çıkar | E-posta, IP, URL, hash, Bitcoin adresi. |
| 6. EXIF metadata | JPEG/PNG EXIF; GPS koordinatları dahil. |
| 7. Timestamp | Unix ↔ tarih dönüşümü. |
| 8. CIDR hesapla | Ağ, mask, host aralığı. |
| 9. Şifre entropisi | Uzunluk, karakter seti, tahmini güç. |
| 10. Recipe chain | `|` ile zincirlenmiş dönüşümler. |
| 11. Üretici | UUID ve rastgele veri. |
| 12. Metin araçları | Reverse, leet, büyük/küçük harf, istatistik. |

**Zincir örneği:**

```text
b64d | hexe | md5
```

Bu, girdiyi önce Base64'ten çözer, sonra hex'e çevirir, sonra MD5 hash'ini alır.

**Güvenlik notu:** JWT aracı yalnızca decode eder; imza doğrulamaz. Base64/hex çözücüler geçersiz girdide sessizce boş değer döndürmek yerine anlaşılır `hata:` mesajı üretir.

<a id="proxies"></a>
### 5) Proxy Manager

| Alt menü | Ne yapar |
| --- | --- |
| 1. Tüm listeyi göster | Havuzdaki proxy'leri, durum ve gecikme bilgisiyle listeler. |
| 2. Tek proxy test et | Seçilen proxy için health check yapar. |
| 3. Tümünü test et | Havuzu paralel olarak test eder. |
| 4. Proxy ekle | Tek satır veya dosyadan toplu ekleme. |
| 5. Kaynaklardan çek | 9 genel proxy listesinden içe aktarma. |
| 6. Proxy sil | İndeks ile kayıt siler. |
| 7. Kullanımı aç/kapat | HTTP istekleri için proxy modunu açar/kapatır. |
| 8. Politika | `round-robin`, `random`, `fastest`. |
| 9. Ölü olanları temizle | Başarısız kayıtları havuzdan çıkarır. |
| 10. Dışa aktar | JSON veya TXT. |

**Desteklenen formatlar:**

```text
1.2.3.4:8080
http://1.2.3.4:8080
https://user:pass@proxy.example.com:8443
socks4://1.2.3.4:1080
socks5://user:pass@1.2.3.4:1080
socks://1.2.3.4:1080        # SOCKS5 alias
```

- HTTP/HTTPS proxy'ler HTTPS hedefler için `CONNECT` kullanır.
- SOCKS4 ve SOCKS5 **native** olarak uygulanmıştır; PySocks gerekmez.
- Havuz `~/.argus/proxies.json` dosyasında tutulur.
- **Fail-closed:** `use_proxy` açıkken canlı proxy yoksa istek hata verir; doğrudan bağlantıya düşmez.
- Ücretsiz/genel proxy listeleri güvenilir değildir; hassas trafik için kendi güvenilir proxy'nizi kullanın.

<a id="sysrecon"></a>
### 6) Native System Recon

| Alt menü | Windows | Linux / WSL |
| --- | --- | --- |
| 1. Genel bakış | OS, RAM, disk, public IP | OS, RAM, disk, public IP |
| 2. Ağ arayüzleri | `Get-NetIPConfiguration` | `ip addr` |
| 3. Rotalar | `Get-NetRoute` | `ip route` |
| 4. Komşular (ARP) | `Get-NetNeighbor` | `ip neigh` |
| 5. Dinleyen portlar | `Get-NetTCPConnection` | `ss` |
| 6. Firewall | `netsh` | `ufw` / `iptables` / `nft` |
| 7. Süreçler | `Get-Process` | `ps` |
| 8. DNS yapılandırması | `Get-DnsClientServerAddress` | `resolv.conf` |
| 9. Araç hazırlık raporu | Kurulu/eksik araçlar + wordlist dizinleri | Aynı |
| 10. Hepsini raporla | JSON/Markdown | JSON/Markdown |

- Public IP için `api.ipify.org`, `ifconfig.me` ve `icanhazip.com` sırayla denenir.
- Araç hazırlık raporu `nmap`, `nuclei`, `sqlmap`, `ffuf`, `whatweb`, `whois`, `dig`, `jq` gibi araçları ve yaygın wordlist dizinlerini kontrol eder.

<a id="settings"></a>
### 7) Settings & History

| Seçenek | Etki |
| --- | --- |
| 1. Dil | Türkçe / English. |
| 2. Thread | 1–64 arası iş parçacığı sayısı; `config.json` ve `settings.json` güncellenir. |
| 3. Timeout | 1–60 saniye ağ zaman aşımı. |
| 4. Renk | Renkleri açar/kapatır. |
| 5. Geçmişi görüntüle | Son 20 arama kaydı. |
| 6. Geçmişi temizle | `config.json` içindeki `history` listesini boşaltır. |
| 7. API anahtarları | HIBP, Shodan, VirusTotal, Numverify anahtarlarını kaydeder. |

> API anahtarları `settings.json` içinde **düz metin** saklanır. Loglarda ve oturum kayıtlarında maskelenir; hassas ortamlarda disk şifrelemesi kullanın.

<a id="kali"></a>
### 8) Kali Linux Arsenal

Yalnızca Linux/WSL ortamında görünür; yerel Windows'ta gizlenir. 16 aracı izler:

`nmap`, `theHarvester`, `amass`, `sherlock`, `recon-ng`, `whatweb`, `nikto`, `gobuster`, `ffuf`, `subfinder`, `nuclei`, `httpx` (`httpx-toolkit`), `sqlmap`, `dnsenum`, `macchanger`, `proxychains4`.

| Seçenek | İşlev |
| --- | --- |
| 1. Araçları listele | Kurulu (`+`) ve eksik (`-`) araçları gösterir. |
| 2. Araç çalıştır | Kurulu bir aracı serbest argümanlarla çalıştırır. |
| 3. Meta paket kur | `kali-tools-information-gathering` için `apt` komutunu önerir/çalıştırır. |

WSL Kali doğrulamasında ARGUS; `nmap 7.99`, `nuclei 3.11`, `ffuf 2.3`, `whatweb`, `httpx`, `proxychains4`, `john` ve `msfconsole` ile birlikte çalıştırılmıştır.

<a id="developer"></a>
### 9) Geliştirici

Menüde geliştirici iletişim bilgileri gösterilir:

- GitHub: [Memati8383](https://github.com/Memati8383)
- Instagram: [@ferit22901](https://instagram.com/ferit22901)

---

<a id="veri-ve-yapilandirma"></a>
## Veri ve yapılandırma

### Profil dizini

Varsayılan olarak `~/.argus` (Windows: `C:\Users\<kullanıcı>\.argus`):

| Yol | İçerik |
| --- | --- |
| `settings.json` | Thread, timeout, delay, TLS doğrulama, ülke kodu, proxy durumu, API anahtarları, son hedefler. |
| `config.json` | Dil, thread/timeout, renk tercihi ve arama geçmişi (en fazla 50 kayıt). |
| `sites.json` | Kullanıcı tanımlı hesap siteleri. |
| `proxies.json` | Proxy havuzu ve sağlık durumu. |
| `reports/` | Zaman damgalı JSON + Markdown raporları; CSV dışa aktarımları. |
| `workspaces/<hedef>/` | Pipeline JSON/Markdown/HTML çıktıları. |
| `cache/` | Geçici önbellek. |
| `argus.log` | Dönen (rotating) debug logu: 2 MB × 3 yedek. |
| `session.log` | İnsan okunabilir oturum kaydı. |

Tüm profil dizinini taşımak:

```bash
# Linux / WSL
ARGUS_HOME=/tmp/argus-profile argus

# Windows PowerShell
$env:ARGUS_HOME = "C:\Temp\argus-profile"; argus
```

`ARGUS_HOME`; `settings.json`, `config.json`, `sites.json`, `proxies.json`, `reports/`, `workspaces/`, `cache/` ve logları birlikte taşır.

### `settings.json` varsayılanları

| Anahtar | Varsayılan | Açıklama |
| --- | --- | --- |
| `threads` | `24` | Eşzamanlı iş parçacığı sayısı. |
| `timeout` | `12.0` | Ağ zaman aşımı (saniye). |
| `delay` | `0.08` | İstekler arası kısa gecikme. |
| `verify_tls` | `false` | TLS sertifika doğrulaması; OSINT hedeflerinde uyumluluk için varsayılan kapalı. |
| `max_body` | `140000` | HTTP yanıt gövdesi üst sınırı (byte). |
| `country_code` | `"90"` | Telefon normalizasyonunda varsayılan ülke kodu. |
| `use_proxy` | `false` | Proxy modu. |
| `dry_run` | `false` | Ağ isteklerini engelleme. |
| `proxy_policy` | `"round-robin"` | `round-robin`, `random`, `fastest`. |
| `api_keys` | boş | `hibp`, `shodan`, `virustotal`, `numverify`. |
| `last_targets` | `[]` | Son kullanılan hedefler. |

> **TLS notu:** `verify_tls=false` varsayılanı, sertifikası hatalı/self-signed OSINT hedeflerinde taramayı sürdürebilmek içindir. Hassas trafikte `settings.json` içinde `"verify_tls": true` yapın.

### Raporlar ve workspace

- OSINT, hesaplar ve webscan taramaları otomatik olarak `reports/YYYYMMDD_HHMMSS_<tür>.json` ve `.md` üretir.
- `--output PATH` ayrıca JSON çıktısını istediğiniz yola yazar.
- Pipeline çıktıları hedefe özel workspace altında JSON, Markdown ve HTML olarak saklanır.
- Workspace hedef adı arındırılır; `..` ve yol ayırıcıları etkisizleştirilir; HTML raporlarında kullanıcı verisi kaçırılır (escape).

### Loglama ve maskeleme

- `argus.log` dönen dosya handler'ı ile yazılır.
- URL içindeki `user:pass@` bilgisi, `api_key=`, `token=`, `secret=`, `password=` ve `Bearer ...` değerleri maskelenir.
- POSIX sistemlerde ayar, rapor ve log dosyaları `600` izinle yazılır.
- `--verbose` ek konsol logu ekler; normal modda yalnızca dosya logu tutulur.

### Profil izolasyonu (Python API)

```python
from pathlib import Path
from arguskit import runtime

with runtime.activate(runtime.AppContext(home=Path("/tmp/profile-a"), threads=8, timeout=5, dry_run=True)):
    # store, config, net ve workspace bu profil altında çalışır
    ...
```

`AppContext` alanları: `home`, `threads`, `timeout`, `delay`, `dry_run`, `use_proxy`, `extras`.

---

<a id="mimari"></a>
## Mimari

```text
argus/
├── argus.py                     # kaynaktan çalıştırma giriş noktası
├── pyproject.toml               # paketleme, extras, kalite araçları
├── arguskit/
│   ├── __init__.py              # sürüm ve paket kimliği
│   ├── __main__.py              # CLI, menü, tarama dağıtımı, çıkış kodları
│   ├── net.py                   # HTTP, proxy, SOCKS, DoH, TLS, WHOIS, geo
│   ├── store.py                 # ayarlar, raporlar, loglar, CSV
│   ├── config.py                # kalıcı yapılandırma ve geçmiş
│   ├── runtime.py               # izole AppContext profilleri
│   ├── logging_setup.py         # dönen log + kimlik bilgisi maskeleme
│   ├── workspace.py             # hedef workspace + JSON/MD/HTML/CSV
│   ├── platform_ops.py          # Windows/Linux/WSL algılama ve komutlar
│   ├── concurrent_ops.py        # thread-pool yardımcısı
│   ├── terminal.py              # platforma özel terminal görünümleri
│   ├── theme.py                 # renkler, banner, tablolar, ilerleme
│   ├── ui.py                    # menüler, sorular, pager
│   ├── i18n.py                  # TR/EN metin tablosu
│   ├── data.py                  # statik site/port/dork/wordlist verileri
│   └── modules/
│       ├── osint.py             # domain, IP, telefon, e-posta, kişi, dork, full
│       ├── accounts.py          # kullanıcı adı/e-posta hesapları
│       ├── webscan.py           # fingerprint, header, TLS, path, port, subdomain
│       ├── pipeline.py          # Wayback + JS + parametre pipeline
│       ├── proxies.py           # proxy havuzu ve rotasyon
│       ├── utils.py             # kodek, hash, JWT, IOC, EXIF, CIDR, üretici
│       ├── sysrecon.py          # yerel sistem ve ağ keşfi
│       ├── recon_extra.py       # crt.sh, RDAP, DNSBL, toplu DNS
│       ├── kali.py              # Kali araçları
│       └── settings.py          # ayarlar ve geçmiş
├── tests/                       # konu bazlı pytest paketi
├── .github/workflows/           # CI ve release
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

### Ağ akışı

```text
CLI / menü / Python API
        │
        ▼
arguskit.modules.*  (OSINT, accounts, webscan, pipeline, proxies)
        │
        ▼
arguskit.net  ──►  proxy seçimi / fail-closed
        │           HTTP(S), SOCKS4/5, CONNECT
        ├────────►  DNS-over-HTTPS (Cloudflare)
        ├────────►  TLS sertifika incelemesi
        ├────────►  WHOIS / crt.sh / geo / Wayback
        └────────►  dry-run ve istatistikler
        │
        ▼
store / workspace  ──►  JSON, Markdown, HTML, CSV
```

| Katman | Sorumluluk |
| --- | --- |
| `__main__.py` | Argümanlar, tarama dağıtımı, menüler, çıkış kodları, geçici override'lar. |
| `modules/*` | Alan mantığı, hedef doğrulama, bulgu üretimi, raporlama. |
| `net.py` | Tüm ağ erişimi; proxy, timeout, retry, TLS, DNS, istatistik. |
| `store.py` / `workspace.py` | Kalıcılık, atomik yazma, izinler, çıktı formatları. |
| `platform_ops.py` | İşletim sistemi farklarını tek arayüzde toplama. |
| `runtime.py` | Profil izolasyonu ve geri yükleme. |

---

<a id="python-api"></a>
## Python API

Modül fonksiyonları doğrudan çağrılabilir. Çoğu fonksiyon ayrıca konsola yazar; temiz veri için çıktıyı yönlendirin:

```python
import contextlib
import io

from arguskit.modules import osint

buffer = io.StringIO()
with contextlib.redirect_stdout(buffer):
    report = osint.domain_report("example.com")

print(report["dns"])
print(report["tls"]["days_left"])
```

### Ağ katmanını doğrudan kullanma

```python
from arguskit import net, store

store.SETTINGS["timeout"] = 10
store.SETTINGS["dry_run"] = False
net.sync_state()

response = net.get("https://example.com", retries=1, timeout=10)
print(response.status, response.header("server"))
```

### Toplu kullanıcı adı taraması

```python
from arguskit.modules import accounts

report = accounts.scan("johndoe", threads=16)
for hit in report["found"]:
    print(hit["site"], hit["url"], hit["state"])
```

### Workspace çıktısı

```python
from arguskit import workspace

ws = workspace.get_workspace("example.com")
workspace.save_json(ws, "custom", {"ok": True})
workspace.save_markdown(ws, "custom", "Özel Rapor", {"Bulgular": ["a", "b"]})
workspace.save_html(ws, "custom", "Özel Rapor", {"Bulgular": ["<script>kaçırılır</script>"]})
```

> `workspace.save_html` kullanıcı verisini HTML-escape eder; workspace yolu hedef dışına çıkamaz.

---

<a id="guvenlik"></a>
## Güvenlik ve tasarım kararları

- **Yetkilendirme:** Yalnızca izinli hedeflerde kullanın. ARGUS otomatik olarak izin doğrulaması yapmaz.
- **Fail-closed proxy:** `use_proxy=true` ve kullanılabilir proxy yoksa ağ isteği başarısız olur; gizli doğrudan bağlantı yapılmaz.
- **Dry-run:** `--dry-run` tüm ağ katmanını devre dışı bırakır; modüller `dry-run: agi istegi atlandi` hatası alır.
- **Geçici override:** CLI `--threads`, `--timeout`, `--dry-run` değerleri `Settings.override` ile tutulur ve `save()` sırasında orijinal değerler yazılır. Bu değerler diske sızmaz.
- **Atomik yazma:** Ayar ve proxy dosyaları önce `.tmp` dosyasına yazılır, sonra atomik olarak değiştirilir.
- **Dosya izinleri:** POSIX'te hassas dosyalar `chmod 600` ile korunur. Windows'ta bu koruma sınırlıdır.
- **Maskeleme:** Loglarda URL kimlik bilgileri, API anahtarları, token, secret ve parola değerleri maskelenir.
- **Workspace güvenliği:** Hedef adı arındırılır; `..` ve mutlak yol denemeleri workspace dışına çıkamaz.
- **HTML kaçışı:** Rapor HTML'ine gömülen tüm bulgular `html.escape` ile kaçırılır.
- **TLS doğrulaması:** Varsayılan olarak kapalıdır (`verify_tls=false`). Sertifika raporu yine de sertifikayı okur. Yüksek güvenlikli kullanımda `verify_tls=true` yapın.
- **API anahtarları:** Düz metin `settings.json` içinde tutulur; disk şifrelemesi veya işletim sistemi anahtar kasası kullanın.
- **Üçüncü taraf servisler:** crt.sh, Wayback, ip-api, HIBP, Shodan, VirusTotal ve Numverify kendi kullanım koşullarına tabidir. Rate limit ve kesintiler ARGUS hatası değildir.

---

<a id="testler"></a>
## Testler ve kalite kapıları

```bash
# Tüm testler
python -m pytest -q

# Lint
python -m ruff check arguskit tests test_argus.py

# Tipler
python -m mypy

# Güvenlik taraması
python -m bandit -q -r arguskit -ll

# Bağımlılık denetimi
python -m pip_audit . --progress-spinner off

# Paketleme
python -m build
```

Çekirdek kapsam kapısı (`%85` alt sınır):

```bash
python -m coverage run -m pytest -q
python -m coverage report --fail-under=85 \
  --include="arguskit/net.py,arguskit/config.py,arguskit/store.py,arguskit/runtime.py,arguskit/workspace.py,arguskit/logging_setup.py,arguskit/concurrent_ops.py,arguskit/data.py,arguskit/i18n.py"
```

Mevcut durum (yerel doğrulama):

| Metrik | Değer |
| --- | --- |
| Test | **176 passed + 15 subtests** |
| Çekirdek kapsam | **%92** (eşik %85) |
| Ruff | temiz |
| Mypy | 0 hata (26 dosya) |
| Bandit | 0 bulgu |
| pip-audit | bilinen güvenlik açığı yok |
| CI matrisi | Ubuntu / Windows / macOS × Python 3.10–3.13 |

Eski tek dosyalı koşum uyumluluğu için:

```bash
python -m unittest test_argus
```

Release akışı `v*` etiketiyle tetiklenir: sürüm etiketi kontrolü, sdist/wheel build, temiz venv'de wheel smoke testi, artifact yükleme ve GitHub release.

---

<a id="sorun-giderme"></a>
## Sorun giderme

| Belirti | Neden / çözüm |
| --- | --- |
| `argus: command not found` | `python -m pip install -e .` çalıştırın veya `python -m arguskit` kullanın. |
| Proxy açıkken hiç istek gitmiyor | Havuz boş veya tüm proxy'ler ölü. Proxy Manager → "Tümünü test et" veya proxy modunu kapatın. Fail-closed tasarım gereğidir. |
| HIBP `http 401` | HIBP anahtarı yok/geçersiz. Settings → API anahtarları. |
| Telefon ülkesi `BILINMIYOR` | `pip install -e ".[phone]"` ile `phonenumbers` kurun. |
| Wayback / crt.sh boş dönüyor | Dış servis rate limiti veya kesintisi; farklı hedefle tekrar deneyin. |
| Kali araçları `kurulu degil` | `sudo apt install ...` veya `kali-tools-information-gathering`. |
| Kali menüsü görünmüyor | Yerel Windows'ta gizlidir; WSL Kali içinde çalıştırın. |
| Windows'ta bozuk Türkçe karakter | Windows Terminal kullanın; eski `conhost` UTF-8 desteklemez. |
| Renkler görünmüyor | `NO_COLOR` / `ARGUS_NO_COLOR` ayarlı veya çıktı TTY değil. Bilinçli kapatma: `--no-color`. |
| `PermissionError: argus.log` | Log dosyası başka oturumda açık. Oturumu kapatın veya `ARGUS_HOME` ile ayrı profil kullanın. |
| Testler gerçek profile dokunuyor gibi | `TempHomeMixin` kullanın veya `ARGUS_HOME`/`HOME` yönlendirin. |
| `pip-audit` ağ hatası | Denetim dış servise bağlanır; çevrimdışı ortamda atlayın. |
| Geçersiz hedef `rc=1` | Domain/IP/telefon formatını kontrol edin; `--scan` değerleri `rc=2` verir. |

---

<a id="sinirlamalar"></a>
## Sınırlamalar ve bilinen davranışlar

- **Hesap tarama sonuçları heuristic'tir.** Site HTML'i, bot koruması ve giriş duvarı nedeniyle `possible`/`unknown` yanlış olabilir; kesin kanıt olarak kullanılmamalıdır.
- **Ücretsiz proxy listeleri güvenilmez ve güvensiz olabilir.** Trafiği gözetleyebilirler; hassas işlemlerde kullanmayın.
- **TLS doğrulaması varsayılan kapalıdır.** `verify_tls=true` ile sıkılaştırın.
- **Dry-run yerel çıktı üretebilir.** Ağ isteği gitmez, ancak rapor/geçmiş dosyaları oluşabilir.
- **`--quiet` tamamen sessiz değildir.** Banner ve ilerleme kapanır; tarama sonucu JSON olarak stdout'a yazılır.
- **Dış servis bağımlılıkları:** crt.sh, Wayback CDX, ip-api (HTTP), Cloudflare DoH, ipify/ifconfig/icanhazip, HIBP, Shodan, VirusTotal ve Numverify. Kesinti, rate limit veya değişen yanıt şemaları sonuçları etkileyebilir.
- **API anahtarları düz metindir.** Paylaşılan makinelerde profil dizinini koruyun.
- **Kali araçları opsiyoneldir.** Windows'ta çoğu araç yoktur; WSL Kali önerilir.
- **macOS'ta sysrecon** POSIX araçlarının mevcudiyetine bağlıdır; tüm alanlar her ortamda dolu olmayabilir.
- **JWT decode imza doğrulamaz.** Yalnızca içerik incelemesi içindir.

---

<a id="katki"></a>
## Katkı

Katkı kuralları, geliştirme ortamı ve zorunlu kalite kapıları için [CONTRIBUTING.md](CONTRIBUTING.md) dosyasına bakın.

- Yeni özellikler için test ekleyin.
- `ruff`, `mypy`, `pytest`, çekirdek kapsam (`≥85`), `bandit` ve `pip-audit` kapılarını yeşil tutun.
- Kullanıcıya görünen metinlerde Türkçe/İngilizce `i18n` anahtarlarını kullanın.
- Ağ erişimini doğrudan `urllib`/`socket` ile değil, `arguskit.net` üzerinden yapın.

Güvenlik açıkları için lütfen [SECURITY.md](SECURITY.md) sürecini izleyin; herkese açık issue açmayın.

---

<a id="lisans"></a>
## Lisans

MIT License — ayrıntılar için [LICENSE](LICENSE).

Sürüm geçmişi: [CHANGELOG.md](CHANGELOG.md)
