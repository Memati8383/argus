# ARGUS

**All-in-one Recon & Gathering Unified Suite** — Linux / WSL / Windows için OSINT, hesap tarama, web keşif ve ağ analizi konsolu.

> **Yasal uyarı:** ARGUS yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemlerde kullanılmak üzere tasarlanmıştır. Yetkisiz tarama, kimlik bilgisi denemesi ve gizlilik ihlali yasa dışıdır. Ayrıntılar için [SECURITY.md](SECURITY.md).

## Özellikler

- **OSINT Intelligence** — Domain (DNS, WHOIS, RDAP, TLS, GeoIP), IP, telefon, kişi ve Google Dork analizleri
- **Account Checker** — 100+ sitede kullanıcı adı, e-posta ve breach kontrolü (opsiyonel Sherlock / Holehe)
- **Recon Pipeline** — `crt.sh` alt alan adı keşfi, toplu DNS, Wayback URL madenciliği, JS endpoint/secret taraması
- **Proxy Manager** — HTTP/HTTPS/SOCKS4/SOCKS5 havuzu, sağlık testi, rotasyon politikaları ve fail-closed mod
- **Utilities & SysRecon** — Base64/Hex/ROT13/Morse, hash tanıma, JWT, IOC, CIDR, EXIF, şifre gücü, sistem keşfi
- **OS-Aware Terminal** — Linux/WSL ve Windows için ayrı açılış ekranı, renk körü dostu `NO_COLOR`
- **Otomasyon dostu** — `--json`, `--output`, `--quiet`, `--dry-run`, `--yes` ve anlamlı çıkış kodları

## Kurulum

```bash
git clone https://github.com/Memati8383/argus.git
cd argus
python -m pip install -e .
```

Telefon analizi (opsiyonel `phonenumbers`):

```bash
python -m pip install -e ".[phone]"
```

Geliştirme araçları:

```bash
python -m pip install -e ".[dev]"
```

Python 3.10+ gerekir.

## Kullanım

İnteraktif konsol:

```bash
python -m arguskit
argus                      # kurulumdan sonra
```

Tek modül açmak:

```bash
python -m arguskit --osint
python -m arguskit --accounts
python -m arguskit --webscan
python -m arguskit --proxies
python -m arguskit --sysrecon
python -m arguskit --settings
```

### Tek seferlik (non-interactive) tarama

```bash
# JSON çıktısını boru hattına ver
argus --scan domain --target example.com --json | jq .

# Username taraması, dosyaya yaz
argus --scan username --target johndoe --json --output out.json

# Ağ isteği atmadan ne yapacağını göster
argus --scan full --target example.com --dry-run --json

# Onay sorularını otomatik geç
argus --yes --threads 16 --timeout 8
```

Desteklenen `--scan` değerleri: `domain`, `ip`, `phone`, `username`, `email`, `person`, `dork`, `full`.

### Global bayraklar

| Bayrak | Açıklama |
| --- | --- |
| `--json` | stdout'a makine okunabilir JSON yazar |
| `--quiet` | banner/animasyon ve ilerleme çıktısını susturur |
| `--output PATH` | sonucu dosyaya yazar |
| `--dry-run` | hiçbir ağ isteği göndermez |
| `--yes` | onay sorularını otomatik `evet` kabul eder |
| `--threads N` | iş parçacığı sayısını geçici olarak değiştirir (1-64) |
| `--timeout N` | ağ zaman aşımını saniye cinsinden değiştirir |
| `--verbose` | hata ayıklama günlüğünü stderr ve `~/.argus/argus.log`'a yazar |
| `--no-color` / `--no-animation` | renkleri / açılış animasyonunu kapatır |

Çıkış kodları: `0` başarı, `1` çalışma hatası, `2` geçersiz argüman, `130` Ctrl+C.

## Yapılandırma ve veri

| Yol | İçerik |
| --- | --- |
| `~/.argus/settings.json` | thread/timeout, proxy politikası, API anahtarları |
| `~/.argus/config.json` | dil, renk tercihi ve arama geçmişi |
| `~/.argus/proxies.json` | proxy havuzu ve sağlık durumu |
| `~/.argus/reports/` | JSON / Markdown / CSV raporları |
| `~/.argus/argus.log` | dönen (rotating) hata ayıklama günlüğü |

`ARGUS_HOME` ortam değişkeni ile tüm veri dizinini taşıyabilirsiniz:

```bash
ARGUS_HOME=/tmp/argus-profile python -m arguskit
```

API anahtarları ve proxy kimlik bilgileri düz metin olarak saklanır; POSIX'te dosya izinleri `600` yapılır ve günlük/raporlarda maskelenir. Hassas anahtarlar için disk şifrelemesi kullanın.

### Profil izolasyonu (Python API)

```python
from pathlib import Path
from arguskit import runtime

with runtime.activate(runtime.AppContext(home=Path("/tmp/profile-a"), threads=8, timeout=5)):
    ...  # store/config/net bu profil altında çalışır
```

## Mimari

| Modül | Sorumluluk |
| --- | --- |
| `arguskit/__main__.py` | CLI, interaktif menü, `--scan`, çıkış kodları |
| `arguskit/net.py` | HTTP, SOCKS4/5, DNS-over-HTTPS, TLS, whois, hız limiti, istatistik |
| `arguskit/store.py` | Ayarlar, atomik yazma, raporlar, günlük, CSV |
| `arguskit/config.py` | Kalıcı yapılandırma ve geçmiş |
| `arguskit/runtime.py` | İzole `AppContext` profilleri |
| `arguskit/logging_setup.py` | Dönen günlük ve kimlik bilgisi maskeleme |
| `arguskit/modules/` | OSINT, hesaplar, webscan, proxy, utilities, sysrecon, Kali |
| `tests/` | Konu bazlı pytest paketi |

Ağ erişimi her zaman `arguskit.net` üzerinden yapılır; böylece proxy, timeout, retry ve dry-run davranışı tüm modüllerde tutarlı kalır.

## Testler ve kalite kapıları

```bash
python -m pytest -q
python -m ruff check arguskit tests test_argus.py
python -m mypy
python -m bandit -q -r arguskit -ll
```

Çekirdek kapsam kapısı (%85):

```bash
python -m coverage run -m pytest -q
python -m coverage report --fail-under=85 \
  --include="arguskit/net.py,arguskit/config.py,arguskit/store.py,arguskit/runtime.py,arguskit/workspace.py,arguskit/logging_setup.py,arguskit/concurrent_ops.py,arguskit/data.py,arguskit/i18n.py"
```

Eski tek dosyalı koşum uyumluluk için korunur:

```bash
python -m unittest test_argus
```

## Sorun giderme

| Belirti | Çözüm |
| --- | --- |
| Proxy açıkken hiç istek gitmiyor | Havuzda test edilmiş proxy yok; Proxy Manager → "Tümünü test et" veya `--dry-run` kullanın |
| Renkler görünmüyor | `NO_COLOR` / `ARGUS_NO_COLOR` ayarlı olabilir; `--no-color` bilinçli kapatır |
| Windows'ta bozuk Türkçe karakter | Windows Terminal kullanın; eski `conhost` UTF-8 desteklemez |
| Telefon ülkesi "BILINMIYOR" | `pip install -e ".[phone]"` ile `phonenumbers` kurun |
| Testler `PermissionError` veriyor | Eski sürümden kalan `~/.argus/argus.log` açık olabilir; oturumu kapatıp tekrar deneyin |

## Katkı

Bkz. [CONTRIBUTING.md](CONTRIBUTING.md). Güvenlik açıkları için [SECURITY.md](SECURITY.md).

## Lisans

MIT — bkz. [LICENSE](LICENSE).
