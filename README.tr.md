<div align="center">

<img src="assets/logo/logo.svg" width="112" alt="Culvert VPN logosu">

<h1>Culvert VPN</h1>

Öğrenmek için küçük bir VPN: cihazlarınız arasında şifreli tünel kurar ve WireGuard protokolünü konuşur.

[Web sitesi](https://culvert-vpn.nafru.com/) | [İndirme](https://github.com/0furkancolak/culvert-vpn/releases/latest) | [Destek](https://github.com/sponsors/nafrucom)

[English](README.md) | Türkçe | [Deutsch](README.de.md)

[![Son sürüm](https://img.shields.io/github/v/release/0furkancolak/culvert-vpn)](https://github.com/0furkancolak/culvert-vpn/releases/latest)
[![CI durumu](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml)
[![Lisans: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

</div>

![Culvert VPN'in terminal çıktısı: init iki cihazın ayarını ve anahtarlarını üretir, check adresleri ve karşı cihazı gösterir](docs/ekran.png)

> **Bu bir öğrenme projesidir, gerçek trafiği korumak için uygun değildir.** Şifrelemeyi kullanma biçimi bağımsız bir güvenlik denetiminden geçmedi. Önemli trafik için WireGuard veya Tailscale tercih edilebilir.
>
> **Windows'ta henüz tünel açamaz**, macOS'ta ise gerçek bir tünel hiç denenmedi.

## Neden

Evdeki bilgisayara dışarıdan ulaşmak için hazır bir VPN kurarsınız ve çalışır, ama içeride ne olduğu görünmez. Çalışmadığında da nedenini bulmak zordur: anahtar mı yanlış, rota mı, güvenlik duvarı mı?

Culvert VPN, okuyup deneyebileceğiniz küçük bir Rust programıdır. Şifreleme burada yazılmadı: WireGuard protokolünü Cloudflare'in [boringtun](https://github.com/cloudflare/boringtun) kitaplığı yürütür, tünelin geri kalanı bu depodadır. Bağlantı kurulamazsa `doctor` komutu sorunun nerede olduğunu düz cümleyle yazar.

## Özellikler

- **Ağı tek komut oluşturur.** `init` iki veya daha çok cihazın ayarını ve anahtarlarını üretir, `add-device` sonradan yeni cihaz ekler.
- **Trafik iki yönde de denetlenir.** Cihaza izin verilmeyen kaynak adresleri, tekrarlanan paketler ve tekrarlanan el sıkışmalar düşürülür.
- **Adresi değişen cihazı izler**, örneğin Wi-Fi'dan mobil ağa geçeni. Uykudan sonra yeniden bağlanır.
- **`doctor` sorunun nedenini arar**: saat, ayar, anahtar izinleri, port, rotalar, paket boyutu ve el sıkışma.
- **Canlı ekran** cihazları, hızı, gecikmeyi ve son el sıkışmayı gösterir.
- **WireGuard ayarlarını içe ve dışa aktarır**, telefon uygulaması için QR kod resmi de üretir.
- **Özel anahtarlar ekrana hiç yazılmaz.** Yalnızca sahibinin okuyabildiği dosyalarda durur (Windows'ta yöneticiler ve sistem de okuyabilir).

## Kurulum

**macOS ve Linux**, [Homebrew](https://brew.sh) ile. Mac paketi Apple Silicon ve Intel işlemcide çalışır:

```sh
brew install 0furkancolak/tap/culvert-vpn
```

**Windows**, [Scoop](https://scoop.sh) ile:

```powershell
scoop bucket add 0furkancolak https://github.com/0furkancolak/scoop-bucket
scoop install culvert-vpn
```

**Kurulum dosyaları ve arşivler** [son sürümün sayfasındadır](https://github.com/0furkancolak/culvert-vpn/releases/latest):

| Sistem | Dosya |
| --- | --- |
| Windows (x86_64) | `-setup.exe` veya `.zip` |
| Debian ve Ubuntu (x86_64) | `.deb` |
| Diğer Linux sistemleri (x86_64, glibc 2.35 veya yenisi) | `.tar.gz` |
| macOS (Apple Silicon ve Intel) | `.zip` |

Mac paketi imzalı ve Apple onaylıdır. Windows dosyaları imzasızdır, elle indirilen dosya açılırken Windows uyarır. İndirilen dosyayı aynı sayfadaki `SHA256SUMS` ile karşılaştırabilirsiniz.

Linux'ta `ip` komutu gerekir. Windows'ta yalnızca anahtar ve ayar üretimi, ayar denetimi, WireGuard biçimine çevirme ve QR kod çalışır.

**Kaynaktan**, güncel kararlı Rust ile:

```sh
git clone https://github.com/0furkancolak/culvert-vpn
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Hızlı başlangıç

Birinci cihazda iki cihazlık ağ oluşturulur ve tünel başlatılır. Diğer cihaz bu cihaza verilen adresten ve UDP portundan ulaşabilmelidir:

```sh
sudo culvert-vpn init vpn vpn.example.com:51820
sudo culvert-vpn run vpn/first/culvert.toml
```

`vpn/second` klasörü `scp` gibi güvenli bir yolla diğer cihaza kopyalanır ve birinci cihazdan silinir, çünkü içinde özel anahtar vardır. Ardından ikinci cihazda:

```sh
sudo culvert-vpn run second/culvert.toml
sudo culvert-vpn ping first                       # başka bir terminalde
```

Çalışan tüneli izleyebilir, sorunun nedenini arayabilir veya tüneli kapatabilirsiniz:

```sh
sudo culvert-vpn status --watch                   # canlı ekran, q ile kapanır
sudo culvert-vpn doctor second/culvert.toml       # sorunun nedenini arar
sudo culvert-vpn down                             # tüneli kapatır
```

## Sınırlar

- **Güvenlik denetiminden geçmedi.** Önemli trafik için kullanılmamalıdır.
- **Windows'ta tünel yoktur.** Gereken Wintun sürücüsü henüz programa eklenmedi. `run`, `down`, `reload`, `status` ve `ping` yalnızca bunu bildirir.
- **macOS'ta gerçek tünel arayüzü hiç açılmadı**, yani orada trafik taşıyıp taşımadığı bilinmiyor.
- **Sistemdeki daha dar bir rota tünelin önüne geçer ve o trafik şifresiz gider.** Program böyle bir rota için uyarır ama trafiği durdurmaz.
- Gerçek iki cihaz arasında, NAT arkasında ve internet üzerinden denenmedi. Gerçek arayüzlü denemeler tek bir Linux makinesinde yapıldı.
- NAT delme ve aktarma sunucusu yoktur. En az bir cihaza diğerlerinden ulaşılabilmelidir.
- Bütün trafiği tünelden geçirme (`0.0.0.0/0`) desteklenmez.
- WireGuard uyumu `wireguard-go` ile denendi, Linux çekirdeği ve resmi uygulamalarla denenmedi.

[Tam liste](docs/usage.tr.md#sınırlar) neyin nasıl denendiğini de anlatır.

## Belgeler

- [Kullanım kılavuzu](docs/usage.tr.md): bütün komutlar ve ayarlar, elle kurulum, çalışma biçimi, hız ve testler
- [CHANGELOG.md](CHANGELOG.md): sürümlerdeki değişiklikler

## Katkı

Hataları ve eksik bulduklarınızı [issue](https://github.com/0furkancolak/culvert-vpn/issues) olarak yazabilirsiniz. Pull request göndermeden önce testleri çalıştırabilirsiniz:

```sh
cargo test
```

Güvenlik açıkları herkese açık issue olarak yazılmamalıdır, özel bildirim yolu [SECURITY.md](SECURITY.md) dosyasındadır. Diğer konular için [Nafru iletişim sayfasını](https://nafru.com/tr/iletisim) kullanabilirsiniz.

## Destek

Culvert VPN ücretsizdir ve destek olsanız da olmasanız da bütün özellikleri ücretsiz kalır. İşinize yarıyorsa çalışmayı [GitHub Sponsors](https://github.com/sponsors/nafrucom) üzerinden destekleyebilirsiniz.

## Lisans

[Apache-2.0](LICENSE). Programın içindeki kitaplıkların lisansları [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) dosyasındadır.

WireGuard, Jason A. Donenfeld'in tescilli markasıdır. Bu proje WireGuard, Tailscale veya Cloudflare ile bağlantılı değildir.
