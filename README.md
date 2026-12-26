<p align="center"><img src="assets/logo/logo.svg" width="160" alt="culvert-vpn logosu: altından su geçen taş kemer"></p>

# culvert-vpn

[English](README.en.md)

İki veya daha çok cihaz arasında UDP üzerinden şifreli tünel kurar (küçük Tailscale).

> **Bu bir öğrenme projesidir, gerçek trafiği korumak için uygun değildir.** Programın şifrelemeyi kullanma biçimi bağımsız bir güvenlik denetiminden geçmedi, önemli trafik için kullanılmamalıdır. Gerçek kullanım için WireGuard veya Tailscale tercih edilebilir.

Şifreleme bu depoda yazılmadı. WireGuard protokolünü Cloudflare'in [`boringtun`](https://github.com/cloudflare/boringtun) kütüphanesi yürütür.

**WireGuard ile uyumlu mu?** Evet, aynı protokolü konuşur ve anahtar biçimi `wg` ile aynıdır. `wireguard-go` ile iki yönlü ping, 50 MB TCP aktarımı, 2,5 dakikalık bağlantıda anahtar yenileme ve adres değişikliği Linux'ta denendi. Adresi değişen taraf culvert-vpn olduğunda kesinti görülmedi. `wireguard-go` olduğunda ise o yeni adresinden paket göndermeye başlayana kadar yaklaşık 15 saniye bağlantı kesildi. Linux çekirdeğindeki WireGuard ve resmi uygulamalarla denenmedi. Ayar dosyasının biçimi farklıdır, `import` ve `export` komutları iki biçim arasında çevirir. Dışa aktarılan ayar, önceden paylaşılan anahtarla birlikte `wireguard-go` üzerinde denendi.

## Ne yapar

- Anahtar çifti üretir. Özel anahtar dosyası `0600` izniyle (Windows'ta yalnızca sahibine, yöneticilere ve sisteme açık olarak) yazılır, var olan dosyanın üzerine yazılmaz.
- Sanal ağ arayüzü (TUN) açar, adresini ve rotalarını ayarlar, paketleri şifreleyip karşı cihaza taşır.
- Karşı cihazın kullanmasına izin verilmeyen kaynak adresleri düşürür.
- Tekrar gönderilen paketleri ve el sıkışmaları reddeder.
- Adresi değişen cihazı (örneğin Wi-Fi'dan mobil ağa geçen) izler.
- Karşı cihazı alan adıyla bulabilir, bağlantı kopunca adı yeniden çözer.
- Uykudan uyanınca beklemeden yeniden bağlanır.
- Tünel içinde IPv4 ve IPv6 adresi birlikte kullanılabilir.
- İstenen sayıda cihaz için hazır ayar üretir, sonradan cihaz ekler, ayarı çalışırken yeniden okur.
- Durumu canlı ekranda gösterir, bağlantı sorununun nedenini arar, arka planda çalışabilir.
- WireGuard ayarını içe ve dışa aktarır.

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

Kurulum dosyaları [son sürümün sayfasında](https://github.com/0furkancolak/culvert-vpn/releases/latest): Windows için `-setup.exe`, Debian ve Ubuntu için `.deb`. Windows dosyası imzasız olduğu için ilk açılışta uyarı çıkar.

> **Windows'ta tünel henüz açılamaz.** Anahtar ve ayar üretimi, ayar denetimi, WireGuard biçimine çevirme ve QR kod çalışır. `run`, `down`, `reload`, `status` ve `ping` bunu söyleyip hata verir. Üretilen ayar bir Linux veya macOS cihazda ya da `export` ile WireGuard uygulamasında kullanılabilir.

Linux'ta `ip` komutu gerekir, macOS'ta `ifconfig` ve `route` sistemle gelir.

**Paketten:** Yayımlanan sürümler [Releases](https://github.com/0furkancolak/culvert-vpn/releases) sayfasında yer alır. Linux (x86_64) paketi `.tar.gz`, macOS (Apple Silicon ve Intel) ve Windows (x86_64) paketleri `.zip` biçimindedir. İndirilen dosya yanındaki `SHA256SUMS` ile karşılaştırılabilir:

```sh
sha256sum --check --ignore-missing SHA256SUMS    # macOS'ta: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf culvert-vpn-0.2.0-x86_64-unknown-linux-gnu.tar.gz
sudo install culvert-vpn-0.2.0-x86_64-unknown-linux-gnu/culvert-vpn /usr/local/bin/
```

macOS'ta `.zip` paketi Finder ile veya `unzip` ile açılabilir. `/usr/local/bin` klasörü yeni bir Mac'te bulunmayabilir, `sudo mkdir -p /usr/local/bin` ile oluşturulabilir.

Mac paketi imzalı ve Apple onaylıdır. Windows paketi imzasızdır, elle indirilirse Windows ilk açılışta uyarabilir.

**Kaynaktan:** Güncel kararlı Rust gerekir.

```sh
git clone https://github.com/0furkancolak/culvert-vpn.git
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Çalıştırma

En kısa yol, iki cihazın ayarını birlikte üretmektir. Komuta yeni bir klasör adı ve birinci cihazın dışarıdan erişilen adresi verilir:

```console
$ sudo culvert-vpn init vpn vpn.example.com:51820
Created configs and keys for 2 devices.

First device, reached at vpn.example.com:51820:
  sudo culvert-vpn run vpn/first/culvert.toml
  UDP port 51820 must be open to the other devices.

Device second:
  COPY THIS FOLDER TO IT: vpn/second
  It holds that device's private key, so use a secure way such as scp,
  and delete it here afterwards. Nothing else needs to be copied.
  Then run there: sudo culvert-vpn run second/culvert.toml
```

Özel anahtarlar ekrana yazılmaz, klasörlere yalnızca sahibi girebilir. Üretilen ayar `0.0.0.0` dinler, yani bütün ağ arayüzlerinden erişilir. Özel anahtarın cihazdan hiç çıkmaması istenirse aşağıdaki [elle kurulum](#elle-kurulum) kullanılabilir.

Ayar, arayüz açmadan denetlenebilir. Alan adı bu sırada çözülmez:

```console
$ sudo culvert-vpn check vpn/first/culvert.toml
vpn/first/culvert.toml is valid
  addresses: 10.77.0.1/24
  listen: 0.0.0.0:51820
  public key: zW1d...
  peer second q3Vv...
    allowed IPs: 10.77.0.2/32
    endpoint: none, waits for the peer
```

İki cihazda da başlatılır, Ctrl+C ile kapatılır:

```console
$ sudo culvert-vpn run vpn/first/culvert.toml
interface culvert0 is up with address 10.77.0.1/24
listening on 0.0.0.0:51820, press Ctrl+C to stop
peer second connected
^Cstopped
```

Tünel açıkken ikinci cihazdan `sudo culvert-vpn ping first` ile denenebilir.

### İkiden çok cihaz

`init --devices 5` beş cihaz üretir. Diğer cihazların hepsi birinciye bağlanır. Birbirlerine onun üzerinden ulaşabilmeleri için birinci cihazda paket iletimi açılmalıdır, komut bunun için gereken `sysctl` satırını yazar.

Çalışan bir kuruluma cihaz eklemek için birinci cihazda:

```console
$ sudo culvert-vpn add-device vpn/first/culvert.toml vpn/phone vpn.example.com:51820
...
ADD THIS TO vpn/first/culvert.toml ON THIS DEVICE, then run: sudo culvert-vpn reload

[[peer]]
name = "phone"
public_key = "..."
allowed_ips = ["10.77.0.3/32"]
```

Klasörün adı cihazın adı olur, boş adres kendiliğinden seçilir. Var olan ayar dosyası değiştirilmez.

Tünel ağı `--network 10.80.0.0/24` ile seçilebilir (IPv6 ağı için yinelenebilir), `--ipv6` rastgele bir özel IPv6 ağı ekler. Ağ seçilmezse `10.77.0.0/24` kullanılır, bu cihazda o ağ zaten varsa sıradaki boş ağ seçilir.

### Çalışan tünel

| Komut | Ne yapar |
| --- | --- |
| `run ayar.toml --background --log-file vpn.log` | Tüneli arka planda başlatır. Kayıt dosyası 5 MB olunca `vpn.log.1` adıyla saklanır |
| `down [arayüz]` | Tüneli kapatır |
| `reload [arayüz]` | Ayarı yeniden okutur (`SIGHUP` da aynı işi yapar). Ayar bozuksa hiçbir şey değişmez, değişmeyen cihazların bağlantısı kopmaz. `[interface]` bölümü için yeniden başlatmak gerekir |
| `status [arayüz]` | Durumu yazar, `--json` programlar içindir, `--watch` canlı ekran açar |
| `ping cihaz` | Cihaza adıyla ping atar |
| `doctor ayar.toml` | Çalışmayan tünelin nedenini arar |

Arayüz adı yalnızca birden çok tünel çalışıyorsa gerekir.

```console
$ sudo culvert-vpn status
interface culvert0
  addresses: 10.77.0.1/24
  public key: zW1d...
  listening on: 0.0.0.0:51820
  dropped packets: 0

  peer second q3Vv...
    endpoint: 198.51.100.7:40859
    allowed IPs: 10.77.0.2/32
    last handshake: 24 s ago, answered in 12 ms
    traffic: 5.0 KiB sent, 4.8 KiB received
```

`status --watch` cihazları, son el sıkışmayı, anlık hızı ve gecikmeyi saniyede bir yeniler, `q` ile kapanır. Gecikme, son el sıkışmanın yanıt süresidir ve yalnızca el sıkışmayı başlatan tarafta görünür.

Tünel yoksa metin çıktısı hata verir, JSON çıktısı `[]` olur. Bilgi `/var/run/culvert-vpn` altındaki yerel soketten okunur, klasör `0700`, soket `0600` izinlidir. Özel anahtar bu bilginin içinde yoktur.

`doctor` saati, ayarı, anahtar izinlerini, portu, rotaları, karşı adresin erişilebilirliğini, yolun en büyük paket boyutunu ve el sıkışmayı denetler:

```console
$ sudo culvert-vpn doctor second/culvert.toml
[ ok ] the clock is plausible
[ ok ] the config is valid and only its owner can read the keys
[ ok ] the tunnel runs on interface culvert0
[ ok ] all routes lead into the tunnel
[FAIL] first: nothing listens on 192.0.2.1:51820, start culvert-vpn there or correct the port
[FAIL] first: the way there carries packets of 1400 bytes, set mtu = 1340 on both devices or large transfers will hang
[FAIL] first: no handshake with 192.0.2.1:51820, check that culvert-vpn runs there, ...
error: problems found: 3
```

Denetim karşı adrese tek baytlık bir paket gönderir. Karşı taraf bunu geçersiz paket olarak sayar.

### WireGuard ayarları ve telefon

```sh
sudo culvert-vpn import wg0.conf home            # home/ klasörünü üretir
sudo culvert-vpn export vpn/phone/culvert.toml phone.conf
sudo culvert-vpn export vpn/phone/culvert.toml phone.svg --qr
```

Dışa aktarılan dosya özel anahtarı içerir. Ekrana hiçbir zaman yazılmaz, `0600` izinli yeni bir dosyaya kaydedilir. QR kod da ekrana değil SVG resmine yazılır, WireGuard'ın telefon uygulamasıyla okutulduktan sonra silinmesi önerilir. İçe aktarırken karşılığı olmayan satırların (`DNS`, `PostUp` gibi) adı yazılır.

### Yardımcı çıktılar

Bu komutlar yalnızca ekrana yazar, sistemde bir şey değiştirmez:

- `hosts ayar.toml`: cihaz adları için `/etc/hosts` satırları (Windows'ta `%SystemRoot%\System32\drivers\etc\hosts`).
- `launchd ayar.toml`: macOS'ta açılışta başlayan servis tanımı. Kurulum komutları çıktının başında yazar.
- `completions bash|zsh|fish`: kabuk tamamlama. bash için `eval "$(culvert-vpn completions bash)"`, zsh için `compinit` çağrısından sonra `source <(culvert-vpn completions zsh)` kullanılabilir. macOS ile gelen bash 3.2, bash örneği `source <(...)` biçiminde yazılırsa tamamlamayı yüklemez.

### Elle kurulum

Her iki cihazda bir anahtar üretilir. Komut, karşı tarafa verilecek açık anahtarı yazar:

```sh
sudo culvert-vpn genkey private.key
```

Program arayüz açabilmek için root ile çalıştığından anahtarı da root üretir. Açık anahtar sonradan `sudo culvert-vpn pubkey private.key` ile görülebilir.

Birinci cihaz (adresi `192.0.2.1` olsun), `peer.toml`:

```toml
[interface]
private_key_file = "private.key"
address = "10.7.0.1/24"
listen = "192.0.2.1:51820"

[[peer]]
public_key = "IKINCI_CIHAZIN_ACIK_ANAHTARI"
allowed_ips = ["10.7.0.2/32"]
```

İkinci cihaz, `peer.toml`:

```toml
[interface]
private_key_file = "private.key"
address = "10.7.0.2/24"
listen = "0.0.0.0:51820"

[[peer]]
public_key = "BIRINCI_CIHAZIN_ACIK_ANAHTARI"
allowed_ips = ["10.7.0.1/32"]
endpoint = "192.0.2.1:51820"
keepalive_seconds = 25
```

### Ayarlar

| Alan | Anlamı | Varsayılan |
| --- | --- | --- |
| `private_key_file` | Özel anahtar dosyası. Göreli yol, ayar dosyasının klasörüne göredir | zorunlu |
| `address` | Bu cihazın tünel içindeki adresi. Bir IPv4 ve bir IPv6 birlikte yazılabilir: `["10.7.0.1/24", "fd77::1/64"]` | zorunlu |
| `listen` | Dinlenen UDP adresi | `127.0.0.1:51820` |
| `mtu` | Arayüzün en büyük paket boyutu | `1420` |
| `name` (`[interface]` içinde) | Arayüz adı. macOS'ta `utun7` gibi olmalıdır | ilk boş ad |
| `name` (`[[peer]]` içinde) | Cihazın adı: harf, rakam ve `-`. Çıktılarda, `ping` ve `hosts` komutlarında kullanılır | yok |
| `public_key` | Karşı cihazın açık anahtarı | zorunlu |
| `allowed_ips` | Karşı cihazın kullanabileceği adresler. Bu adreslere giden trafik de ona yönlenir. Bu cihazın kendi adresi tek başına yazılamaz | zorunlu |
| `endpoint` | Karşı cihazın bilinen adresi: `IP:port` veya `vpn.example.com:51820` gibi alan adı. En az bir tarafta gerekir. Yazılıysa bağlantı açılışta kurulur | yok |
| `preshared_key_file` | İki cihaz arasında ek ortak anahtar. `genpsk` ile üretilir, `0600` izinli olmalı ve iki tarafta aynı olmalıdır | yok |
| `keepalive_seconds` | Bağlantıyı bu aralıkla açık tutar ve karşı taraf yanıt vermezse denemeyi sürdürür. NAT arkasındaki cihaz için yararlıdır | kapalı |

`listen` güvenlik için yalnızca bu bilgisayarı dinler. Başka bir cihaza bağlanırken yukarıdaki örneklerdeki gibi bir ağ adresi yazılması gerekir.

### Bağlantı kurulmazsa

`endpoint` yazan taraf 15 saniye yanıt alamazsa denetlenecekleri bir kez yazar: iki cihazın açık anahtarları, adres ile port ve güvenlik duvarı. Yaklaşık 90 saniye sonra denemeyi bırakır, tünele yeni trafik gelince yeniden dener. `keepalive_seconds` açıksa denemeyi sürdürür.

Neden, `sudo culvert-vpn doctor ayar.toml` ile aranabilir. Kayıtlar da nedeni gösterir:

- `cannot use vpn.example.com:51820`: alan adı çözülemedi veya çıkan adres kullanılamıyor. Tünel açık kalır, çözme 1 saniyeden başlayıp en çok 60 saniyeye uzayan aralıklarla yeniden denenir.
- `unknown peer (last from ADRES)`: bağlanan cihazın açık anahtarı bu cihazın ayarında yok.
- `invalid or not authentic (last from ADRES)`: bağlanan cihaz bu cihazın açık anahtarını yanlış yazmış olabilir. Bu cihaz yeni yeniden başladıysa eski oturumun paketleri de kısa süre böyle görünür.

## Nasıl çalışır

```text
uygulama -> TUN -> izinli IP tablosu -> boringtun (şifreler) -> UDP -> karşı cihaz
uygulama <- TUN <- izinli IP kontrolü <- boringtun (çözer)  <- UDP <- karşı cihaz
```

- **Tek döngü:** `poll` ile TUN ve UDP birlikte beklenir. Zamanlayıcılar 250 ms'de bir çalışır.
- **İzinli IP:** Aynı tablo hem giden paketin alıcısını seçer hem gelen paketin kaynağını denetler. En uzun önek kazanır.
- **Rota denetimi:** macOS'un `route add` komutu çakışan rotada da başarı bildirir. Bu yüzden rota eklendikten sonra her izinli ağın ilk ve son adresinin hangi arayüze gittiği sorulur, tünel değilse program hata verip kapanır. Linux'ta `ip route add` hatayı kendisi bildirir.
- **Tekrar koruması:** `boringtun` her oturumda sayaç penceresi, el sıkışmada ise zaman damgası tutar.
- **Adres değişikliği:** Yeni adres yalnızca doğrulanmış bir pakette kabul edilir. Sahte veya tekrar edilmiş paket adresi değiştiremez.
- **Rota nöbeti:** Açılışta ve 10 saniyede bir sistemin rotalarına bakılır. İzinli bir ağın içinde başka arayüze giden daha dar bir rota varsa, trafiğin tünele girmeden gittiği uyarısı yazılır.
- **Yeniden okuma:** Önce yeni ayar bütünüyle doğrulanır, sonra rotalar ve cihaz listesi değişir. Anahtarı ve bağlantı ayarı aynı kalan cihaz eski oturumuyla sürer.
- **Geri arama:** `endpoint` yazılmamış cihazların son adresi `/var/run/culvert-vpn` altında tutulur. Yeniden başlayan taraf bu adreslere kendisi el sıkışma gönderir, karşı tarafın kopukluğu fark etmesi (yaklaşık 15 saniye) beklenmez.
- **Alan adı:** Sistemin çözücüsü ayrı bir iş parçacığında çağrılır, paket döngüsü beklemez. Karşı taraf susunca ad yeniden çözülür ve sıradaki kullanılabilir adres denenir.
- **Uyku:** Döngü, uykuda da ilerleyen sistem saatine bakar. 5 saniyeden uzun bir boşluk görürse eski oturumu beklemeden el sıkışmayı yeniler.
- **Durum soketi:** Yanıt kısa ömürlü bir iş parçacığından gönderilir, okumayan bir istemci tüneli durduramaz. Soket açılamazsa uyarı yazılır, tünel yine çalışır.
- **El sıkışma seli:** Saniyede yaklaşık 50 el sıkışmadan sonra gönderenin adresini kanıtlaması istenir (WireGuard çerezi).
- **Kayıtlar:** Düşen paketler tek tek değil, 10 saniyede bir nedenlerine göre toplam olarak, son gönderenin adresiyle yazılır.

| Dosya | Görevi |
| --- | --- |
| `src/cli.rs`, `src/commands.rs` | Argümanlar ve komutlar |
| `src/config.rs`, `src/endpoint.rs`, `src/ip_net.rs`, `src/keys.rs` | Ayar, adres ve anahtar doğrulama |
| `src/example.rs`, `src/wireguard.rs` | Yeni cihazların ayarı, WireGuard biçimi |
| `src/service.rs`, `src/service/` | Çalışan tünel: sinyaller, yeniden okuma, rota nöbeti, adres belleği |
| `src/doctor.rs`, `src/routes.rs` | Sorun arama, sistemin rotaları |
| `src/private_files.rs`, `src/private_files/` | Yalnızca sahibinin açabildiği dosyalar, Unix ve Windows sürümleri |
| `src/launchd.rs`, `src/log.rs` | Servis tanımı, kayıtlar |
| `src/status.rs`, `src/status/` | Durum bilgisi, soketi, metin çıktısı ve canlı ekran |
| `src/routing.rs` | İzinli IP tablosu |
| `src/resolver.rs`, `src/drops.rs` | Alan adı çözme, düşme sayaçları |
| `src/tunnel.rs`, `src/tunnel/` | Paket döngüsü, karşı cihaz durumu, uyku algılama |
| `src/tun.rs`, `src/tun/` | `TunDevice` arabirimi, Linux ve macOS sürümleri |

## Hız

Ölçüm `iperf3` ile, bir Linux makinesindeki (4 çekirdek) iki ağ ad alanı arasında, `--release` derlemesiyle yapıldı. Her satır 4 saniyelik TCP aktarımıdır:

| | Hız | Yeniden gönderilen paket |
| --- | --- | --- |
| Tünelsiz | 17,5 Gbit/s | ölçülmedi |
| Sistemin alış arabelleği, 700 Mbit/s sınırıyla | 700 Mbit/s | 3.800 ile 6.300 arası |
| 1 MiB alış arabelleği, 700 Mbit/s sınırıyla | 700 Mbit/s | 0 |
| Sistemin alış arabelleği, sınırsız | 1,2 ile 1,5 Gbit/s | 51.000 ile 70.000 arası |
| 1 MiB alış arabelleği, sınırsız | 0,9 ile 1,1 Gbit/s | 0 |

Kayıpların nedeni alıcının UDP arabelleğinin taşmasıydı. Bu yüzden arabellek 1 MiB yapıldı. Kayıp bitti, buna karşılık makine içindeki en yüksek hız düştü. Gerçek bir ağda kayıp, bu farktan daha pahalı olduğu için bu seçenek kullanıldı. Kalan darboğaz tek iş parçacığıdır, sürenin çoğu paket başına yapılan sistem çağrılarında geçer.

## Testler

```sh
cargo test                                     # root gerekmez, yalnızca 127.0.0.1 kullanır
cargo test --test real_tun -- --ignored        # Linux'ta gerçek TUN ile, root olarak
cargo test --test tunnel -- --ignored          # deneme sınırı, yaklaşık 2 dakika sürer
```

İkinci komut ağ ad alanları açar, gerçek arayüzler üzerinden ping atar, cihazın adresini değiştirir, süreci duraklatıp sürdürür, `init` ile üretilen ayarı, üç cihazı, `reload`, `doctor`, `ping`, `status` ve `down` komutlarını dener, durdurunca geride arayüz ve süreç kalmadığını denetler. İkinci ve üçüncü komut CI'da çalışmaz, geliştirme ortamında elle çalıştırıldı.

## Sınırlar

**Denenmedi:**

- **macOS'ta gerçek tünel arayüzü (`utun`) hiç açılmadı.** Arayüze adres veren ve rota ekleyip silen `ifconfig` ve `route` komutları da root istediği için çalıştırılmadı. Yani tünelin macOS'ta trafik taşıdığı bilinmiyor.
- macOS 27.3 (Apple M4) üzerinde root istemeyen kısım denendi: testler (yerel UDP üzerinden el sıkışma ve paket yolu dahil), anahtar ve ayar komutları, root olmadan başlatınca çıkan hata, `doctor` (çalışan tünel olmadan) ve kabuk tamamlama. Rotaları okuyan kısım bu Mac'in kendi rotalarıyla çalıştırıldı. `utun` paket biçimi yalnızca soket çiftiyle sınandı. `run`, `down`, `reload`, `ping` ve arka planda çalışma, gerçek arayüz istediği için denenmedi.
- Gerçek iki cihaz arasında, NAT arkasında ve internet üzerinden denenmedi. Gerçek TUN denemeleri tek bir Linux makinesindeki ağ ad alanları arasında yapıldı.
- Mac paketinin Intel tarafı Rosetta ile denendi, gerçek bir Intel Mac'te denenmedi.
- `launchd` çıktısı macOS'ta kurulup denenmedi, yalnızca geçerli bir plist olduğu `plutil` ile denetlendi. MTU ölçümü Mac'te yalnızca 1500 baytlık yolu olan IPv4 adresleriyle denendi, macOS'ta IPv6 için ölçüm yapılmaz.
- Windows'ta testler GitHub'ın Windows Server 2022 makinesinde koşar, program elle kullanılmadı. MTU ölçümü ve kabuk tamamlama orada denenmedi, IPv6 için MTU ölçülmez.
- QR kod bir telefonla değil `zbarimg` ile okundu.
- Bilgisayarın gerçekten uykuya geçip uyanması denenmedi. Uyku, testlerde sahte saatle ve gerçek arayüzde süreci duraklatıp (`SIGSTOP`) sürdürerek denendi.
- Alan adı gerçek bir DNS sunucusuyla denenmedi. Sistem çözücüsü `/etc/hosts` dosyasındaki adla, adres değişikliği testlerde sahte çözücüyle denendi.
- Tünel içinde IPv6, bir Linux sanal makinesinde gerçek arayüzle elle denendi (ping, tam boy paket, izinsiz kaynak, `reload`, rota uyarısı, `doctor`). Otomatik testler IPv6'yı yalnızca sahte arayüzle dener.

**Yok:**

- Yeniden başlayan taraf karşı cihazı ancak son adresini biliyorsa hemen arayabilir. Bilgisayar yeniden açıldıysa `/var/run` boşalır, karşı taraf yeniden bağlanana kadar yaklaşık 15 saniye trafik kaybolur.
- NAT delme, aktarma sunucusu ve cihaz keşfi yok. En az bir cihazın adresi diğerinden erişilebilir olmalıdır.
- Bütün trafiği tünelden geçirme (`0.0.0.0/0`) yok, ayar dosyasında reddedilir. Aynı sonucu veren `/1` ağları da önerilmez.
- Sistemdeki daha dar bir rota her zaman öncelik alır. Program böyle bir rotayı yalnızca bildirir, kaldırmaz ve trafiği durdurmaz: uyarı görülene kadar o parçanın trafiği **tünele girmeden, şifresiz gider**. macOS'ta açılışta ayrıca ağın iki ucu denetlenir ve sorun varsa tünel açılmaz.
- Dış adresi `allowed_ips` içinde kalan cihazla konuşulmaz, çünkü tünel kendi paketlerini taşımaya başlardı.
- `listen` alan adı kabul etmez. İki uç da IPv4 veya ikisi de IPv6 olmalıdır: `0.0.0.0` dinleyen cihaz yalnızca IPv6 adresi olan bir adı kullanamaz, bu durumda `listen` için `[::]:51820` yazılabilir.
- Arayüze en çok bir IPv4 ve bir IPv6 adresi verilir, DNS ayarı yapılmaz.
- `init` en çok 100 cihaz üretir. Diğer cihazlar birbirine doğrudan değil, birinci cihaz üzerinden bağlanır.
- `reload` yalnızca `[[peer]]` bölümlerini değiştirir. Ortak anahtarı veya `keepalive_seconds` değeri değişen cihaz yeniden bağlanır.
- `doctor` arada paketleri sessizce atan bir güvenlik duvarını kesin olarak ayırt edemez. Karşı cihaz ping'e kapalıysa MTU ölçülemez.
- `status` yalnızca o anki durumu gösterir, geçmiş tutmaz. Yanıt vermeyen tünel için uyarı yazıp diğerlerini gösterir.
- Paketler tek iş parçacığında işlenir.
- **Windows'ta tünel açılamaz.** Bunun için Wintun sürücüsü (`wintun.dll`) ve yönetici hakkı gerekir, ikisi de henüz programa eklenmedi. `run`, `down`, `reload`, `status`, `ping` ve `--log-file` bu yüzden kullanılamaz, `doctor` bunu sorun olarak yazar ve kalan denetimleri yapar. `launchd` macOS'a özeldir, Windows'ta hata verir.
- Windows'ta anahtar dosyası NTFS gibi izin tutan bir diskte durmalıdır. İzin tutmayan diskteki (örneğin exFAT) anahtar, başkalarına açık sayılıp reddedilir.

## Lisans

[Apache-2.0](LICENSE). Kullanılan kütüphanelerin lisansları [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) dosyasındadır. Güvenlik açıkları [SECURITY.md](SECURITY.md) dosyasında anlatıldığı gibi bildirilebilir. Değişiklikler [CHANGELOG.md](CHANGELOG.md) dosyasındadır.

WireGuard, Jason A. Donenfeld'in tescilli markasıdır. Bu proje WireGuard, Tailscale veya Cloudflare ile bağlantılı değildir.
