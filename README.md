# culvert-vpn

İki cihaz arasında UDP üzerinden şifreli tünel kurar (küçük Tailscale).

> **Bu bir öğrenme projesidir, gerçek trafiği korumak için uygun değildir.** Kod bağımsız bir güvenlik denetiminden geçmedi. Gerçek kullanım için WireGuard veya Tailscale tercih edilebilir.

Şifreleme bu depoda yazılmadı. WireGuard protokolünü Cloudflare'in [`boringtun`](https://github.com/cloudflare/boringtun) kütüphanesi yürütür.

**WireGuard ile uyumlu mu?** Evet, aynı protokolü konuşur ve anahtar biçimi `wg` ile aynıdır. `wireguard-go` ile iki yönlü ping, 50 MB TCP aktarımı, 2,5 dakikalık bağlantıda anahtar yenileme ve adres değişikliği Linux'ta denendi. Adresi değişen taraf culvert-vpn olduğunda kesinti görülmedi. `wireguard-go` olduğunda ise o yeni adresinden paket göndermeye başlayana kadar yaklaşık 15 saniye bağlantı kesildi. Linux çekirdeğindeki WireGuard ve resmi uygulamalarla denenmedi. Ayar dosyasının biçimi farklıdır, paylaşılan ön anahtar (`PresharedKey`) desteklenmez.

## Ne yapar

- Anahtar çifti üretir. Özel anahtar dosyası `0600` izniyle yazılır, var olan dosyanın üzerine yazılmaz.
- Sanal ağ arayüzü (TUN) açar, adresini ve rotalarını ayarlar, paketleri şifreleyip karşı cihaza taşır.
- Karşı cihazın kullanmasına izin verilmeyen kaynak adresleri düşürür.
- Tekrar gönderilen paketleri ve el sıkışmaları reddeder.
- Adresi değişen cihazı (örneğin Wi-Fi'dan mobil ağa geçen) izler.
- Karşı cihazı alan adıyla bulabilir, bağlantı kopunca adı yeniden çözer.
- Uykudan uyanınca beklemeden yeniden bağlanır.
- Tünel içinde IPv4 ve IPv6 adresi birlikte kullanılabilir.
- İki cihaz için hazır ayar üretir, ayarı denetler, çalışan tünelin durumunu gösterir.

## Çalıştırma

Rust ile derlenir. Linux'ta `ip` komutu gerekir, macOS'ta `ifconfig` ve `route` sistemle gelir.

```sh
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

En kısa yol, iki cihazın ayarını birlikte üretmektir. Komuta yeni bir klasör adı ve birinci cihazın dışarıdan erişilen adresi verilir:

```console
$ sudo culvert-vpn init vpn vpn.example.com:51820
Created configs and keys for two devices.

First device, reached at vpn.example.com:51820:
  sudo culvert-vpn run vpn/first/culvert.toml
  UDP port 51820 must be open to the other device.

Second device:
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
  peer q3Vv...
    allowed IPs: 10.77.0.2/32
    endpoint: none, waits for the peer
```

İki cihazda da başlatılır, Ctrl+C ile kapatılır:

```console
$ sudo culvert-vpn run vpn/first/culvert.toml
interface culvert0 is up with address 10.77.0.1/24
listening on 0.0.0.0:51820, press Ctrl+C to stop
peer q3VvZk1x connected
^Cstopped
```

Tünel açıkken ikinci cihazdan `ping 10.77.0.1` ile denenebilir.

### Durum

```console
$ sudo culvert-vpn status
interface culvert0
  addresses: 10.77.0.1/24
  public key: zW1d...
  listening on: 0.0.0.0:51820
  dropped packets: 0

  peer q3Vv...
    endpoint: 198.51.100.7:40859
    allowed IPs: 10.77.0.2/32
    last handshake: 24 s ago
    traffic: 5.0 KiB sent, 4.8 KiB received
```

`status culvert0` yalnızca o arayüzü, `--json` aynı bilgiyi programlar için yazar. Tünel yoksa metin çıktısı hata verir, JSON çıktısı `[]` olur. Bilgi `/var/run/culvert-vpn` altındaki yerel soketten okunur, klasör `0700`, soket `0600` izinlidir. Özel anahtar bu bilginin içinde yoktur.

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
| `name` | Arayüz adı. macOS'ta `utun7` gibi olmalıdır | ilk boş ad |
| `public_key` | Karşı cihazın açık anahtarı | zorunlu |
| `allowed_ips` | Karşı cihazın kullanabileceği adresler. Bu adreslere giden trafik de ona yönlenir. Bu cihazın kendi adresi tek başına yazılamaz | zorunlu |
| `endpoint` | Karşı cihazın bilinen adresi: `IP:port` veya `vpn.example.com:51820` gibi alan adı. En az bir tarafta gerekir. Yazılıysa bağlantı açılışta kurulur | yok |
| `keepalive_seconds` | Bağlantıyı bu aralıkla açık tutar ve karşı taraf yanıt vermezse denemeyi sürdürür. NAT arkasındaki cihaz için yararlıdır | kapalı |

`listen` güvenlik için yalnızca bu bilgisayarı dinler. Başka bir cihaza bağlanırken yukarıdaki örneklerdeki gibi bir ağ adresi yazılması gerekir.

### Bağlantı kurulmazsa

`endpoint` yazan taraf 15 saniye yanıt alamazsa denetlenecekleri bir kez yazar: iki cihazın açık anahtarları, adres ile port ve güvenlik duvarı. Yaklaşık 90 saniye sonra denemeyi bırakır, tünele yeni trafik gelince yeniden dener. `keepalive_seconds` açıksa denemeyi sürdürür.

Kayıtlar da nedeni gösterir:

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
- **Alan adı:** Sistemin çözücüsü ayrı bir iş parçacığında çağrılır, paket döngüsü beklemez. Karşı taraf susunca ad yeniden çözülür ve sıradaki kullanılabilir adres denenir.
- **Uyku:** Döngü, uykuda da ilerleyen sistem saatine bakar. 5 saniyeden uzun bir boşluk görürse eski oturumu beklemeden el sıkışmayı yeniler.
- **Durum soketi:** Yanıt kısa ömürlü bir iş parçacığından gönderilir, okumayan bir istemci tüneli durduramaz. Soket açılamazsa uyarı yazılır, tünel yine çalışır.
- **El sıkışma seli:** Saniyede yaklaşık 50 el sıkışmadan sonra gönderenin adresini kanıtlaması istenir (WireGuard çerezi).
- **Kayıtlar:** Düşen paketler tek tek değil, 10 saniyede bir nedenlerine göre toplam olarak, son gönderenin adresiyle yazılır.

| Dosya | Görevi |
| --- | --- |
| `src/cli.rs`, `src/commands.rs` | Argümanlar ve komutlar |
| `src/config.rs`, `src/endpoint.rs`, `src/ip_net.rs`, `src/keys.rs` | Ayar, adres ve anahtar doğrulama |
| `src/example.rs` | `init` için iki cihazın ayarı |
| `src/status.rs`, `src/status/` | Durum bilgisi, soketi ve metin çıktısı |
| `src/routing.rs` | İzinli IP tablosu |
| `src/tunnel.rs`, `src/tunnel/` | Paket döngüsü, karşı cihaz durumu, alan adı çözme, uyku algılama, düşme sayaçları |
| `src/tun.rs`, `src/tun/` | `TunDevice` arabirimi, Linux ve macOS sürümleri |

## Testler

```sh
cargo test                                     # root gerekmez, yalnızca 127.0.0.1 kullanır
cargo test --test real_tun -- --ignored        # Linux'ta gerçek TUN ile, root olarak
cargo test --test tunnel -- --ignored          # deneme sınırı, yaklaşık 2 dakika sürer
```

İkinci komut ağ ad alanları açar, gerçek arayüzler üzerinden ping atar, cihazın adresini değiştirir, süreci duraklatıp sürdürür, `init` ile üretilen ayarı ve `status` çıktısını dener, durdurunca geride arayüz ve süreç kalmadığını denetler. İkinci ve üçüncü komut CI'da çalışmaz, geliştirme ortamında elle çalıştırıldı.

## Sınırlar

**Denenmedi:**

- macOS üzerinde hiç çalıştırılmadı. `utun`, `ifconfig` ve `route` kısmı yazıldı. Rotanın gerçekten tünele gittiğini denetleyen kısım da Mac'ten alınmış çıktıyla değil, Apple'ın `route` kaynak koduna göre elle yazılmış örnekle sınandı. Linux'tan Apple Silicon hedefi için yalnızca tip denetiminden (`cargo clippy --target aarch64-apple-darwin`) geçti, bağlama adımı yapılmadı.
- Gerçek iki cihaz arasında, NAT arkasında ve internet üzerinden denenmedi. Gerçek TUN denemeleri tek bir Linux makinesindeki ağ ad alanları arasında yapıldı.
- Bilgisayarın gerçekten uykuya geçip uyanması denenmedi. Uyku, testlerde sahte saatle ve gerçek arayüzde süreci duraklatıp (`SIGSTOP`) sürdürerek denendi.
- Alan adı gerçek bir DNS sunucusuyla denenmedi. Sistem çözücüsü `/etc/hosts` dosyasındaki adla, adres değişikliği testlerde sahte çözücüyle denendi.
- Tünel içinde IPv6, bir Linux sanal makinesinde gerçek arayüzle elle denendi (ping, tam boy paket, izinsiz kaynak). Otomatik testler IPv6'yı yalnızca sahte arayüzle dener.

**Yok:**

- `endpoint` yazılmamış taraf yeniden başlarsa bağlantıyı kendisi kuramaz. Karşı taraf eski oturumla göndermeyi sürdürür ve durumu yaklaşık 15 saniye sonra fark edip yeniden bağlanır, bu sürede trafik kaybolur. Adresi sabit olan iki cihazda `endpoint` alanı iki tarafa da yazılırsa bu bekleme olmaz.
- NAT delme, aktarma sunucusu ve cihaz keşfi yok. En az bir cihazın adresi diğerinden erişilebilir olmalıdır.
- Bütün trafiği tünelden geçirme (`0.0.0.0/0`) yok, ayar dosyasında reddedilir. Aynı sonucu veren `/1` ağları da önerilmez.
- Sistemdeki daha dar bir rota her zaman öncelik alır. İzinli bir ağın ortasındaki bir parça için böyle bir rota varsa o parçanın trafiği **tünele girmeden, şifresiz gider** ve program bunu fark etmez. macOS'ta yalnızca ağın ilk ve son adresi açılışta bir kez denetlenir, Linux'ta bu denetim yoktur. Sonradan eklenen rotalar iki sistemde de izlenmez.
- Dış adresi `allowed_ips` içinde kalan cihazla konuşulmaz, çünkü tünel kendi paketlerini taşımaya başlardı.
- `listen` alan adı kabul etmez. İki uç da IPv4 veya ikisi de IPv6 olmalıdır: `0.0.0.0` dinleyen cihaz yalnızca IPv6 adresi olan bir adı kullanamaz, bu durumda `listen` için `[::]:51820` yazılabilir.
- Arayüze en çok bir IPv4 ve bir IPv6 adresi verilir, DNS ayarı yapılmaz.
- `init` yalnızca IPv4 tünel adresi (`10.77.0.0/24`) üretir ve iki cihazı destekler. Bu ağ zaten kullanılıyorsa ayar elle değiştirilir.
- `status` yalnızca o anki durumu gösterir, geçmiş tutmaz. Yanıt vermeyen tünel için uyarı yazıp diğerlerini gösterir.
- Ayar dosyası çalışırken yeniden okunmaz.
- Tek iş parçacığı kullanılır, hız için iyileştirme yapılmadı.
- Windows desteklenmez.
