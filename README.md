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

## Çalıştırma

Rust ile derlenir. Linux'ta `ip` komutu gerekir, macOS'ta `ifconfig` ve `route` sistemle gelir.

```sh
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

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

İki cihazda da başlatılır, Ctrl+C ile kapatılır:

```console
$ sudo culvert-vpn run peer.toml
interface culvert0 is up with address 10.7.0.1/24
listening on 192.0.2.1:51820, press Ctrl+C to stop
peer q3VvZk1x connected
^Cstopped
```

Tünel açıkken ikinci cihazdan `ping 10.7.0.1` ile denenebilir.

### Ayarlar

| Alan | Anlamı | Varsayılan |
| --- | --- | --- |
| `private_key_file` | Özel anahtar dosyası. Göreli yol, ayar dosyasının klasörüne göredir | zorunlu |
| `address` | Bu cihazın tünel içindeki adresi | zorunlu |
| `listen` | Dinlenen UDP adresi | `127.0.0.1:51820` |
| `mtu` | Arayüzün en büyük paket boyutu | `1420` |
| `name` | Arayüz adı. macOS'ta `utun7` gibi olmalıdır | ilk boş ad |
| `public_key` | Karşı cihazın açık anahtarı | zorunlu |
| `allowed_ips` | Karşı cihazın kullanabileceği adresler. Bu adreslere giden trafik de ona yönlenir. Bu cihazın kendi adresi tek başına yazılamaz | zorunlu |
| `endpoint` | Karşı cihazın bilinen `IP:port` adresi. En az bir tarafta gerekir. Yazılıysa bağlantı açılışta kurulur | yok |
| `keepalive_seconds` | Bağlantıyı bu aralıkla açık tutar ve karşı taraf yanıt vermezse denemeyi sürdürür. NAT arkasındaki cihaz için yararlıdır | kapalı |

`listen` güvenlik için yalnızca bu bilgisayarı dinler. Başka bir cihaza bağlanırken yukarıdaki örneklerdeki gibi bir ağ adresi yazılması gerekir.

### Bağlantı kurulmazsa

`endpoint` yazan taraf 15 saniye yanıt alamazsa denetlenecekleri bir kez yazar: iki cihazın açık anahtarları, adres ile port ve güvenlik duvarı. Yaklaşık 90 saniye sonra denemeyi bırakır, tünele yeni trafik gelince yeniden dener. `keepalive_seconds` açıksa denemeyi sürdürür.

Karşı taraftaki kayıtlar da nedeni gösterir:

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
- **El sıkışma seli:** Saniyede yaklaşık 50 el sıkışmadan sonra gönderenin adresini kanıtlaması istenir (WireGuard çerezi).
- **Kayıtlar:** Düşen paketler tek tek değil, 10 saniyede bir nedenlerine göre toplam olarak, son gönderenin adresiyle yazılır.

| Dosya | Görevi |
| --- | --- |
| `src/cli.rs`, `src/commands.rs` | Argümanlar ve komutlar |
| `src/config.rs`, `src/ip_net.rs`, `src/keys.rs` | Ayar, ağ adresi ve anahtar doğrulama |
| `src/routing.rs` | İzinli IP tablosu |
| `src/tunnel.rs`, `src/tunnel/` | Paket döngüsü, karşı cihaz durumu, düşme sayaçları |
| `src/tun.rs`, `src/tun/` | `TunDevice` arabirimi, Linux ve macOS sürümleri |

## Testler

```sh
cargo test                                     # root gerekmez, yalnızca 127.0.0.1 kullanır
cargo test --test real_tun -- --ignored        # Linux'ta gerçek TUN ile, root olarak
cargo test --test tunnel -- --ignored          # deneme sınırı, yaklaşık 2 dakika sürer
```

İkinci komut ağ ad alanları açar, gerçek arayüzler üzerinden ping atar, cihazın adresini değiştirir ve durdurunca geride arayüz ve süreç kalmadığını denetler. İkinci ve üçüncü komut CI'da çalışmaz, geliştirme ortamında elle çalıştırıldı.

## Sınırlar

**Denenmedi:**

- macOS üzerinde hiç çalıştırılmadı. `utun`, `ifconfig` ve `route` kısmı yazıldı. Rotanın gerçekten tünele gittiğini denetleyen kısım da Mac'ten alınmış çıktıyla değil, Apple'ın `route` kaynak koduna göre elle yazılmış örnekle sınandı. Linux'tan Apple Silicon hedefi için yalnızca tip denetiminden (`cargo clippy --target aarch64-apple-darwin`) geçti, bağlama adımı yapılmadı.
- Gerçek iki cihaz arasında, NAT arkasında ve internet üzerinden denenmedi. Gerçek TUN denemeleri tek bir Linux makinesindeki ağ ad alanları arasında yapıldı.
- Tünel içinde IPv6 trafiği gerçek arayüzle denenmedi.
- Bilgisayar uykuya geçip uyandığındaki davranış denenmedi.

**Yok:**

- `endpoint` yazılmamış taraf yeniden başlarsa bağlantıyı kendisi kuramaz. Karşı taraf eski oturumla göndermeyi sürdürür ve durumu yaklaşık 15 saniye sonra fark edip yeniden bağlanır, bu sürede trafik kaybolur. Adresi sabit olan iki cihazda `endpoint` alanı iki tarafa da yazılırsa bu bekleme olmaz.
- NAT delme, aktarma sunucusu ve cihaz keşfi yok. En az bir cihazın adresi diğerinden erişilebilir olmalıdır.
- Bütün trafiği tünelden geçirme (`0.0.0.0/0`) yok, ayar dosyasında reddedilir. Aynı sonucu veren `/1` ağları da önerilmez.
- Sistemdeki daha dar bir rota her zaman öncelik alır. İzinli bir ağın ortasındaki bir parça için böyle bir rota varsa o parçanın trafiği **tünele girmeden, şifresiz gider** ve program bunu fark etmez. macOS'ta yalnızca ağın ilk ve son adresi açılışta bir kez denetlenir, Linux'ta bu denetim yoktur. Sonradan eklenen rotalar iki sistemde de izlenmez.
- Dış adresi `allowed_ips` içinde kalan cihazla konuşulmaz, çünkü tünel kendi paketlerini taşımaya başlardı.
- `endpoint` ve `listen` alan adı kabul etmez, IP adresi gerekir. İki uç da IPv4 veya ikisi de IPv6 olmalıdır.
- Arayüze tek adres verilir, DNS ayarı yapılmaz.
- Ayar dosyası çalışırken yeniden okunmaz.
- Tek iş parçacığı kullanılır, hız için iyileştirme yapılmadı.
- Windows desteklenmez.
