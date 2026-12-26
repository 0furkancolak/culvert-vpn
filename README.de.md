<div align="center">

<img src="assets/logo/logo.svg" width="112" alt="Culvert VPN Logo">

<h1>Culvert VPN</h1>

Ein kleines VPN zum Lernen: Es baut einen verschlüsselten Tunnel zwischen Ihren Geräten auf und spricht das WireGuard-Protokoll.

[Website](https://culvert-vpn.nafru.com/en/) | [Download](https://github.com/0furkancolak/culvert-vpn/releases/latest) | [Sponsor](https://github.com/sponsors/nafrucom)

[English](README.md) | [Türkçe](README.tr.md) | Deutsch

[![Aktuelle Version](https://img.shields.io/github/v/release/0furkancolak/culvert-vpn)](https://github.com/0furkancolak/culvert-vpn/releases/latest)
[![CI-Status](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml)
[![Lizenz: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

</div>

![Terminalausgabe von Culvert VPN: init erzeugt Konfiguration und Schlüssel für zwei Geräte, check zeigt die Adressen und die Gegenstelle](docs/ekran.png)

> **Dies ist ein Lernprojekt und nicht geeignet, echten Datenverkehr zu schützen.** Die Art, wie es Verschlüsselung einsetzt, wurde keinem unabhängigen Sicherheitsaudit unterzogen. Nehmen Sie für wichtigen Datenverkehr WireGuard oder Tailscale.
>
> **Unter Windows kann es noch keinen Tunnel öffnen**, und unter macOS wurde ein echter Tunnel nie ausprobiert.

## Warum

Sie richten ein VPN ein, um den Rechner zu Hause zu erreichen. Es funktioniert, aber was darin geschieht, bleibt unsichtbar. Und wenn es nicht funktioniert, ist der Grund schwer zu finden: ein falscher Schlüssel, eine Route, eine Firewall?

Culvert VPN ist ein kleines Rust-Programm zum Lesen und Ausprobieren. Die Kryptografie stammt nicht von uns: Das WireGuard-Protokoll übernimmt die Bibliothek [boringtun](https://github.com/cloudflare/boringtun) von Cloudflare, der Rest des Tunnels steht in diesem Repository. Kommt keine Verbindung zustande, sagt der Befehl `doctor` in klaren Worten, woran es liegt.

## Funktionen

- **Ein Befehl legt das Netz an.** `init` schreibt Konfiguration und Schlüssel für zwei oder mehr Geräte, `add-device` fügt später weitere hinzu.
- **Der Verkehr wird in beide Richtungen geprüft.** Absenderadressen, die ein Gerät nicht verwenden darf, wiederholte Pakete und wiederholte Handshakes werden verworfen.
- **Es folgt einem Gerät, dessen Adresse sich ändert**, etwa beim Wechsel vom WLAN ins Mobilfunknetz, und verbindet sich nach dem Ruhezustand neu.
- **`doctor` sucht die Ursache eines Problems**: Uhr, Konfiguration, Rechte der Schlüssel, Port, Routen, Paketgröße und Handshake.
- **Eine Live-Ansicht** zeigt Geräte, Geschwindigkeit, Latenz und den letzten Handshake.
- **WireGuard-Konfigurationen lassen sich importieren und exportieren**, auch als QR-Code-Bild für die Handy-App.
- **Private Schlüssel erscheinen nie auf dem Bildschirm.** Sie stehen in Dateien, die nur ihr Besitzer lesen kann (unter Windows auch Administratoren und das System).

## Installation

**macOS und Linux** mit [Homebrew](https://brew.sh). Das Mac-Paket läuft auf Apple Silicon und Intel:

```sh
brew install 0furkancolak/tap/culvert-vpn
```

**Windows** mit [Scoop](https://scoop.sh):

```powershell
scoop bucket add 0furkancolak https://github.com/0furkancolak/scoop-bucket
scoop install culvert-vpn
```

**Installationsprogramme und Archive** stehen auf der [Seite der aktuellen Version](https://github.com/0furkancolak/culvert-vpn/releases/latest):

| System | Datei |
| --- | --- |
| Windows (x86_64) | `-setup.exe` oder `.zip` |
| Debian und Ubuntu (x86_64) | `.deb` |
| Andere Linux-Systeme (x86_64, glibc 2.35 oder neuer) | `.tar.gz` |
| macOS (Apple Silicon und Intel) | `.zip` |

Das Mac-Paket ist signiert und von Apple freigegeben. Die Windows-Dateien sind nicht signiert, deshalb warnt Windows beim Öffnen einer von Hand heruntergeladenen Datei. Mit `SHA256SUMS` auf derselben Seite können Sie einen Download prüfen.

Linux braucht den Befehl `ip`. Unter Windows funktionieren nur Schlüssel, Konfigurationen und deren Prüfung, die Umwandlung ins WireGuard-Format und der QR-Code.

**Aus dem Quellcode** mit dem aktuellen stabilen Rust:

```sh
git clone https://github.com/0furkancolak/culvert-vpn
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Schnellstart

Legen Sie auf dem ersten Gerät ein Netz aus zwei Geräten an und starten Sie es dort. Das andere Gerät muss dieses unter der angegebenen Adresse und dem UDP-Port erreichen können:

```sh
sudo culvert-vpn init vpn vpn.example.com:51820
sudo culvert-vpn run vpn/first/culvert.toml
```

Kopieren Sie den Ordner `vpn/second` auf sicherem Weg, etwa mit `scp`, auf das andere Gerät und löschen Sie ihn auf dem ersten. Er enthält einen privaten Schlüssel. Danach auf dem zweiten Gerät:

```sh
sudo culvert-vpn run second/culvert.toml
sudo culvert-vpn ping first                       # in einem anderen Terminal
```

Den laufenden Tunnel ansehen, ein Problem suchen oder ihn beenden:

```sh
sudo culvert-vpn status --watch                   # Live-Ansicht, q schließt sie
sudo culvert-vpn doctor second/culvert.toml       # sucht die Ursache eines Problems
sudo culvert-vpn down                             # beendet den Tunnel
```

## Grenzen

- **Kein Sicherheitsaudit.** Verwenden Sie es nicht für wichtigen Datenverkehr.
- **Kein Tunnel unter Windows.** Der nötige Wintun-Treiber gehört noch nicht zum Programm. `run`, `down`, `reload`, `status` und `ping` melden nur das.
- **Unter macOS wurde die echte Tunnelschnittstelle nie geöffnet.** Ob dort Daten fließen, ist also nicht bekannt.
- **Eine spezifischere Route des Systems hat Vorrang vor dem Tunnel, und dieser Verkehr geht unverschlüsselt hinaus.** Das Programm warnt vor einer solchen Route, hält den Verkehr aber nicht auf.
- Zwischen zwei echten Geräten, hinter NAT und über das Internet wurde es nicht getestet. Die Versuche mit echten Schnittstellen liefen auf einem einzigen Linux-Rechner.
- Es gibt kein NAT Hole Punching und keinen Relay-Server. Mindestens ein Gerät muss für die anderen erreichbar sein.
- Den gesamten Verkehr durch den Tunnel zu leiten (`0.0.0.0/0`), wird nicht unterstützt.
- Die Kompatibilität mit WireGuard wurde mit `wireguard-go` getestet, nicht mit dem Linux-Kernel oder den offiziellen Apps.

Die [vollständige Liste](docs/usage.md#limits) (auf Englisch) beschreibt auch, was wie getestet wurde.

## Dokumentation

- [Referenz](docs/usage.md) (auf Englisch): alle Befehle und Einstellungen, Einrichtung von Hand, Funktionsweise, Geschwindigkeit und Tests
- [CHANGELOG.md](CHANGELOG.md): Änderungen in jeder Version

## Mitarbeit

Sie haben einen Fehler gefunden oder vermissen etwas? Eröffnen Sie ein [Issue](https://github.com/0furkancolak/culvert-vpn/issues). Führen Sie vor einem Pull Request die Tests aus:

```sh
cargo test
```

Melden Sie Sicherheitslücken bitte nicht in einem öffentlichen Issue. Der vertrauliche Weg steht in [SECURITY.md](SECURITY.md). Für alles andere gibt es die [Kontaktseite von Nafru](https://nafru.com/de/kontakt).

## Unterstützung

Culvert VPN ist kostenlos, und alle Funktionen bleiben es, ob Sie das Projekt unterstützen oder nicht. Wenn es Ihnen nützt, können Sie die Arbeit über [GitHub Sponsors](https://github.com/sponsors/nafrucom) unterstützen.

## Lizenz

[Apache-2.0](LICENSE). Die Lizenzen der enthaltenen Bibliotheken stehen in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).

WireGuard ist eine eingetragene Marke von Jason A. Donenfeld. Dieses Projekt steht in keiner Verbindung zu WireGuard, Tailscale oder Cloudflare.
