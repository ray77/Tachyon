<p align="center"><img src="docs/img/tachyon.png" alt="Tachyon" width="220"></p>

*[English version](README.md) · Englische Fassung (Standard auf GitHub)*

# Tachyon – Native WhatsApp für den Amiga 500

## Stand (2026-11-28 abends)

Der emulierte A500 (FS-UAE, zyklengenau, 68000 bei 7,09 MHz, 2 MiB Fast) **chattet mit WhatsApp**: als verknüpftes Gerät angemeldet, Login mit gespeicherten Zugangsdaten in ≈ 48 s, Texte in beide Richtungen Ende zu Ende verschlüsselt, eigene Chat-Oberfläche mit Verlauf auf Platte, Benachrichtigungston und Emojis – mit eigenem Stack von TCP aufwärts, ohne Gateway, ohne Fremdrechenleistung. Das Telefon führt ihn als „Firefox (Amiga 500)“. 30 Live-Läufe am 2026-11-28, der letzte 10 Minuten am Stück ohne Hänger. Alles in `docs/` ist gemessen, nichts geschätzt.

### Screenshots

Host-Renderer (`make gui-png`), pixelgleich mit dem A500-Schirm (640 × 256, 16 Farben, hier mit doppelter Zeilenhöhe), deutsche Oberfläche (englische Fassung in [README.md](README.md)):

| Chat mit Verlauf | Hilfe (F1) |
|---|---|
| ![Chat mit Verlauf](docs/img/de/gui-history.png) | ![Hilfe](docs/img/de/gui-help.png) |

| Chat mit Ungelesen-Pillen | Emojis (16 × 8 Pixel, 16 Farben) |
|---|---|
| ![Chat](docs/img/de/gui-idle.png) | ![Emojis](docs/img/de/gui-emoji.png) |

Dasselbe Programm in FS-UAE unter Kickstart 1.3 (Offline-Demo `make run-gui`):

### Drei Maschinen

![A500, A1200 Standard und A1200 mit Fast RAM im Vergleich](docs/img/machines-2026-12-01.png)

Live-Läufe 33, 35 und 36 (2026-12-01): der Standard-A1200 rechnet aus dem Chip-RAM und ist so langsam wie der A500; 2 MiB Fast RAM machen ihn 4- bis 5-mal schneller (docs/BENCHMARKS.md Schritt 27).

![Tachyon in FS-UAE](docs/img/fsuae-gui.png)


| Was | Stand | Belege |
|---|---|---|
| Kryptografie auf dem 68000 (Phase 2) | X25519-Leiter **7,71 s**, Schlüsselpaar (Comb) 3,1 s, XEdDSA-Prüfung 9,4 s, Signatur 7,8 s, RSA-2048-Verifikation 7,7 s, SHA-256 9,9 KB/s, AES-256-GCM 5,6 KB/s CPU / **11 KB/s mit Blitter+Copper** – alles asm, bitidentisch zu den C-Referenzen, RFC-/Go-/libsignal-Vektoren | BENCHMARKS.md 1–13, 20, CUSTOM-CHIPS.md, X25519-PLAN.md |
| Netzwerk (Phase 3) | DNS, TCP (TheWire13 `bsdsocket.library` unter Kickstart 1.3, A2065 auf slirp), **TLS 1.3** mit Pin-Menge, Zertifikatscache und RSA-PSS, WebSocket | NETWORK.md, PROTOCOL.md 7, BENCHMARKS.md 14–18 |
| WhatsApp-Verbindung (Phase 4) | Noise XX bitgenau zu whatsmeow, binäres XML/Protobuf, **QR-Pairing vom Bildschirm**, Identität, persistente Zugangsdaten, Login, Prekey-Upload, `<active/>`, Bestätigungen, zlib-Frames | PROTOCOL.md 6, 11; UI.md; BENCHMARKS.md 19–23 |
| Nachrichten (Phase 5) | **Signal-Sessions** (X3DH beide Rollen, Double Ratchet) bitgenau zu libsignal, `<message>`/`<enc>` senden und entschlüsseln, Quittungen wie whatsmeow, Sitzungsdatensatz mit SHA-256; Empfang in gleicher Richtung **0,4 s**, nach Richtungswechsel 11–13 s (eine X25519-Leiter, die Sendehälfte des Ratchet-Schritts wird im Leerlauf nachgeholt); eigene Telefon-Nachrichten (DeviceSentMessage) landen im Zielchat; Medien als Platzhalter (`<BILD>`, `<SPRACHNACHRICHT>` …); Prekey-Nachschub im Leerlauf; Gruppen und Medien noch nicht | SIGNAL.md; `make signal-test`, `make pair-sim` (Szenario E) |
| **Programmstart → eingeloggt** | **≈ 48 s** (am ersten Tag noch 122 s): vor dem Connect wird nichts mehr gerechnet, die Verbindung selbst dauert 43 s (TLS 20 s, Noise 20 s) – drei X25519-Leitern mit frischem Server-Ephemeral, RSA-PSS, HKDF/GCM; der Verlauf von Platte steht schon vorher (60–100 ms) | BENCHMARKS.md 21–27 |
| Serverlimits | TLS-Flight 60 s, WebSocket-Leerlauf 10 s, per Pong-Herzschlag beliebig verlängerbar; keine TLS-Tickets vom Server | PROTOCOL.md 8 |
| Speicher | Stack + Client brauchen 2 MiB Fast, davon bleiben im Betrieb **≈ 20 KB** frei (Binary 456 KB); die großen Puffer (Empfang, Sitzungen: ≈ 140 KB) liegen im Chip-RAM; 1 MiB bleibt die Benchmark-Maschine | NETWORK.md 6, SIGNAL.md 2.5 |
| Oberfläche, Verlauf, Ton (Phase 6) | **Chat-GUI live seit Lauf 15** (`ui/gui.c`: 640 × 256, 16 Farben, Sprechblasen, Ungelesen-Pillen, Maus und Tastatur, fadender Cursor, Logo), **eigener Verlauf auf Platte** (`proto/store.c`: Chatsätze mit Nummer/LID/Name + Append-Log, Laden < 0,1 s, „Alle Chats löschen, Namen bleiben“), **Benachrichtigungston** über `audio.device` (8SVX, Kickstart 1.3), **Emojis** als 16 × 8-Glyphen in 16 Farben (CC0-Set, ≈ 60 Zeichen, unbekannte als Platzhalter). Der History-Bootstrap des Telefons wurde gebaut, offline gemessen (58 s für 144 KB) und **auf Nutzerentscheidung wieder entfernt** | UI.md, STORE.md, SIGNAL.md 7; `make gui-test`, `make run-gui`, `make store-test` |
| Offline-Tests | 25 Host-Testprogramme (ASan/UBSan), Pairing-/Chat-Simulator (361 Prüfungen, libsignal entschlüsselt unsere Nachricht, 170-KB-Offline-Stapel mit 40-KB- und 200-KB-Frame nachgestellt), alle Vektoren unter vamos und FS-UAE; Live-Versuche nach der Taktregel in PROTOCOL.md 11 | `make host-test`, `make pair-sim`, `make vamos` |

Erreicht (SIGNAL.md 6, Versuch 4, 2026-11-27 22:2x): **der erste Text vom emulierten A500 ist auf dem Telefon angekommen** – Login 60,4 s nach Programmstart, X3DH 64,2 s, `<message>` bei 128,8 s, Server-Ack bei 129,3 s, Text im Selbst-Chat des Telefons bestätigt. Versuch 8 (2026-11-28): 22 Minuten online, Offline-Stapel samt 166-KB-History-Frame verarbeitet, eine Offline-Nachricht entschlüsselt, vier in der A500-GUI getippte Zeilen auf dem Telefon angekommen (blaue Haken). Versuch 14 (2026-11-28, 15:0x): **zwölf Nachrichten vom Telefon und einem Kontakt auf dem A500 entschlüsselt und angezeigt** (erste Nachricht 26,6 s Ratchet-Schritt, weitere 0,4 s, X3DH als Responder 70 s) – Text in beide Richtungen, Ende zu Ende. Läufe 15–30 (2026-11-28, 15:1x–20:4x): **Chat in der eingebauten Oberfläche** – Nachrichten vom Telefon erscheinen 0,4 s nach Empfang als Sprechblase (mit Ton), getippte Zeilen gehen mit Server-Ack in 0,5–4 s raus, der Verlauf kommt in 0,1 s von Platte, Emojis werden gezeichnet, der eigene Verlauf überlebt Neustarts. Lauf 30: 10 Minuten am Stück, 8 gesendet, 12 empfangen, 12 Töne, 20 KB Fast frei; die Einfrierer der Läufe 28/29 (Leerlaufschleife ohne Arbeit bei vollem Prekey-Satz) sind behoben. Noch nicht: Gruppen (Sender Keys), Medien, Wiederverbindung nach Abbruch, echte Hardware (FS-UAE ist zyklengenau, eine Bestätigung auf dem A500 steht aus).

**Release (2026-11-29):** `make release` baut eine bootfähige **Installationsdiskette** (`build/release/tachyon-install.adf`): Client, TheWire13, der 1.3-plipbox-Treiber und ein Installer (`SetupTachyon`), der alles in **ein Verzeichnis** `DH0:Tachyon` legt, nach Adapter (plipbox / A2065 / anderer SANA-II-Treiber / FS-UAE), DHCP, Keymap und Uhr fragt und nur die Batchdatei `StartTachyon` schreibt – die Startup-Sequence und das System des Nutzers bleiben unangetastet (`execute DH0:Tachyon/StartTachyon` startet; auf einer leeren Platte holt er die Commodore-Kommandos von der eigenen Workbench-1.3-Diskette, nichts von Commodore liegt bei). Der Client braucht keinen Host mehr: Uhr per `mini_ntp` (SetClock bei Batterieuhr), eigener Zufall aus Maus/Tasten/Paket-Timing mit Seed-Datei, QR-Pairing ohne Zugangsdaten, neue Chats per Rufnummer (F3). In FS-UAE installiert und gebootet (`make release-test`); echte Hardware und plipbox stehen aus. Alles in [docs/RELEASE.md](docs/RELEASE.md).

## Ziel und verbindliche Hardware

Ein vollständig nativer WhatsApp-Multi-Device-Client, der echte Nachrichten direkt sendet und empfängt. Alle Protokolle und kryptografischen Operationen laufen lokal.

- Amiga 500, Motorola 68000, 7,09 MHz (PAL), OCS.
- 512 KiB Chip-RAM + **1 MiB echtes Fast-RAM** (insgesamt 1,5 MiB) als Benchmark-Maschine für die Kryptografie; der Netz-Client mit TCP/IP-Stack setzt **2 MiB Fast-RAM** voraus (docs/NETWORK.md Abschnitt 6).
- Keine Turbokarte, FPU, MMU, PiStorm, Gateway, Bridge oder externe Kryptografie.
- Kickstart/Workbench 1.3 als angestrebte Mindestplattform; Kompatibilität prüfen.
- Netzwerkadapter und Festplatte/CF zulässig; Netzwerkadapter darf keine WhatsApp- oder Kryptografie-Aufgaben übernehmen.
- Trapdoor-Slow-RAM ist kein Ersatz für echtes Fast-RAM.

## Architektur

```text
Intuition / graphics.library (native GUI)
        |
WhatsApp Core: Pairing, Kontakte, Chats, Gruppen
        |
Signal-kompatible Ende-zu-Ende-Verschlüsselung
        |
Binäre WhatsApp-Nodes / Protobuf
        |
Noise / WebSocket / TLS
        |
TCP/IP / Netzwerkadapter
        |
WhatsApp-Server
```

Die aktuelle Protokollstruktur, unterstützten Cipher-Suites, Endpunkte und Pairing-Verfahren anhand einer funktionierenden Referenzimplementierung verifizieren. Kein Browser, kein JavaScript-Runtime.

## Referenzen

| Projekt | Verwendung |
|---|---|
| [Whatsmeow](https://github.com/tulir/whatsmeow) | Go-Referenz für Multi-Device, Noise, Pairing, Nachrichten und Synchronisation |
| [Baileys](https://github.com/WhiskeySockets/Baileys) | Zweite Protokollreferenz, keine Node.js-Portierung |
| [BearSSL](https://bearssl.org/) | Kompaktes TLS, i15-Arithmetik, AES und Hashes |
| [Monocypher](https://github.com/LoupVaillant/Monocypher) | Einzelne geeignete kryptografische Primitive |
| [Nanopb](https://github.com/nanopb/nanopb) | Speicherarmes Protobuf-Parsing |
| [lwIP](https://github.com/lwip-tcpip/lwip) | Optionaler TCP/IP-Stack |
| [Roadshow](https://roadshow.apc-tcp.de/) | Amiga-TCP/IP; OS-1.3-Kompatibilität prüfen |

Nur benötigte Bestandteile übernehmen. Lizenzen, Versionen und Abhängigkeiten dokumentieren. Keine vollständige Portierung moderner Laufzeitumgebungen.

## Motorola 68000 optimieren

Der 68000 verfügt über acht 32-Bit-Datenregister, acht Adressregister, einen 16-Bit-Datenbus, native 16×16→32-Bit-Multiplikation, aber keine native 32×32-Bit-Multiplikation und keinen Instruktionscache.

- 15- und 16-Bit-Limbs sowie alternative Radix-Darstellungen vergleichen.
- MULU.W, ADDX, Registeroptimierung, Schleifenentrollung und spezialisierte modulare Reduktion einsetzen.
- Comba-Multiplikation untersuchen; Karatsuba nur bei messbarem Vorteil.
- Divisionen, unnötige Speicherzugriffe, Kopien und Funktionsaufrufe vermeiden.
- Big-Endian berücksichtigen; ausschließlich 68000-kompatible Instruktionen.
- Geheimnisabhängige Laufzeiten und Speicherzugriffe vermeiden; auch operandabhängige MULU-Laufzeiten berücksichtigen.
- Keine Veränderung mathematischer Definitionen oder Sicherheitsparameter.

## Custom-Chips als experimentelle Coprozessoren

### Agnus / Blitter

Drei 16-Bit-Eingänge A/B/C, Ausgang D, DMA, A/B-Shifter, Maskierung, auf-/absteigende Verarbeitung und alle 256 booleschen Funktionen. Kein nativer Addierer mit Carry-Propagation und keine Multiplikation.

| Operation | Minterm |
|---|---|
| A AND B | 0xC0 |
| A OR B | 0xFC |
| A XOR B | 0x3C |
| A XOR B XOR C | 0x96 |
| NOT A | 0x0F |
| SHA-256 Choose | 0xCA |
| SHA-256 Majority | 0xE8 |

```c
Ch    = (A & B) ^ (~A & C);
Maj   = (A & B) ^ (A & C) ^ (B & C);
SUM   = A ^ B ^ C;
CARRY = (A & B) | (A & C) | (B & C);
```

Forschungsansätze:

- AES: Bitslicing/Fixslicing, boolesche S-Box, XOR, MixColumns, mehrere unabhängige Blöcke.
- SHA-256: Choose/Majority, XOR, Shifts, unabhängige Hashzustände; serielle Runden und Additionen beachten.
- GHASH: Carryless-Multiplikation und XOR-Polynomreduktion.
- ChaCha20 (falls benötigt): hybride ARX-Operationen.
- X25519: experimentelle bitsliced Arithmetik gegen native Limb-Arithmetik testen; geringe Erfolgsaussicht bei einzelnen Handshakes.

### Copper

MOVE, WAIT und SKIP. Vorbereitete Blitter-Registersequenzen und verkettete Operationen untersuchen. COPCON, Registerbeschränkungen, DMA-Synchronisation und Betriebssystem-Koexistenz beachten. Kein universeller Prozessor.

```text
68000: X25519, Additionen, Netzwerk     Agnus: Copper → Blitter
               |                                  |
          1 MiB Fast-RAM                    512 KiB Chip-RAM
```

CPU möglichst im echten Fast-RAM arbeiten lassen, Blitter parallel im Chip-RAM. Blitter kann Fast-RAM nicht adressieren. Alle Kopier-, Setup-, Warte- und Synchronisationskosten messen. Bildschirm-DMA während Handshakes optional reduzieren. Blitter-Beschleunigung ist eine Hypothese, kein bewiesener Vorteil.

### Weitere Chips

- Denise: Bitplanes und Anzeige, keine allgemeine Arithmetik.
- Paula: Audio-DMA, serielle Schnittstelle, Interrupts, Benachrichtigungen und spätere Audioausgabe.
- CIA: Timer, Benchmark-Zeitmessung und mögliche Entropieerfassung. Timer allein sind keine sichere Zufallsquelle.

## Kryptografische Anforderungen

Aktuellen Bedarf anhand des Protokolls bestimmen:

- X25519 und Curve25519-Feldarithmetik, Signal-kompatible Signaturen.
- AES-128/256, AES-GCM, gegebenenfalls AES-CBC, GHASH.
- SHA-256, gegebenenfalls SHA-512, HMAC, HKDF.
- Noise, Signal Double Ratchet, Gruppenschlüsselverwaltung.
- TLS mit vollständiger Zertifikats- und Hostnamenvalidierung, passende Vertrauensanker und verlässliche Uhrzeit.
- Kryptografisch sicherer DRBG mit nachweislich ausreichender Entropie.

Historischer Ausgangspunkt für den Noise-Handshake: `Noise_XX_25519_AESGCM_SHA256`; aktuelle Gültigkeit prüfen. Keine deaktivierte Zertifikatsvalidierung, Nonce-Wiederverwendung oder unsicheren Zufallszahlen. Persistente Schlüssel und Ratchet-Zustände absturzsicher behandeln. Standardisierte und interoperable Testvektoren verwenden.

## Vorläufiges Speicherbudget

| Chip-RAM | KiB |
|---|---:|
| OS/Systemstrukturen | 192 |
| Bildschirm/GUI | 64 |
| Blitter-Arbeitsbereich | 96 |
| DMA/I/O-Puffer | 32 |
| Reserve | 128 |
| **Summe** | **512** |

| Fast-RAM | KiB |
|---|---:|
| Programmcode | 192 |
| Netzwerk/TLS | 160 |
| Kryptografie/Signal | 160 |
| WhatsApp Core | 128 |
| Protokollpuffer | 96 |
| Kontakte/Nachrichten | 96 |
| Stack/Heap | 64 |
| Reserve | 128 |
| **Summe** | **1024** |

Budgets sind ungemessene Ziele. Tatsächlichen OS- und Stackverbrauch, Fragmentierung sowie Spitzenbedarf messen. Streaming-Parsing, Streaming-Dekompression, statische Pools, wiederverwendbare Puffer, begrenzte Nachrichten- und Mediengrößen sowie bedarfsgerechtes Nachladen vom Datenträger nutzen. Große Synchronisationspakete niemals unkontrolliert komplett laden.

## Benutzeroberfläche und Funktionen

Native Intuition/graphics.library, bevorzugt 640×256 PAL in vier Farben. Kontaktliste, Chatfenster, Texteingabe, Senden, Status, ungelesene Nachrichten, scrollbarer Verlauf. Netzwerk und Kryptografie dürfen die GUI nicht dauerhaft blockieren.

- **Client-Oberfläche (`ui/gui.c`, docs/UI.md), seit Lauf 15 live:** 640×256 in 16 Farben, Chatliste mit Ungelesen-Pillen (Name, sonst Nummer), abgerundete Sprechblasen mit Spitze, Zeitstempel und Lesehaken, zweizeilige Eingabe mit Umlauten und fadendem Cursor (Palettenanimation, keine Bitplane-Schreibzugriffe), Maus und Cursortasten (RAWKEY, weil Kickstart 1.3 VANILLAKEY die Pfeile schluckt), Hilfe mit „Alle Chats löschen (Namen bleiben)“ und Sprachwahl (D / E, Standard Englisch, gespeichert in `tachyon.lang`; alle Bildschirmtexte und Medien-Platzhalter in `ui/lang.h`); Nachrichtenspeicher 48 KiB, eigener Textrenderer direkt in die Bitplanes, nur geänderte Bereiche werden gezeichnet; Host-Renderer und Test (`make gui-test`, `make gui-png`), Amiga-Demo (`make run-gui`). In der A500-Probe (`make run-chat`): Verbindungszustand, Selbst-Chat und Partner, gesendete und empfangene Texte mit Server-Ack/Quittungen, Uhr nach der Serverzeit, Verlauf von Platte, Ton bei Empfang, 40-ms-Empfangsscheiben, solange die Eingabe den Fokus hat.

Version 1.0: ✅ direkte Verbindung, ✅ QR-Pairing als verknüpftes Gerät, ✅ persistente Identität, ⬜ Wiederverbindung, ✅ Text senden/empfangen, ✅ E2EE, ✅ Kontakte (Namen aus Pushname/Adressbuch), ⬜ Gruppen, ✅ lokale Historie, ✅ Lesebestätigungen.

Später: ✅ Emoji-Bitmaps (16 × 8, 16 Farben), ✅ Benachrichtigungston über Paula (`audio.device`), ⬜ Bilder in 32 Farben/HAM6 (ggf. eigener Bildschirm), IFF/ILBM, Sprachnachrichten. Keine Priorität für Telefonie, Video oder vollständige historische Mediensynchronisation.

## Entwicklungsumgebung

C und Motorola-68000-Assembler; VBCC oder m68k-amigaos-gcc, VASM, native Amiga-Hunk-Binaries. Cross-Compilation auf macOS/Linux/Windows. WinUAE oder vergleichbare zyklusgenaue Emulation; abschließend reale Hardware. Automatisierte Tests und Git. Compileroptionen und Disassembly auf 68000-Kompatibilität prüfen.

## Teilprojekt AmigaCrypto

Backends `CPU000` (optimierte CPU), `BLITTER` (experimentell) und `HYBRID` (CPU/Copper/Blitter). Immer das schnellste nachweislich korrekte und sichere Backend wählen. Hardwarebeschleunigung ist kein Selbstzweck.

## Teilprojekt WhatsBench

| Messgröße | Einheit |
|---|---|
| X25519 | ms/Operation |
| AES-128/256, SHA-256/512, GHASH | Bytes/s |
| HMAC | Operationen/s |
| HKDF | ms/Operation |
| TLS- und Noise-Handshake | Gesamtdauer |

Zusätzlich Taktzyklen, Chip-/Fast-RAM-Spitzen, Stack, Blitter-Auslastung, Kopierkosten, Bildschirm-DMA, CPU/Blitter-Parallelität, Kaltstart, Wiederverbindung messen. Kleine Nachrichten und große Blöcke getrennt benchmarken. CPU-only als Baseline. Kryptografische Ergebnisse vor jedem Performancevergleich validieren. Tests auf echter Hardware wiederholen.

## Entwicklungsphasen

1. **Recherche:** aktuelles Protokoll, Multi-Device, Kryptografie, Zeitlimits, Netzwerkstack, sichere Entropie, Lizenzen. ✅ (docs/PROTOCOL.md, RNG.md)
2. **Kryptografie:** portable Referenz, X25519-Benchmark, 68000-Optimierung, AES/SHA/GHASH, Blitter/Copper-Experimente, Testvektoren. ✅ (BENCHMARKS.md, CUSTOM-CHIPS.md)
3. **Netzwerk:** TCP/IP, DNS, TLS, Zertifikatsprüfung, WebSocket, Speicher- und Laufzeitmessung. ✅ (NETWORK.md)
4. **WhatsApp-Verbindung:** binäres Protokoll, Noise, QR-Pairing, Identität, persistente Sitzung, Wiederverbindung. ✅ Pairing und Login laufen (PROTOCOL.md 11); Wiederverbindung im Fehlerfall ist noch Sache des Clients.
5. **E2EE:** Signal-Sitzungen, Schlüsselverwaltung, Double Ratchet, erste echte gesendete und empfangene Textnachricht. ✅ gesendet (Versuch 4/8), empfangen und angezeigt (Versuch 14, SIGNAL.md 6)
6. **GUI:** Intuition, Kontakte, Chats, Gruppen, Verlauf, Benachrichtigungen. ✅ bis auf Gruppen (UI.md, STORE.md; Läufe 15–30)
7. **Optimierung:** Speicher, Handshake-Laufzeit, CPU-Auslastung, Backend-Auswahl, Dauerbetrieb, Absturzsicherheit und Schlüsselablage.

## Risiken und offene Fragen

- Kein offiziell unterstütztes allgemeines WhatsApp-Client-Protokoll; Änderungen und Kontoeinschränkungen möglich.
- ~~68000 könnte serverseitige Handshake-Zeitlimits überschreiten.~~ Gemessen (docs/PROTOCOL.md Abschnitt 8): TLS 60 s, WebSocket-Leerlauf 10 s, per Pong-Herzschlag unbegrenzt verlängerbar (120 s geprüft). Herzschlag eingebaut (`CRYPTO_YIELD()` in X25519/Ed25519/RSA, `crypto/ref/heartbeat.c`) und mit unserem WebSocket/Noise-Stack gegen den Server bestätigt: 30 s Rechenpause, 7 Pongs, Handshake angenommen (Abschnitt 9).
- **TLS-Plan geändert (2026-11-27):** der Server wählt RSA-Schlüsseltransport, vollendet ihn aber für keinen Client (`decrypt_error`, auch OpenSSL/LibreSSL/Go). Der A500 geht über TLS 1.3 mit X25519 und RSA-PSS-Zertifikat – 1 X25519 online plus RSA-Prüfungen, kein P-256 (docs/PROTOCOL.md Abschnitt 7). Der TLS-1.3-Client (`crypto/ref/tls13.c`) ist geschrieben, gegen Go geprüft und wird vom Server angenommen (`make wa-probe`: eigener Stack von TCP aufwärts).
- **Netzwerk läuft (2026-11-27):** `net/bsdsock_io.c` über TheWire13s `bsdsocket.library` (Kickstart 1.3), FS-UAE mit emulierter A2065 auf slirp. Der emulierte A500 baut die komplette Verbindung selbst auf: DNS, TCP, TLS 1.3 (31,8 s), WebSocket, Noise XX mit Herzschlag (51,8 s, 12 Pongs) – `RESULT: handshake ACCEPTED by web.whatsapp.com` (docs/NETWORK.md, BENCHMARKS.md Schritt 17). Dafür nötig: eigene `utility.library` für 1.3 und der SANA-II-Wrapper `a2065fix.device`. Mit den drei X25519-Schlüsselpaaren vor dem Connect und dem Fingerabdruck-Cache für WhatsApps Noise-Zwischenzertifikat (PROTOCOL.md 6) schrumpft das Verbindungsfenster auf 78 s, Noise auf 40,1 s (Schritt 18). Speicher: mit 1 MiB Fast bleiben nach Stack und Probe 872 Bytes Fast frei, mit 2 MiB 190 KiB Fast + 447 KiB Chip – der Netz-Client setzt deshalb 2 MiB Fast voraus (NETWORK.md Abschnitt 6). DHCP über slirp getestet (`NET_DHCP=1`): zwei Umläufe, `IP: 10.0.2.15 (DHCP)`, Handshake wie statisch.
- **Pairing läuft (2026-11-27):** der emulierte A500 meldet sich als verknüpftes Gerät an (PROTOCOL.md Abschnitt 11, `proto/identity.c`, `clientpayload.c`, `pairing.c`, `creds.c`): Identität mit XEdDSA-signiertem Prekey, Registrierungs-Payload byteidentisch zu whatsmeow, QR-Code V11 auf dem Hires-Schirm (61 × 61 Module à 6 × 3 Pixel), vom Telefon aus dem FS-UAE-Fenster gescannt; `pair-success` geprüft (HMAC + Account-Signatur 11,3 s), Geräte-Signatur 7,8 s, `pair-device-sign` angenommen, 515-Neustart – `RESULT: PAIRED and LOGGED IN`, Zugangsdaten in `tachyon.creds` (BENCHMARKS.md Schritt 19). Host und A500 sind beim ersten Versuch gepaart, das Telefon führt den A500 als „Firefox (Amiga 500)“; Live-Versuche nach der Taktregel in PROTOCOL.md 11.
- **Login-Verbindung 76 s → 43 s, Start → eingeloggt 122 s → 47 s (2026-11-27 abends):** TLS-Zertifikatscache als Datei, Cache für beide Noise-Zertifikate, schnellere Leiter (7,71 s), Noise `es` mit dem gespeicherten Server-Static vorab, Schlüsselpaare, `es` und Prekeys im Leerlauf nach dem Login für den nächsten Start (BENCHMARKS.md 20–23, PROTOCOL.md 6). Der Server schickt keine TLS-Tickets; was bleibt, sind drei X25519-Leitern mit frischem Server-Ephemeral – weniger geht nur mit Protokollwechsel.
- ~~Blitter-Setup und Speichertransfers könnten jeden Geschwindigkeitsvorteil aufheben.~~ Gemessen (CUSTOM-CHIPS.md): bit-sliced AES auf Blitter + Copper liefert so viel wie die CPU, beide zusammen das Doppelte (AES-256-GCM 11 KB/s statt 5,6) – für den Medienpfad; für Kurvenarithmetik ohne Addierer rund 100× zu langsam, verworfen. Für den Verbindungsaufbau ist AES ohne Belang.
- ~~1,5 MiB RAM könnten für Synchronisation oder TLS nicht genügen.~~ Gemessen (NETWORK.md 6): TLS/Noise/Pairing laufen mit 1 MiB Fast, aber mit 872 Bytes Reserve; der Client setzt 2 MiB Fast voraus. Große Servernachrichten (170 KB Offline-Stapel) werden verworfen statt geladen; Streaming-Verarbeitung ist Sache der Signal-Schicht.
- ~~Netzwerkstack und Kickstart 1.3 sind noch nicht auf Kompatibilität geprüft.~~ TheWire13 läuft unter 1.3 mit eigener `utility.library` und dem SANA-II-Wrapper `a2065fix.device` (NETWORK.md); AmiTCP/Roadshow nicht geprüft.
- Sichere Entropie (docs/RNG.md: Pool + HMAC_DRBG, Seed-Datei), Uhrzeit (Host-Zeit, später NTP) und Schlüsselablage (Dateien auf `SYS:`, später `ENVARC:`; private Ephemeral-Schlüssel des nächsten Starts liegen neben der Identität) sind gelöst genug für die Probe, nicht für den Client; Speicherisolation gibt es auf dem 68000 nicht.
- Erfolgreiche Kryptografie-Benchmarks garantieren keinen funktionierenden WhatsApp-Client – aber Login, Signal-Sessions und GUI laufen; offen sind Gruppen, Medien, Wiederverbindung und die Fast-RAM-Reserve (≈ 20 KB).
- Echte Hardware: alle Zahlen stammen aus FS-UAE (zyklengenau); die Bestätigung auf einem A500 steht aus, besonders für Blitter-/Copper-Timing.

## Konkreter Arbeitsauftrag an Claude

Nicht mit der GUI beginnen. Zuerst aktuelles Protokoll und tatsächliche Anforderungen verifizieren. Danach native 68000-Kryptografie entwickeln und insbesondere X25519 mit 15-/16-Bit-Limbs, spezialisierte Reduktion und Registeroptimierung untersuchen. AES, GHASH und SHA mit CPU-only und Blitter/Copper vergleichen. Aufteilung zwischen Chip- und Fast-RAM optimieren. Realistische TLS-/Noise-Handshake-Zeiten messen.

```text
Hypothese → Implementierung → Korrektheitstest → Benchmark
          → Vergleich → Optimieren oder verwerfen
```

Erfolgreiche und gescheiterte Ansätze, Messkonfigurationen und Testresultate dokumentieren. Keine unbelegten Performanceversprechen. Keine zusätzliche CPU und keine ausgelagerte Rechenleistung. Sicherheitsstandards niemals abschwächen. Hardware als Gesamtsystem betrachten, aber spekulative Ansätze ohne messbaren Vorteil verwerfen.

**Erster Meilenstein:** korrekte und ausreichend schnelle lokale kryptografische Verbindung auf dem originalen A500 mit 1 MiB Fast-RAM zusätzlich. ✅ Erreicht am 2026-11-27 (emuliert): Handshake angenommen, Pairing, Login in 43 s; für den Client sind es 2 MiB Fast.

**Endgültiger Meilenstein:** echte WhatsApp-Textnachrichten direkt senden und empfangen, ohne Gateway oder externe Rechenunterstützung. ✅ Erreicht am 2026-11-28 (emuliert): Text in beide Richtungen in der eigenen Oberfläche, Lauf 30 zehn Minuten stabil; offen bleibt die Bestätigung auf echter Hardware.
