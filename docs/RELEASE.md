# Release: Installationsdiskette und echte Hardware (Stand 2026-11-29)

Bis zum 28.11. lief Tachyon nur aus `tools/run-fsuae-net.sh`: das Skript baute je Lauf ein `DH0:`-Verzeichnis zusammen und
schrieb Hilfsdateien vom Host hinein (Uhrzeit, Zufall, DNS-Adresse, Chatpartner). Seit dem 29.11. gibt es eine
**Installationsdiskette** (`make release` → `build/release/tachyon-install.adf`), die Tachyon in **ein Verzeichnis** einer
Festplatte legt (`DH0:Tachyon`), und der Client kommt ohne Host aus: er sammelt seinen Zufall selbst, wartet auf die Uhr
aus dem Netz, startet ohne Zugangsdaten das QR-Pairing und öffnet neue Chats über eine getippte Rufnummer (F3). Echte
Hardware ist vorbereitet (plipbox am Parallelport, A2065, jeder andere SANA-II-Treiber), aber **noch nicht getestet** – der
plipbox ist noch nicht da, alle Tests liefen in FS-UAE (Abschnitt 9).

Drei Regeln (Entscheidung des Nutzers, 2026-11-29):

1. **Alles in einem Verzeichnis.** Client, Stack, Bibliotheken, Treiber, Konfiguration, die Nutzerdateien und das Setup
   liegen in `<Partition>Tachyon/`. Außerhalb wird nichts verändert – **keine** Änderung an der Startup-Sequence, an `C:`,
   `LIBS:`, `DEVS:` oder `S:` einer vorhandenen Workbench. Wer schon eine Platte mit Workbench hat, behält sie, wie sie ist.
2. **Eine Batchdatei.** Das Setup (`SetupTachyon`) schreibt die Startkommandos nach `StartTachyon` (und die
   Stack-Konfiguration nach `S/thewire13.conf` im Verzeichnis). Der Nutzer startet selbst: `execute DH0:Tachyon/StartTachyon`;
   die Zeile darf er in seine eigene Startup-Sequence setzen (vor `LoadWB`), das tut das Setup nicht.
3. **Nachträglich änderbar.** `SetupTachyon` liegt nach der Installation im Verzeichnis; dort gestartet fragt es Adapter,
   Adressen, Tastaturbelegung und Uhr erneut ab (die bisherige Wahl als Vorgabe) und schreibt `StartTachyon` und
   `S/thewire13.conf` neu – sonst nichts.

## 1. Was auf der Diskette ist

880-KB-ADF (OFS, bootfähig, Volume `TachyonInstall`), ≈ 810 KB belegt:

| Datei | Herkunft | Zweck |
|---|---|---|
| `S/Startup-Sequence` | eigene | startet `SYS:Install` |
| `Install` | eigene (`tools/amiga/install.c`, 50 KB) | das Setup; landet als `SetupTachyon` im Zielverzeichnis |
| `Tachyon/Tachyon` | eigene (`build/amiga/wa_probe`, 461 KB) | der Client |
| `Tachyon/C/TheWire13`, `mini_ntp`, `mini_ping`, `mini_nslookup` | TheWire13 1.9.1 (Aminet, Freeware, unverändert) | TCP/IP-Stack, Uhr, Diagnose |
| `Tachyon/C/sana2hold` | eigene | Diagnose (NETWORK.md 2) |
| `Tachyon/C/WaitReady` | eigene (`tools/amiga/waitready.c`) | hält in `StartTachyon` den Stack zurück, bis der Client seinen Speicher hat (Abschnitt 3) |
| `Tachyon/Libs/bsdsocket.library` | TheWire13 | Socket-API des Stacks |
| `Tachyon/Libs/utility.library` | eigene (`tools/amiga/utility13.*`) | V37-Bibliothek für 2.0-Treiber unter 1.3 |
| `Tachyon/Devs/Networks/a2065fix.device` | eigene (`tools/amiga/sanafix.*`) | Wrapper für den A2065-Treiber (NETWORK.md 4) |
| `Tachyon/Devs/Networks/plipbox.device` | plipbox13 v0.5-os13-sana (Marcel Jähne, MIT; aus dem TheWire13-Archiv) | Treiber für den plipbox unter 1.3 |
| `Tachyon/S/mini_ntp.conf` | eigene | `server = pool.ntp.org`, `timezone = 0`, `dst = off` (Abschnitt 4) |
| `Tachyon/S/plipbox.config` | eigene, Werte aus plipbox13 | `TIMEOUT=500000 PRI=0` |
| `Tachyon/notify.iff` | eigene Aufnahme (nur wenn `build/notify.iff` beim Bau vorlag) | Benachrichtigungston |
| `LICENSES.txt`, `TheWire13.readme`, `LIESMICH.txt` | | Lizenzen, Original-Readme des Stacks, Kurzanleitung |

**Nicht auf der Diskette**: alles von Commodore und der **`a2065.device`** (Aminet `driver/net/a2065v216a.lha`, 1998: Steve
Lemieux' Korrektur von Commodores Treiber v2.16, aus Commodores Quelltext gebaut, ohne Lizenzangabe – also ein
Commodore-Treiber, am 29.11. mit dem Nutzer so entschieden; das Setup fragt nach seinem Pfad). Die Nutzerdateien
`tachyon.creds/.prekeys/.sessions/.next/.chats/.msgs`, `seed.bin`, `now.txt`, `chat.txt` und die Zertifikatscaches dürfen
nie auf die Diskette; `tools/mk-release.sh` baut das Staging-Verzeichnis von Null auf und bricht ab, wenn eine davon dort
liegt (am 29.11. vom Nutzer nachgefragt und an der Dateiliste des ADF geprüft: nichts davon drauf).

`make release` baut Client, Helfer und Setup, holt `TheWire13.lha` von Aminet, wenn `build/thewire13/` fehlt (braucht
`lha` aus Homebrew), und schreibt das ADF mit `xdftool` (amitools). Aus einem frischen Checkout: vbcc, vasm, NDK, amitools,
`lha`, Netz für Aminet; die Kickstart-ROM und Workbench-Disketten braucht nur der Test.

## 2. Installation

Voraussetzungen: A500 (68000), Kickstart 1.3, 512 KiB Chip + **2 MiB Fast-RAM** (NETWORK.md 6: Stack und Client brauchen
zusammen ≈ 1,9 MiB), eine Festplatte oder CF-Karte mit Workbench (≥ 900 KB frei), ein SANA-II-Netzwerkadapter – oder
FS-UAE/WinUAE mit emulierter A2065. Ohne Workbench auf der Platte: siehe unten.

1. Von der Installationsdiskette booten (oder `SYS:Install` aus einer Shell starten). Das Setup fragt in einem Fenster
   (alle Zeilen ≤ 60 Zeichen, die 1.3-Shell bricht dort um):
   - **Partition** (Return = `DH0:`); das Verzeichnis wird `DH0:Tachyon`. Die Platte selbst darf nicht „Tachyon“ heißen:
     `StartTachyon` legt den Assign `Tachyon:` an, und unter AmigaDOS gewinnt ein Volume gleichen Namens jede Suche –
     das Setup warnt dann (im ersten Testlauf hieß die Test-HDF so, und `DEVS:` zeigte auf die Plattenwurzel).
   - **Adapter / Umgebung**: `1` plipbox am Parallelport, `2` A2065 (Zorro II), `3` anderer SANA-II-Treiber (Name,
     Unit), `4` **FS-UAE / WinUAE** mit emulierter A2065 (`network_card = a2065`, slirp; DHCP kommt vom Emulator, die Uhr
     vom Host – nicht jeder hat einen Amiga). Bei 1–3: **DHCP** (Return) oder feste Adresse (IP, Netzmaske, Gateway, DNS).
   - **Keymap** (Return = keine: eine Workbench hat sie meist schon gesetzt; `d` = deutsch, im Emulator sinnvoll) und ob eine
     **Batterieuhr** da ist (A501, A500 Plus, Erweiterung mit Uhr; im Emulator entfällt die Frage).
2. Das Setup kopiert `Tachyon/` von der Diskette ins Verzeichnis (eigene Dateien ersetzen ältere Kopien ihrer selbst; die
   Nutzerdateien `tachyon.*` liegen nicht auf der Diskette und bleiben), legt sich selbst als `SetupTachyon` dazu, fragt bei
   A2065/FS-UAE nach dem Pfad des `a2065.device` (z. B. `DF1:a2065.device`; Return = später von Hand nach
   `Tachyon/Devs/Networks/`), bei Adapter 3 nach einer Treiberdatei, und schreibt `S/thewire13.conf` und `StartTachyon`.
3. **Platte ohne Workbench** (leer formatiert): dann gibt es kein `Execute`, `Run`, `Wait` … und keine Batchdatei kann
   laufen. Nur in diesem Fall – und nur nach Rückfrage – kopiert das Setup `C`, `L`, `Libs`, `Devs`, `S` (ohne deren
   Startup-Sequence), `System`, `Prefs`, `Utilities` (keine `Fonts`: Tachyon zeichnet selbst, Topaz liegt im ROM) von der eigenen Workbench-1.3-Diskette auf die Partition, und
   auch dann **nur Dateien, die dort fehlen** („n kopiert, m schon vorhanden“); ≈ 700 KB, 2½ Minuten im Emulator mit
   Turbo-Disketten, von echten Disketten etwa 6. Auf einer Platte
   mit Workbench entfällt der Schritt („Workbench-Kommandos sind da“).
4. Mit Keymap: die Datei kommt nach `Tachyon/Devs/Keymaps/<k>` – aus `DEVS:Keymaps` der Platte, sonst von der
   Extras-Diskette (Rückfrage). Fehlt sie, bleibt es bei der US-Belegung (y/z vertauscht, keine Umlaute – NETWORK.md 2).
5. `Tachyon/install.log` hält die Wahl fest (und wiederholt die Fehlerzeilen des Setups, falls es welche gab). Diskette raus. Start: `execute DH0:Tachyon/StartTachyon`.

Unbeaufsichtigt: liegt `SYS:install.answers` auf der Diskette (eine Antwort je Zeile in der Reihenfolge der Fragen, leere
Zeile = Return), liest das Setup die Antworten daraus und zeigt sie an; `tools/release/test.answers` ist das Beispiel, das
der Test benutzt.

## 3. Was das Setup schreibt

`DH0:Tachyon/StartTachyon` (FS-UAE, Keymap d):

```text
; Tachyon - Start (von SetupTachyon geschrieben, docs/RELEASE.md)
; FS-UAE, devs:networks/a2065fix.device, DHCP; keine Uhr; Keymap d
; Aendern: SetupTachyon in diesem Verzeichnis starten.
failat 21
assign Tachyon: DH0:Tachyon
; TheWire13 liest S:thewire13.conf und LIBS:bsdsocket.library,
; der A2065-Treiber LIBS:utility.library: fuer den Start zeigen
; S:, LIBS: und DEVS: ins Tachyon-Verzeichnis, danach zurueck.
assign S: Tachyon:S
assign LIBS: Tachyon:Libs
assign DEVS: Tachyon:Devs
stack 50000
SYS:System/SetMap d
echo "Tachyon startet: Oberflaeche, dann TheWire13, dann die Uhr."
; markers (docs/RELEASE.md 3): ready = the client is loaded, the
; stack may start; netready = the stack answers and the client
; freed its reserve, mini_ntp can load; ntp.done = clock set.
delete >NIL: Tachyon:ready
delete >NIL: Tachyon:netready
delete >NIL: Tachyon:ntp.done
run >NIL: Tachyon:Tachyon
Tachyon:C/WaitReady Tachyon:ready 120
; the stack reports into this window (IP, DNS)
run Tachyon:C/TheWire13
Tachyon:C/WaitReady Tachyon:netready 120
Tachyon:C/mini_ntp >Tachyon:ntp.log
echo >Tachyon:ntp.done "ok"
assign S: SYS:S
assign LIBS: SYS:Libs
assign DEVS: SYS:Devs
echo "Tachyon laeuft auf dem eigenen Schirm. Beenden: Esc Esc."
```

Mit Batterieuhr steht `setclock load` vor `stack` und `mini_ntp --save-rtc`. Warum die drei Assigns: TheWire13 liest seine
Konfiguration fest aus `S:thewire13.conf` und öffnet `LIBS:bsdsocket.library`, der A2065-Treiber `LIBS:utility.library`,
`SetMap` sucht `DEVS:Keymaps`, und Kickstart 1.3 kennt keine Mehrfach-Assigns (`Assign ADD` gibt es erst ab 2.0). Statt
Dateien ins System zu kopieren, zeigen `S:`, `LIBS:` und `DEVS:` für die paar Sekunden des Starts ins Tachyon-Verzeichnis
und danach wieder auf `SYS:` – die geladenen Bibliotheken bleiben im Speicher, der laufende Stack braucht `S:` nicht mehr.
Wer `S:`/`LIBS:`/`DEVS:` woanders als unter `SYS:` hat, passt die drei Rückzeilen an. Der Client selbst findet seine Dateien
über den Assign `Tachyon:` (ohne ihn, in den Host-Läufen, unter `SYS:`).

Reihenfolge wie im Testskript seit Lauf 17: **erst der Client, dann der Stack** – TheWire13 bemisst seinen TCP-Pool nach dem
freien Speicher (12 × 60 KiB, wenn er zuerst kommt; 4 PCBs, wenn der Client schon 600 KB hält), und nur in dieser Reihenfolge
bleiben die ≈ 20 KB Fast frei, mit denen die Live-Läufe liefen (NETWORK.md 4, 6). **`WaitReady`** (eigenes Helferchen,
`tools/amiga/waitready.c`) hält den Stack zurück, bis der Client die Datei `Tachyon:ready` schreibt – das tut er, sobald
er geladen ist und sein Schirm steht (≈ 3 s nach dem Start), **vor** der Schlüsselrechnung und den großen Puffern: startet
der Stack erst nach den Puffern, findet er nichts mehr und stürzt ab („Software error – task held“, 29.11. gesehen). Eine feste Wartezeit
verlor das Rennen: `Run` kehrt unter 1.3 sofort zurück, der Kindprozess lädt das 460-KB-Programm erst noch, und von der
OFS-Test-HDF dauerte allein das länger als 10 s – TheWire13 war zuerst da, nahm sich 1,9 MB, und der Client blieb mit
37 KB Fast stehen („no memory for the receive buffers“). 1.3-Batchdateien können nicht schleifen, daher das Programm
(120 s Obergrenze, danach geht es trotzdem weiter). Der zweite Marker **`netready`**: TheWire13 nimmt beim Start
**jedes freie Byte** – danach lässt sich nicht einmal `echo` laden („Unable to load echo: insufficient free store“, im
Test gesehen; `mini_ntp` kam nie zum Zug, `StartTachyon` endete still). Deshalb hält der Client beim Start 128 KB
zurück, gibt sie frei, sobald der Port des Stacks (`amitcp13.stack`) existiert – die `bsdsocket.library` ist eine
19-KB-**Disk**-Bibliothek, die der Client selbst aus `LIBS:` lädt, und dafür braucht er die Reserve schon selbst (mit
gehaltener Reserve fand `OpenLibrary` 60 s lang keinen Speicher, obwohl der Stack lief) –, öffnet dann die Bibliothek,
und schreibt `netready`, sobald `socket()` antwortet; erst dann startet
`StartTachyon` mini_ntp (das die 128 KB samt 50-KB-Stack braucht) und die restlichen Zeilen. `ntp.done` ist der dritte
Marker, für die Uhr (Abschnitt 4). Der Client wartet bis 60 s auf die
`bsdsocket.library`, dann bis 20 s auf die Uhr. `failat 21`: ein fehlendes `setclock` oder ein `mini_ntp`-Fehler bricht den
Start nicht ab. Nach dem Beenden von Tachyon (Esc Esc) startet `execute DH0:Tachyon/StartTachyon` neu; `C:TheWire13` läuft
weiter (ein zweiter Stackstart meldet sich als schon laufend).

`DH0:Tachyon/S/thewire13.conf` (A2065/FS-UAE, DHCP):

```text
device=devs:networks/a2065fix.device
unit=0

dhcp=1

ip=192.168.77.5
netmask=255.255.255.0
gateway=192.168.77.1

dns=192.168.77.1
dns2=192.168.77.1

hostname=tachyon
domain=lan
mtu=1500

socket_rx_buffer=8192
tcp_window=8192

log_enabled=0
```

Bei DHCP stehen absichtlich unerreichbare statische Adressen darin: TheWire13 fällt bei DHCP-Fehlschlag still auf sie zurück
(Readme 1.6), und so sieht man den Fehlschlag im Startfenster (`IP: 192.168.77.5 (static)`) statt eines scheinbar normalen
Starts. `socket_rx_buffer`/`tcp_window` 8 KiB wie in allen Live-Läufen (NETWORK.md, Lauf 5).

## 4. Uhr

Der A500 hat keine Echtzeituhr und bootet 1978; mit dieser Zeit scheitert die Gültigkeitsprüfung des TLS-Zertifikats. Bisher
schrieb der Host `now.txt`. Jetzt:

- `mini_ntp` (TheWire13) holt die Zeit nach dem Stackstart aus dem Netz (SNTP, `pool.ntp.org`) und stellt die Systemuhr.
  `S/mini_ntp.conf` steht auf **UTC** (`timezone = 0`, `dst = off`, im Test bestätigt: „Timezone: GMT+0, DST: off, System
  time set“): Client und Zertifikatsprüfung rechnen in UTC, die GUI zeigt CET (`gui_set_tz(3600)`; Sommerzeit ist noch
  Handarbeit, `ui/gui.c`). Wer die Amiga-Uhr lieber in Ortszeit hätte, trägt `timezone = 1`, `dst = eu` ein – die
  Zertifikatsprüfung verträgt die ein bis zwei Stunden, die GUI-Uhr geht dann vor.
- Mit Batterieuhr: `setclock load` am Anfang von `StartTachyon`, und `mini_ntp --save-rtc` schreibt die Netzzeit per
  `setclock save` in die Uhr. Spätere Starts haben die Zeit vor dem Netz.
- Der Client liest die Uhr beim Start (`clock_string`, plausibel ab 2025). Ohne `now.txt` wartet er nach dem Stackstart
  bis 30 s darauf, dass `mini_ntp` fertig ist – `StartTachyon` löscht `ntp.done` vor dem Start und schreibt es, sobald
  `mini_ntp` zurückgekehrt ist (`ntp.log` selbst liegt schon leer da, solange mini_ntp noch läuft) –, liest die Uhr dann **noch einmal** und verbindet erst damit. Das
  gilt auch, wenn die Uhr beim Start schon plausibel aussah: FS-UAE stellt sie auf die **Ortszeit** des Hosts, der Client
  rechnet in UTC, und ohne das Nachlesen ging er mit +1 h ins Netz (29.11., vom Nutzer bemerkt: Schirmuhr 17:37 um 16:37).
  Kommt kein `ntp.log` und die Uhr ist nicht gestellt, verbindet er ohne Gültigkeitsprüfung des Zertifikatsdatums (im Log; Kette, Pin-Menge und Signaturen werden trotzdem
  geprüft). Dass `mini_ntp` die Uhr **während** der Client läuft verstellt (auf dem A500 von 1978 auf heute), stört
  ihn nicht: seine Zeitmessung für Timeouts und Protokollzeiten hängt seit dem 29.11. am TOD-Zähler des CIA-A (ein
  Tick je Vertical Blank), nicht an der DOS-Uhr – vorher sprangen im Test alle Zeitstempel auf „+4291404 s“, als
  mini_ntp die Uhr um eine Stunde zurückstellte. `now.txt` wird nur benutzt, wenn sie da ist (die Host-Läufe). In FS-UAE kommt die Uhr schon vom Host, der
  Wartepfad läuft dort nicht – echte Hardware steht aus.

## 5. Zufall

Bisher kam `seed.bin` (64 Byte `/dev/urandom`) vom Host. Der installierte Client seedet sich selbst (RNG.md):

- **Seed-Datei** `Tachyon:seed.bin`: beim Start in den Pool gemischt, beim Stackstart und am Ende jedes Laufs mit 64 frischen
  DRBG-Bytes überschrieben (wie `/var/lib/random-seed`). Sie trägt die gesammelte Entropie über Neustarts.
- **Erster Start ohne Seed-Datei**: „Zufall: Maus bewegen, Tasten n/256“ in der Statuszeile. Jede Taste, jeder Klick und jeder
  Frame, in dem sich die Mauszähler (`JOY0DAT`) bewegt haben, zählt ein Ereignis; die Probe nimmt dabei beide CIA-Timer,
  die TOD-Zähler, Strahlposition (`VPOSR`/`VHPOSR`), Mauszähler und DOS-Uhr. 256 Ereignisse sind ein paar Sekunden
  Mausbewegung. Ohne Bildschirm (Probe-Modus) bricht der Client ohne Seed-Datei ab.
- **Im Betrieb**: jedes empfangene Paket und jede Taste gehen in den Pool, jedes 32. Ereignis seedet den DRBG des Kerns nach
  (`wa_probe_reseed`).

Ehrlich gesagt: in FS-UAE ist jeder Timer deterministisch, dort zählt nur die Seed-Datei und das Timing des Menschen; auf
echter Hardware kommt der Jitter der Hardware dazu, gemessen ist er nicht (RNG.md „Was noch fehlt“: SP-800-90B-Schätzung).
Der Sammler zählt konservativ ein Bit je Ereignis.

## 6. Adapter

| Auswahl | `device=` | Treiber | Stand |
|---|---|---|---|
| 1 **plipbox** (Parallelport-Ethernet, z. B. [plipbox deluxe](https://amiga68k.com/de/product/plipbox-deluxe-commodore/)) | `devs:networks/plipbox.device` | plipbox13 v0.5-os13-sana (auf der Diskette) | vorbereitet, **nicht getestet** |
| 2 **A2065** (Zorro II) | `devs:networks/a2065fix.device` | Aminet `a2065v216a` + unser Wrapper + unsere `utility.library` | Treiberpfad wie FS-UAE; echte Karte nicht getestet |
| 3 anderer SANA-II-Treiber (X-Surf, a314eth, Zorro-LAN-IDE `enc62413.device` …) | eingeben | des Nutzers | nicht getestet; 2.0-Treiber brauchen unsere `utility.library` (liegt bei) |
| 4 **FS-UAE / WinUAE** (emulierte A2065 auf slirp) | `devs:networks/a2065fix.device` | wie 2 | 30 Live-Läufe, Installations-Test (Abschnitt 9) |

**plipbox.** Der Original-`plipbox.device` von Christian Vogelgsang braucht Kickstart 2.0; für 1.3 gibt es Marcel Jähnes
Portierung **plipbox13** (MIT, Quelltext [github.com/amiga-stumpi/plipbox13](https://github.com/amiga-stumpi/plipbox13),
Aminet `driver/net/Plipbox13.lha`), die TheWire13 auch in seinem Archiv mitbringt – diese Datei liegt auf der Diskette
(SHA-256 `0ad5af1f…`, 8652 Byte). Zu beachten:

- **Firmware 0.5 auf dem plipbox.** Die Readme von Plipbox13 sagt: „Requires the Plipbox flashed with Firmware 0.5 (0.6 will
  not work atm)“. Ein neu gekaufter plipbox deluxe hat vermutlich 0.6; dann entweder 0.5 flashen oder das Paket
  `Firmware06-Software05` aus dem plipbox13-Repository nehmen (eine 0.6-Firmware für 20-MHz-Nano plus ein passender
  1.3-Treiber, laut Autor „Vergleichsstand, ungerade Paketlängen praktisch prüfen“). Welche Kombination mit dem deluxe läuft,
  kann erst das Gerät zeigen.
- `S/plipbox.config` mit `TIMEOUT=500000 PRI=0` (aus dem Paket), liegt bei (der Treiber liest `S:plipbox.config`; `S:`
  zeigt beim Start ins Verzeichnis). Die MAC-Adresse ist im Treiber (`1a:11:a1:a0:47:11`); eine andere stellt der Stack über
  `S2_CONFIGINTERFACE`.
- **Kein Adressfix nötig.** Der A2065-Treiber meldet vor der Konfiguration `ff:ff:ff:ff:ff:ff` als aktuelle Adresse und lehnt
  genau die ab, deshalb `a2065fix.device` (NETWORK.md 4). Im Quelltext von plipbox13 (`device.c`) kopiert `S2_CONFIGINTERFACE`
  die übergebene Adresse einfach nach `g_mac` und geht online, und `S2_GETSTATIONADDRESS` liefert `g_mac` als aktuelle wie
  als Default-Adresse – TheWire13 konfiguriert also mit einer gültigen Adresse. Kein Wrapper.
- Langsam: der Autor nennt den Treiber „stable but relativ slow, no burst“; MTU-1300-Messungen stehen im Repository. Für
  Tachyon ist die Gegenstelle ohnehin der 68000 mit ≈ 3 KB/s TLS-Entschlüsselung (SIGNAL.md 6).
- Der Parallelport ist dann belegt (kein Drucker).

**A2065 / FS-UAE.** Wie in NETWORK.md: `a2065.device` nach `Tachyon/Devs/Networks/` (das Setup fragt nach dem Pfad – in
FS-UAE ein Verzeichnis als zweite Platte, auf dem A500 eine Diskette), Wrapper `a2065fix.device` und `utility.library`
liegen bei. In FS-UAE: `network_card = a2065` in der Konfiguration (`tools/fsuae/a500-2mb-fast-net.fs-uae`), 2 MiB Fast,
DHCP kommt von slirp, die Uhr vom Host.

## 7. Erster Start und Betrieb

1. `execute DH0:Tachyon/StartTachyon`. Tachyon öffnet seinen Schirm (640 × 256, 16 Farben) in ≈ 2–3 s, dahinter ein
   Protokollfenster („Tachyon – Protokoll“) auf dem Workbench-Schirm. Statuszeile: „Zufall: Maus bewegen, Tasten“ (nur ohne
   Seed-Datei), „Schlüssel werden berechnet“ (bis 60 s: Identität, Prekeys), „Warte auf den TCP/IP-Stack“, „Warte auf die
   Uhrzeit“, „TLS 1.3 …“.
2. Ohne `Tachyon/tachyon.creds` folgt das **QR-Pairing**: der Code erscheint auf dem Schirm (UI.md), am Telefon
   Einstellungen → Verknüpfte Geräte → Gerät hinzufügen; danach schreibt der Client die Zugangsdaten und loggt sich bei jedem
   weiteren Start selbst ein (≈ 48 s, BENCHMARKS.md 27). Taktregel für Pairing-Versuche: PROTOCOL.md 11.
3. **Chats**: die Liste füllt sich aus dem eigenen Verlauf (`tachyon.chats/.msgs`, STORE.md) und aus eingehenden Nachrichten.
   Einen Chat mit jemandem, der noch nicht geschrieben hat, öffnet **F3**: Rufnummer mit Landesvorwahl tippen
   (`+49 170 …`, Leerzeichen und `+` sind egal, mindestens 6 Ziffern), Return – der Chat steht in der Liste und im Verlauf,
   die erste Nachricht baut die Signal-Sitzung auf (X3DH, ≈ 1 Minute). F1 zeigt alle Tasten.
4. Ohne `chat.txt` bleibt der Client online, bis der Nutzer ihn beendet (Esc Esc oder Amiga-Q; bisher 180 s aus dem Skript).
5. Dateien im Verzeichnis: `tachyon.creds/.prekeys/.sessions/.next/.chats/.msgs` (Zugangsdaten, Schlüssel, Sitzungen,
   Verlauf), `seed.bin`, `noisecache.bin`, `tlscache.bin`, `result.txt` (Protokoll des letzten Laufs), `ntp.log`, `install.log`
   (kein `stack.log`: unter 1.3 schluckt `run >NIL:` auch die Ausgabe des gestarteten Programms, eine zweite Umleitung
   dahinter wird ignoriert – im Test fehlte die Datei; der Stack läuft still. Marker `ready`, `netready`, `ntp.done`
   (Abschnitt 3) bleiben liegen und werden beim nächsten Start gelöscht). Entfernen heißt: `tachyon.*` löschen – beim nächsten Start pairt der A500 neu (am Telefon das alte Gerät
   abmelden). Deinstallation: das Verzeichnis löschen; mehr hat das Setup nicht angelegt (Ausnahme Abschnitt 2, Punkt 3).

## 8. Was nicht enthalten ist

- Keine Commodore-Dateien, kein `a2065.device` (Abschnitt 1).
- Keine Gruppen, keine Medien, keine Wiederverbindung nach Abbruch (README).
- Kein Workbench-Start aus `StartTachyon`: Chip-RAM ist nach den Puffern des Clients knapp (11–20 KB), die Workbench käme
  zu kurz; wer sie schon laufen hat, hat sie.
- Sommerzeit in der GUI-Uhr, `mini_ntp`-Wiederholung bei Fehlschlag (dann läuft der Start nach 20 s ohne Datumsprüfung weiter).
- Echte Hardware: nichts davon hat ein A500 gesehen. FS-UAE ist zyklengenau, aber der plipbox, der Parallelport, eine
  echte Festplatte, eine Batterieuhr und die Entropie der Hardware sind nicht emuliert.

## 9. Test (`make release-test`, FS-UAE, 2026-11-29)

`tools/test-release.sh`, ein FS-UAE nach dem anderen (`pgrep -f /MacOS/fs-uae` leer vorher), Disketten im Turbo-Modus
(`floppy_drive_speed = 0`; mit echter Geschwindigkeit dauerte die Workbench-Kopie allein 5½ Minuten):

1. **Installation**: Boot von `tachyon-install.adf` (DF0, mit `install.answers` = `tools/release/test.answers`: `DH0:`,
   `4` FS-UAE, Keymap `d`, `DH1:a2065.device`, Workbench ja, `DF1:`, `DF2:`), leere 20-MiB-OFS-HDF (`xdftool create +
   format System ofs`) als `DH0:`, Workbench 1.3 in DF1, Extras in DF2, `a2065.device` auf einem Verzeichnislaufwerk `DH1:`. Die leere
   Platte hat keine Workbench, also kopiert das Setup die Kommandos von DF1 (der einzige Fall, in dem es außerhalb von
   `DH0:Tachyon` schreibt). Fertig, wenn `Tachyon/install.log` auf der HDF steht; geprüft: keine `S/Startup-Sequence`
   vom Setup, alle Dateien an ihrem Platz.
2. **Boot der HDF** ohne Diskette, mit einer **vom Test** geschriebenen `S/Startup-Sequence` (`execute
   DH0:Tachyon/StartTachyon` – die Zeile des Nutzers), `Tachyon/offline.txt` (der Client hält vor dem DNS-Lookup an – kein
   WhatsApp-Server wird berührt) und einer `seed.bin` (kein Mensch an der Maus). Geprüft: `ntp.log` (mini_ntp
   hat die Uhr gestellt), `result.txt` (Schirm auf, Stack gefunden, Uhr gesehen).
3. **Setup wiederholt auf die installierte Platte** – sie steht jetzt für „Platte mit Workbench“ (`test-reinstall.answers`:
   `DH0:`, `4`, `d`), vorher eine fremde Datei `C/MyTool` und eine `Tachyon/tachyon.creds` abgelegt. Erwartet: keine
   Workbench-Diskette verlangt, `S/Startup-Sequence` byteidentisch, `StartTachyon` identisch (gleiche Antworten),
   `C/MyTool` und `tachyon.creds` unversehrt.

### 9.1 Ergebnis (29.11.2026, 18:17–18:25 Uhr, `make release-test`: alle drei Schritte grün)

| Schritt | Dauer | Ergebnis |
|---|---|---|
| 1 Installation auf die leere HDF | 154 s (Turbo-Disketten; 342 s mit echter Diskettengeschwindigkeit) | `install.log`: `errors=0`; keine `S/Startup-Sequence`; alle 18 geprüften Dateien da |
| 2 Boot der installierten Platte | 98 s bis Client-Ende | Schirm nach 2,0 s; `ready` → Stack; Identität 25 s; Puffer: Chip 21 KB, Fast 0 KB frei (Reserve noch gehalten); Stack beim 1. Versuch; `mini_ntp` fertig 2,9 s nach `netready` (Amiga 18:21 Ortszeit → 17:21 UTC, „System time set“); Client verbindet mit der UTC-Zeit; nach `StartTachyon`: 226 KB Fast, 18 KB Chip frei (`Avail`) |
| 3 Setup erneut auf die bespielte Platte | 68 s | keine Workbench-Diskette verlangt; `S/Startup-Sequence` byteidentisch; `StartTachyon` identisch; `C/MyTool` und `Tachyon/tachyon.creds` unversehrt |

Was die Testläufe davor gezeigt haben (jeweils behoben, Abschnitte 2–4): Test-HDF namens „Tachyon“ schlug den Assign
(SetMap-Requester); `wait 2`/`wait 10` statt `WaitReady` (Stack vor dem Client, 37–75 KB Fast für den Client); Stack nach
den Client-Puffern (Absturz des Stacks); kein Speicher für `mini_ntp`/`echo` nach dem Stackstart (Reserve); DOS-Uhr als
Zeitbasis des Clients (Zeitstempel sprangen, als mini_ntp die Uhr stellte); CIA-A-TOD als Ersatz (steht in FS-UAE still,
Client hing); `run >NIL: X >datei` unter 1.3 (keine Datei); Client las die Uhr nur beim Start (+1 h aus dem Emulator);
Testskript beschrieb die HDF, bevor FS-UAE sie geschlossen hatte („Volume System is not validated“); Reserve bis zur
Stack-Antwort gehalten – die `bsdsocket.library` ist eine Disk-Bibliothek, `OpenLibrary` fand 60 s lang keinen Speicher
(01.12., gegen 47b5464 nachgetestet: Reserve wird jetzt beim Erscheinen des Stack-Ports freigegeben; Lauf 05:36–05:45
Uhr: Stack beim 1. Versuch, mini_ntp 3,5 s, 223 KB Fast frei nach dem Start, alle drei Schritte grün). Offen: echte Hardware,
plipbox, Batterieuhr-Pfad (`setclock`), die Entropiesammlung mit Maus (im Test lag `seed.bin` vor).
