# Oberfläche

## QR-Code zum Verknüpfen (`ui/qr.c`, `ui/qr.h`)

Der A500 wird als verknüpftes Gerät angemeldet, indem das Telefon einen QR-Code vom Bildschirm liest. Der Text ist `https://wa.me/settings/linked_devices#ref,noisePub,identityPub,advSecret,<Plattform-ID>` (die drei Schlüssel Base64 mit Auffüllzeichen, je 44 Zeichen; PROTOCOL.md Abschnitt 11), live 277 ASCII-Zeichen → Version 11 L, 61 × 61 Module. Auf dem Hires-Schirm 6 × 3 Pixel je Modul (414 × 207 mit Ruhezone, Zeichnen 0,92 s); das Telefon hat diesen Code am 2026-11-27 aus dem FS-UAE-Fenster gelesen und das Pairing bestätigt (BENCHMARKS.md Schritt 19). `ui/qr.c` erzeugt daraus die Modul-Bitmap; gezeichnet wird sie vom Bildschirmcode.

Umfang: Byte-Modus, Fehlerkorrektur L oder M, Versionen 1–15 (die kleinste passende), alle acht Masken nach den vier Strafregeln bewertet, Format- und Versionsinformation, Reed-Solomon über GF(256) mit Primitivpolynom `0x11d`. Eingabe höchstens 300 Byte; die passen immer in Version ≤ 11 (L) bzw. ≤ 13 (M), die Versionen darüber erreicht man nur mit `min_version`.

### API

```c
static qr      code;    /* Ergebnis, 774 Byte */
static qr_work work;    /* Arbeitsspeicher, 1485 Byte, danach frei */

if (qr_encode(&code, &work, text, len, QR_ECC_L) == 0) {
    /* code.size Module je Seite; qr_module(&code, x, y) == 1: dunkel */
}
```

| Funktion | Zweck |
|---|---|
| `qr_encode(q, w, data, len, ecc)` | kleinste Version, beste Maske; `0` oder `-1` (Länge > 300, unbekannte Stufe) |
| `qr_encode_ex(..., min_version, mask)` | zusätzlich Mindestversion und feste Maske (0–7, `QR_MASK_AUTO`) |
| `qr_module(q, x, y)` | ein Modul lesen |
| `qr_render_pbm(q, out, cap, scale)` | PBM (P4) mit Ruhezone für den Host-Test; Länge oder `0` |

Bitmap: `q->modules`, 10 Byte je Zeile (`QR_STRIDE`, wortausgerichtet), Bit 7 des ersten Bytes ist x = 0 wie in einer Bitplane, 1 = dunkel, Bits rechts vom letzten Modul sind 0. Die Ruhezone (4 helle Module ringsum) gehört **nicht** zur Bitmap.

Zielcode: keine libc, kein `malloc`, keine Rekursion, keine variable Multiplikation oder Division (kein Laufzeithelfer nötig), Stackrahmen höchstens 60 Byte plus gesicherte Register, Tabellen `const` (GF-Logarithmen 766 Byte).

### Größe für den Pairing-Text

Der Testtext (161 Byte) ergibt auf Stufe L **Version 8, 49 × 49 Module**, auf Stufe M Version 9, 53 × 53.

| Version | Module je Seite | max. Byte L | max. Byte M |
|---|---|---|---|
| 7 | 45 | 154 | 122 |
| 8 | 49 | 192 | 152 |
| 9 | 53 | 230 | 180 |
| 10 | 57 | 271 | 213 |
| 11 | 61 | 321 | 251 |

Empfehlung: Stufe **L** (kleinere Module-Zahl; ein Bildschirm hat keine Schmutz- oder Knickschäden). Die Version hängt von der Länge der `ref` ab, die der Server liefert; der Zeichencode muss deshalb `code.size` auswerten und darf 49 nicht fest annehmen.

### Darstellung auf dem Hires-Schirm (640 × 256, 16 Farben)

**Ein Modul = 8 × 4 Pixel, nicht 4 × 4.** Ein PAL-Pixel in Hires ohne Interlace ist etwa halb so breit wie hoch (Verhältnis ≈ 0,52 : 1). Mit 4 × 4 Pixeln wäre der Code auf dem Bildschirm 1 : 1,9 gestreckt, womit Kamera-Decoder nicht zuverlässig zurechtkommen; mit 8 × 4 ist ein Modul praktisch quadratisch (1,04 : 1). Nebenbei ist ein Modul dann genau ein Byte breit: je Modul `0x00` oder `0xFF` in vier Zeilen schreiben, x auf ein Vielfaches von 8 legen, kein Schieben.

| Version | Module | Code in Pixeln | mit Ruhezone | passt in 640 × 256 |
|---|---|---|---|---|
| 7 | 45 | 360 × 180 | 424 × 212 | ja |
| 8 | 49 | 392 × 196 | 456 × 228 | ja |
| 9 | 53 | 424 × 212 | 488 × 244 | ja |
| 10 | 57 | 456 × 228 | 520 × 260 | nur mit 14 statt 16 Zeilen Ruhezone oben und unten |
| 11–13 | 61–69 | mit Ruhezone höher als 256 | – | 6 × 3 Pixel je Modul (Seitenverhältnis wie 8 × 4) |

Farben: dunkle Module in der dunkelsten Palettenfarbe, Hintergrund und Ruhezone in der hellsten, nicht invertiert. Die Darstellung auf echtem Schirm mit Telefonkamera ist noch nicht erprobt.

### Rechenzeit

FS-UAE, A500 mit 7 MHz (`tools/fsuae/a500-1mb-fast.fs-uae`), vbcc, gemessen mit `DateStamp` (1/50 s), 2026-11-27:

| Fall | Zeit |
|---|---|
| 161 Byte, L (V8), Maskenwahl | 2,5 s |
| 161 Byte, L (V8), feste Maske | 0,54 s |
| 161 Byte, M (V9), Maskenwahl | 2,9 s |
| 300 Byte, L (V11), Maskenwahl | 3,9 s |

Rund 2 s entfallen auf die Bewertung der acht Masken. Da der Pairing-Code regelmäßig mit neuer `ref` erneuert wird, kann der Client mit `qr_encode_ex(..., 1, 2)` eine feste Maske wählen; jede Maske ergibt einen gültigen Code, nur die Lesbarkeit ist nicht optimiert.

### Test

```sh
make qr-test      # braucht zbarimg (brew install zbar); python-qrcode landet in build/qr-venv
```

`tests/qr_test.c` schreibt jeden Code als PBM nach `build/qr/`, lässt ihn von `zbarimg` lesen (Ergebnis = Eingabe, byteweise) und vergleicht Version, Formatbits und alle Module mit **python-qrcode 8.2**: Pairing-Text in L und M (alle acht Masken), kurze Texte, jede Version 1–15 randvoll und mit einem Byte mehr, 300 Byte. Die Maskenwahl prüft der Test gegen eine eigene, schlichte Umsetzung der Strafregeln; python-qrcode bewertet etwas anders und wählt oft eine andere Maske, dann vergleicht der Test mit dessen Maske erzwungen. Zwei Eigenheiten der Referenzen: `segno` taugt nicht (es fügt vor den Füllbytes ein überzähliges `0x00` ein, sobald der Bitstrom schon auf einer Bytegrenze endet – im Byte-Modus immer), und python-qrcode stürzt bei Blöcken aus lauter Nullbytes ab (`glog(0)`); diesen Fall prüft nur `zbarimg`.

Einmalig von Hand geprüft (nicht Teil von `make`): die 68000-Übersetzung mit vbcc liefert unter vamos dieselben Bytes wie der Host für 1, 40, 161, 271 und 300 Byte in L und M sowie Version 15.

## Bildschirm (ui/screen.c, Stand 2026-11-27)

Der Client läuft auf einem eigenen Intuition-Screen: 640×256 (PAL Hires, nicht interlaced), 4 Bitplanes = 16 Farben, ohne Titelzeile, mit einem randlosen Backdrop-Fenster in Bildschirmgröße, das die Tastatur per IDCMP liefert. Gezeichnet wird mit graphics.library in das RastPort dieses Fensters. Quellen: `ui/screen.h` (API), `ui/screen.c`, `ui/amiga13.h` (eigene Bindings für Kickstart 1.3); Demo und Test: `bench/amiga/screen_demo.c` (`make amiga-screen`, `make run-screen`).

### Warum Intuition-Screen und keine eigene Copperliste

- **Das Betriebssystem muss weiterlaufen.** TheWire13, der SANA-II-Treiber, DOS und die CLI arbeiten unter dem Client weiter (docs/NETWORK.md). Eine eigene Copperliste hält nur, wenn man COP1LC jeden Frame selbst setzt und `GfxBase->LOFlist` auf eine Leerliste zeigt (docs/TOOLCHAIN.md, „Stolperfallen“) – das ist ein Eingriff in den View, den Intuition sich teilt, und VERTB darf nicht abgeschaltet werden (DOS-Zeit, `WaitTOF`).
- **OpenScreen liefert alles, was wir brauchen:** die vier Bitplanes (80 KiB Chip), Copperliste, ColorMap (`LoadRGB4`), den Mauszeiger-Sprite und über das Fenster die Eingabekette input.device → Intuition → IDCMP. Kein Interrupt-Handler, kein Blitter-Besitz, keine Hardware-Register.
- **Preis:** jeder graphics.library-Aufruf geht durch Layer-Lock und ClipRects, etwa 1,5 ms Grundkosten pro Aufruf (Messung unten). Für einen Chat-Client reicht das; wo es eng wird, zeichnet man Bereiche statt des ganzen Bildschirms neu oder blittet vorbereitete Templates (siehe QR).

### Bindings für 1.3 (`ui/amiga13.h`)

Wie `net/bsdsocket13.h`: vbcc-`__reg`-Inline-Stubs mit den LVO-Offsets aus den NDK-3.2-FD-Dateien (`intuition_lib.fd`, `graphics_lib.fd`, `console_lib.fd`), Basis explizit in a6. Nur V33-Funktionen: `OpenScreen`/`CloseScreen`, `OpenWindow`/`CloseWindow`, `ModifyIDCMP`, `ShowTitle`, `SetAPen`/`SetBPen`/`SetDrMd`, `RectFill`, `SetRast`, `Move`/`Draw`, `Text`/`TextLength`, `OpenFont`/`CloseFont`/`SetFont`, `LoadRGB4`/`SetRGB4`, `BltTemplate`, `WaitTOF`, `RawKeyConvert` (console.device). Die Strukturen (`NewScreen`, `Screen`-Präfix bis `BitMap`, `NewWindow`, `Window`-Präfix bis `UserPort`, `RastPort`, `ViewPort`, `TextAttr`, `TextFont`, `IntuiMessage`, `InputEvent`) sind aus NDK 3.2 R4 (Include_H) kopiert, auf die seit V33 vorhandenen Felder beschränkt; die Offsets wurden mit vbcc gegen die NDK-Header geprüft (Screen.ViewPort 44, Screen.RastPort 84, Screen.BitMap 184, Window.RPort 50, Window.UserPort 86, RastPort 100 Bytes, ViewPort 40 Bytes) und entsprechen den 1.3-Includes.

### API (`ui/screen.h`)

| Funktion | Zweck |
|---|---|
| `scr_open()` / `scr_close()` | intuition.library 33, graphics.library 33, Screen, Fenster, Topaz 8, Palette, console.device; Fehlercodes `SCR_ERR_*`. `scr_close` räumt auch nach fehlgeschlagenem `scr_open` auf und streift vor `CloseWindow` die offenen IDCMP-Nachrichten ab (1.3-Regel). |
| `scr_set_pen(pen, rgb4)` | ein Eintrag per `SetRGB4` – Palettenanimation (der fadende Cursor der GUI) |
| `scr_set_palette(rgb4, n)` | bis 16 Einträge `0x0RGB` per `LoadRGB4`; Standardpalette: 0 Schwarz, 1 Hintergrund (dunkelblau), 2 Weiß, 3 WhatsApp-Grün, 4 Dunkelgrün, 5 Türkis, 6–8 Grau, 9 Rot, 10 Gelb, 11/12 Blau, 13 Orange, 14 Beige, 15 Hellgrün (`SCR_PAL_*`). |
| `scr_clear(pen)` | `SetRast` über den ganzen Schirm |
| `scr_fill(x, y, w, h, pen)`, `scr_hline`, `scr_vline` | `RectFill`, am Bildschirmrand geclippt |
| `scr_text(x, y, pen, s)` | Topaz 8 in JAM1 (nur Glyphenpixel), `(x, y)` = linke obere Ecke der Zelle, Rückgabe Breite in Pixeln; `scr_text_bg(x, y, pen, bg, s)` in JAM2; `scr_text_width(s)` |
| `scr_bitmap_1bpp(x, y, wm, hm, bits, scale, pen_on, pen_off)` | QR-Modulmatrix: `wm × hm` Module, zeilenweise, Zeilen auf ganze Bytes aufgefüllt, MSB zuerst, 1 = dunkel; jedes Modul wird `scale × scale` Pixel. Expandiert die Matrix zeilenweise (Fast-RAM-Puffer, Tabellen für Breite 1/2/4/8) in ein Chip-RAM-Template und zeichnet es mit einem `BltTemplate` (JAM2). `scr_bitmap_1bpp_rects` ist der `RectFill`-Fallback (Läufe gleichfarbiger Module), auch wenn kein Chip-RAM frei ist. |
| `scr_bitmap_1bpp_ex(x, y, wm, hm, bits, stride, sx, sy, pen_on, pen_off)` | allgemeine Form für den Encoder oben: `stride` Bytes je Quellzeile (`QR_STRIDE` 10), `sx × sy` Pixel je Modul – für den Bildschirm **8 × 4** (ein Byte je Modul, siehe QR-Abschnitt zum Seitenverhältnis), 6 × 3 für große Versionen. `scr_bitmap_1bpp_rects_ex` entsprechend. Aufruf für einen Code `q`: `scr_bitmap_1bpp_ex(x, y, q->size, q->size, q->modules, QR_STRIDE, 8, 4, 0, 2)` nach einem `scr_fill` der Ruhezone (4 Module = 32 × 16 Pixel) in Pen 2. |
| `scr_wait_key(ticks)` | wartet bis `ticks` Frames (1/50 s; `SCR_FOREVER`, 0 = nur abfragen) auf eine Taste: ASCII (8 Backspace, 9 Tab, 13 Return, 27 Escape, 127 Del, 32–126, ISO-8859-1 für Umlaute unter deutscher Keymap), `SCR_KEY_RAW \| Rawcode` für Tasten ohne Zeichen (Cursor `$4C–$4F`, F1–F10 `$50–$59`, Help `$5F`), `SCR_KEY_TIMEOUT`. Tastenloslassen und reine Qualifier werden übersprungen. Wartet mit `WaitTOF` (Task schläft) statt zu pollen; ohne Timeout mit `Wait` auf das Port-Signal. |
| `scr_translate_raw(code, qual)` | dieselbe Übersetzung für einen Rawcode (Selbsttest, Replay); `scr_last_key_source()` sagt, woher die letzte Taste kam |
| `scr_screen()`, `scr_window()`, `scr_rastport()`, `scr_font_height()`, `scr_font_width()`, `scr_console_ok()` | Zugriff für spätere Module |

Nicht reentrant: ein Screen pro Programm, Zustände statisch. Kein DOS-Bezug in `ui/screen.c` (nur exec, intuition, graphics, console.device); `SysBase` wird aus Adresse 4 gelesen.

### Tastatur

Das Fenster ist mit `IDCMP_RAWKEY | IDCMP_MOUSEBUTTONS` geöffnet, **ohne** `IDCMP_VANILLAKEY`: mit gesetztem VANILLAKEY lieferte Kickstart 1.3 die Cursor- und F-Tasten gar nicht aus (Live-Lauf 15 „Pfeiltasten gehen nicht“, Offline-Test 2026-11-28 mit der GUI-Demo: Pfeil ab/auf/links kamen mit VANILLAKEY nicht an, ohne als `$4D`/`$4C`/`$4F`). Drei Wege liefern Zeichen:

1. **VANILLAKEY** (`'V'`): nur noch Restcode; der Pfad ist seit dem Offline-Test abgeschaltet (siehe oben).
2. **RAWKEY → `RawKeyConvert`** (`'C'`): console.device wird mit Unit `CONU_LIBRARY` (−1) geöffnet und als Library benutzt (LVO −48, V33). Keymap `NULL` = die Systemkeymap (Preferences bzw. `SetMap`), also funktionieren deutsche Belegungen (y/z, Umlaute) ohne eigene Tabelle. Dead-Key-Informationen (`IAddress`) werden durchgereicht. Mehrzeichen-Ergebnisse (CSI-Sequenzen der Cursor- und F-Tasten) werden zu `SCR_KEY_RAW | Code`.
3. **Eingebaute US-Tabelle** (`'T'`): nur wenn console.device nicht öffnet. Rawcodes `$00–$5F` (Reihe `` `1234567890-=\ ``, `qwertyuiop[]`, `asdfghjkl;'`, `zxcvbnm,./`, Ziffernblock, `$40` Space, `$41` Backspace, `$42` Tab, `$43` Enter, `$44` Return, `$45` Esc, `$46` Del), Shift und Caps Lock für Buchstaben, Ctrl bildet auf `$00–$1F` ab. Kein Deutsch.

keymap.library gibt es auf 1.3 nicht (ihre Funktionen sind laut `keymap_lib.fd` V36+), deshalb console.device. Der Selbsttest der Demo schickt Rawcodes durch denselben Pfad: `$20`→`a`, `$20`+Shift→`A`, `$01`→`1`, `$40`→Space, `$44`→13, `$41`→8, `$45`→27, `$4C`→`SCR_KEY_RAW|$4C`, `$A0` (Loslassen)→ignoriert – alle korrekt über `'C'` (FS-UAE, Standardkeymap usa0). Der VANILLAKEY-Weg und eine deutsche Keymap sind nur mit echtem Tastendruck prüfbar (FS-UAE-Lauf ohne Bildschirmzugriff). Live-Lauf 8 (2026-11-28) zeigte: ohne `SetMap` gilt die ROM-Keymap `usa0`, also y/z vertauscht und keine Umlaute, weil FS-UAE die physischen Tastenpositionen des Mac-Keyboards schickt. Seitdem setzt `tools/run-fsuae-net.sh` `setmap d` in der Startup-Sequence (`C:SetMap` von der Workbench-Boot-Disk, `Devs/Keymaps/d` von der Extras-Disk, Variablen `KEYMAP`/`WBEXTRAS`, siehe NETWORK.md). Eine eingebaute deutsche Keymap (eigener `struct KeyMap` als viertes Argument von `RawKeyConvert`) wäre die Workbench-freie Dauerlösung.

### Messungen (FS-UAE, A500 zyklengenau, 512 KiB Chip + 1 MiB Fast, `make run-screen`, 2026-11-27)

Zeiten aus `DateStamp`-Ticks (20 ms), daher jede Operation mehrfach wiederholt und gemittelt.

| Schritt | Messung |
|---|---|
| `scr_open` (Libraries, OpenScreen, OpenWindow, OpenFont, LoadRGB4, console.device) | 220–260 ms |
| `scr_close` | 160 ms |
| Chip-RAM durch den Screen | **82 120 Bytes** = 81 920 (4 Planes × 80 × 256) + 200 (Copperliste, ColorMap, Sprite); Fast 2 016 Bytes (Screen-, Window-, Layer-Strukturen). Nach `scr_close` sind Chip und Fast exakt wieder auf dem Stand vor dem Öffnen. |
| `scr_clear` (SetRast 640×256×4 durch den Layer) | 88 ms |
| Titelzeile (`scr_fill` 640×12 + zwei `scr_text`) | 32 ms |
| `scr_fill` 36×14 | 1,7 ms |
| `scr_hline` 300 px / `scr_vline` 4 px | 1,5 ms (reine Aufruf-Grundkosten: Layer-Lock, ClipRect, Blitter-Setup) |
| `scr_fill` 228×228 | 30 ms |
| Textblock: 10 Zeilen à ≈45 Zeichen Topaz 8 + 1 JAM2-Zeile | 200 ms, also ≈ 18 ms pro Zeile, ≈ 0,4 ms pro Zeichen (`Text()` blittet in 1.3 Zeichen für Zeichen). Ein voller Schirm mit 80×32 Zeichen wäre ≈ 1 s. |
| QR 49 Module, 4 × 4 Pixel (196 × 196): Ruhezone + `scr_bitmap_1bpp` | **120 ms** (30 ms Ruhezone-Fill + ≈55 ms CPU-Expansion/AllocMem + 30 ms `BltTemplate` 196×196 in 4 Planes). Erste Fassung mit bitweiser Expansion direkt ins Chip-RAM: 456 ms; Expansion in Fast-RAM-Zeilenpuffer mit Wortkopien: 240 ms; tabellengetrieben (Nibble→Wort für Breite 4, Byte→Wort für 2, Byte je Modul für 8): 116–120 ms. |
| QR 49 Module, **8 × 4 Pixel** (392 × 196, das Format des Clients), `scr_bitmap_1bpp_ex`, Stride 10 | **188 ms** ohne Ruhezone |
| QR 49 Module, 6 × 3 Pixel (generischer Bitpfad) | 280 ms |
| dieselbe 4 × 4-Matrix per `scr_bitmap_1bpp_rects` | 1 830 ms (≈1 200 `RectFill`-Aufrufe à 1,5 ms) – nur Fallback |
| `scr_wait_key(500)` ohne Taste | 10 000 ms, Timeout tickgenau |
| Demo gesamt | ≈ 35 s inklusive 10 s Warten (FS-UAE-Lauf mit Boot ≈ 50 s, `make run-screen` wartet bis 60 s) |

Folgerungen für den Client: Bereiche statt des ganzen Schirms neu zeichnen (ein `scr_clear` kostet 4–5 Frames); Text zeilenweise und nur geänderte Zeilen; große Grafiken als Template vorbereiten und blitten. Ein eigener 8×8-Textrenderer direkt in die Planes (CPU, am Layer vorbei – im randlosen Backdrop-Fenster ohne Überlappung erlaubt) wäre die nächste Stufe, falls 0,4 ms/Zeichen stören.

### Grenzen von Kickstart 1.3

- **Keine Tags:** `OpenScreenTagList`/`OpenWindowTagList`, `SA_*`/`WA_*` sind V36. Es gibt nur `struct NewScreen`/`struct NewWindow`; Auflösung über `ViewModes` (`HIRES`, optional `LACE`), Typ `CUSTOMSCREEN`. Keine Display-IDs, kein Overscan-Prefs-Zugriff, keine `SA_Quiet`-Variante außer `SCREENQUIET`.
- **Titelzeile:** ein Custom-Screen hat immer die Titelzeilen-Layer; verbergen lässt sie sich nur hinter Backdrop-Fenstern (`ShowTitle(screen, FALSE)`), deshalb das randlose Backdrop-Fenster in voller Größe. `ScreenToFront` ist nach `OpenScreen` unnötig (der neue Screen liegt vorn); es sind keine Depth-Gadgets vorhanden, der Nutzer kann den Screen nicht per Maus nach hinten legen – Umschalten zur Workbench ginge nur per Amiga-N/M (Intuition-Tastenkürzel, funktioniert).
- **Fonts:** `NewScreen.Font` auf Topaz 8 (`FPF_ROMFONT`), zusätzlich `OpenFont` + `SetFont` auf das Fenster-RastPort, damit die Preferences-Schrift (Topaz 9 bei 60 Hz) nicht hineinspielt. Diskfonts bräuchten diskfont.library und Disk-Zugriff; nicht vorgesehen. `Text()` auf 1.3 ist langsam (siehe oben), `TextLength` wird genutzt, um Strings am rechten Rand zu kürzen (Text() rendert sonst den vollen String in den Clip).
- **Tastatur:** keine keymap.library; console.device als Library, siehe oben. `IDCMP_VANILLAKEY` ist vorhanden, verschluckt aber auf 1.3 die Tasten ohne Einzelzeichen, wenn es zusammen mit RAWKEY gesetzt ist – deshalb nur RAWKEY.
- **Speicher:** Backdrop-Fenster mit `WFLG_SIMPLE_REFRESH | WFLG_NOCAREREFRESH`, damit kein Smart-Refresh-Puffer angelegt wird; `WFLG_RMBTRAP` unterdrückt die Menüleiste bei rechter Maustaste.
- **Zeichnen im Fenster-RastPort statt im Screen-RastPort:** geht durch den Layer (Clipping, Lock) und kostet die genannten 1,5 ms pro Aufruf, bleibt aber mit Intuitions eigener Darstellung konsistent. Direktes Zeichnen in `Screen.RastPort` (ohne Layer) wäre schneller, würde aber die (verborgene) Titelzeile übermalen und bei Requestern/Alerts kollidieren.

### Offen

- Mausunterstützung (IDCMP_MOUSEBUTTONS/`MOUSEMOVE`) bei Bedarf; Qualifier-Rückgabe für Shift/Ctrl-Kombinationen.
- ~~Eigener Textrenderer, falls die Chat-Ansicht mehr als ein paar Zeilen pro Sekunde schreiben muss.~~ Umgesetzt: `ui/ftext.c`, siehe „Client-Oberfläche“.

## Client-Oberfläche (ui/gui.c, Stand 2026-11-29)

Die Chat-Oberfläche des Clients auf dem Hires-Schirm aus dem vorigen Abschnitt: ein Modul mit Modell (Chats, Nachrichtenspeicher) und Ansicht, ohne Bezug zu Netz oder Kryptografie. Quellen: `ui/gui.h` (API), `ui/gui.c`, `ui/ftext.c` (eigener Textrenderer), `ui/font8.c` (Glyphentabelle). Host-Renderer `ui/screen_host.c`, Test `tests/gui_test.c` (`make gui-test`, Teil von `make host-test`, Renderings `make gui-png` → `build/gui-*.png`), Amiga-Demo `bench/amiga/gui_demo.c` (`make run-gui`).

<p align="center"><img src="img/gui-idle.png" width="640" alt="Chat-Ansicht"> <img src="img/gui-history.png" width="640" alt="Verlauf"></p>

### Aufbau des Bildschirms

80 Spalten × 32 Zeilen Topaz 8; Zeilenangaben in Pixeln. PAL-Hires-Pixel sind etwa halb so breit wie hoch, die Bilder oben sind deshalb mit verdoppelten Zeilen gerendert (640 × 512), so sieht es der Monitor.

```
 y 0    ┌────────────────────────────────────────────────────────────────────────────────┐
        │ ◉  Tachyon         Anna Müller  3 Nachrichten                        ● online │  Kopfzeile (12 px)
 y 14   ├───────────────────┬────────────────────────────────────────────────────────────┤
        │ Amiga-Stammt 13:16│                                                            │
        │ Thomas: Kuchen (3)│                        ( Gestern )                         │
        │ Jörg        13:10 │ ◢ Hallo Domy! Hast du den Amiga schon ans Netz             │  Chatliste: 14 Einträge
        │ Kommst du Sams (1)│   bekommen? :)                                 21:00       │  à 2 Zeilen (20 Spalten)
        │▌Anna Müller 13:01▐│            Fast. TLS 1.3 läuft, der Noise-Handshake ... ◣  │
        │▌Schön! Und das   ▐│            auch. Heute Abend kommt die Oberfläche dran.    │  Gespräch: 20 Zeilen
        │ Papa        13:00 │                                              22:00 ✓✓      │  à 10 px (Spalten 22–78)
        │ ✓ Ich melde mich  │                        (  Heute  )                         │
        │                   │ ◢ Schön! Und das hier liest du jetzt echt auf              │
        │                   │   einem 68000 mit 7 MHz?                        13:01      │
 y 223  │                   ├────────────────────────────────────────────────────────────┤
        │ ▲ 2   ▼ 3 weitere │ Grüße vom 68000-Amiga!█                                    │  Eingabe: 2 × 55 Zeichen
 y 246  ├───────────────────┴────────────────────────────────────────────────────────────┤
        │ web.whatsapp.com, Noise XX, Herzschl  F1 Hilfe  Tab Eingabe  Auf/Ab     13:18  │  Statuszeile
        └────────────────────────────────────────────────────────────────────────────────┘
```

- **Kopfzeile** (Pen 5, dunkel): Logo (blaue Scheibe mit weißem Blitz, 16 × 8 im Stil der Emoji, Form `[logo]` in `ui/emoji_shapes.txt`, Codepunkt U+E000), Titel grün fett, Name des offenen Chats fett mit Nachrichtenzahl, rechts Verbindungszustand mit farbigem Punkt (grün online, gelb verbinde/Handshake, rot offline/Fehler).
- **Chatliste** (links, 20 Spalten, eigener Hintergrund Pen 8): sortiert nach letzter Aktivität. Zeile 1 Name (12 Zeichen) und Uhrzeit der letzten Nachricht (grün bei Ungelesenem), Zeile 2 Vorschau (eigene Nachricht mit Haken davor) und rechts die Ungelesen-Pille `(3)` in Grün mit runden Kappen (eigene Glyphen); ohne Nachricht bleibt sie leer (nie JID, LID oder Nummer, Regel des Nutzers aus Lauf 22). Der gewählte Chat steht auf Pen 5 (dem Kopfzeilen-Pen; bis 2026-11-28 Pen 12 `234`, den jetzt der Cursor hat). Bei mehr als 14 Chats zeigt die Fußzeile `▲ n` / `▼ n weitere`.
- **Gespräch** (rechts, 57 Spalten, 20 Zeilen à 10 px): Sprechblasen mit Zeilenumbruch bei 44 Zeichen (Wortgrenzen, harte Trennung bei Überlänge, `\n` wird beachtet), höchstens 46 Zellen breit. Eingehende Blasen links auf Pen 14 (`335`), eigene rechts auf Pen 4 (WhatsApp-Dunkelgrün). Form (gewählt 2026-11-28 aus vier gerenderten Varianten, `make gui-bubbles`): Ecken um 4 Pixel abgerundet, eine 8 × 4 Pixel lange Spitze an der oberen Außenecke (links bei eingehenden, rechts bei eigenen), eine Pixelzeile Luft über und unter dem Text und geglättete Kanten (ein Zwischenton je Treppenstufe). Details unter „Zeichnen“. In der letzten Zeile (oder einer eigenen Fußzeile, wenn kein Platz) die Uhrzeit `HH:MM` und bei eigenen Nachrichten der Status: Uhr (ausstehend), ✓ (gesendet), ✓✓ (zugestellt), ✓✓ blau (gelesen), `!` rot (fehlgeschlagen). Zwischen Tagen eine Datumspille (`Heute`, `Gestern`, sonst `TT.MM.JJJJ`). Die Anzeige ist unten verankert; nach oben wird geblättert.
- **Eingabe** (Pen 15, 21 px hoch): eine logische Zeile bis 400 Zeichen, dargestellt als Fenster von 2 × 55 Zeichen, das waagerecht mitläuft (`<` / `>` am Rand zeigen abgeschnittenen Text). Der Cursor ist eine Zelle mit Hintergrund Pen 12, die **weich ein- und ausblendet** (Wunsch des Nutzers 2026-11-28, statt hartem Blinken): nicht durch Neuzeichnen, sondern durch Palettenanimation – `gui_fade_tick(ms)` fährt das Farbregister von Pen 12 über eine Smoothstep-Rampe mit 16 Stufen vom Eingabefeld-Dunkel `123` nach Weiß `EEE` (Überschreibmodus: nach Gelb `ED5`, dazu `U` rechts unten): 0,8 s auf, 0,2 s hell, 0,8 s ab, 0,2 s dunkel, Periode 2 s; jede Taste setzt den Cursor sofort auf hell. Kosten ein `SetRGB4` (`scr_set_pen`) je Stufe, keine Bitplane-Schreibung, die Zelle wird nur beim Tippen neu gemalt. Das Zeichen unter dem Cursor steht im Eingabefeld-Dunkel (Überschreiben: Schwarz) und verschwindet am dunklen Ende der Rampe kurz mit. Die Glue ruft `gui_fade_tick(now_ms())` im Leerlauf alle 25–50 ms auf; zeitbasiert, bei 200-ms-Ticks wird die Rampe nur gröber (4 Stufen je Flanke). Fokus in der Liste oder offene Hilfe: Pen 12 steht auf `123`, der Cursor ist aus und steigt beim nächsten Fokus von dunkel. Ohne Fokus und leer steht der Platzhalter „Nachricht schreiben ...“.
- **Statuszeile**: links der Verbindungstext aus `gui_set_connection` (36 Zeichen), in der Mitte die Tastenhinweise zum aktuellen Fokus (nach einem Esc „Esc nochmal: Beenden“), rechts die Uhr.
- **Hilfe** (F1/Help): Kasten über dem Gespräch mit allen Tasten; jede Taste schließt ihn und wird verschluckt – außer D/E (Sprache, siehe „Sprache“: die Hilfe bleibt offen und zeigt den Wechsel) und L. Die letzte Zeile ist der Knopf „L  Delete all chats (names stay)“ / „L  Alle Chats löschen (Namen bleiben)“ (Taste L oder Mausklick), der erst rot nachfragt (Y/J = ja).

Palette (`gui_palette`, 0x0RGB): 0 Schwarz, 1 `011` Gesprächshintergrund, 2 `EEE` Weiß, 3 `2D6` Grün, 4 `054` eigene Blase, 5 `223` Kopf- und Statuszeile, Datumspille, gewählter Chat, Hilfebox, 6 `ACB` Hellgrau, 7 `89A` Grau, 8 `112` Listenhintergrund, 9 `E55` Rot, 10 `ED5` Gelb, 11 `5BE` Blau (gelesen), 12 `123`…`EEE` Cursor (der einzige animierte Pen, `gui_fade_tick`; bis 2026-11-28 `234` Auswahl/Hilfe – die teilt seither Pen 5, ein Schritt dunkler, im Bild nicht zu unterscheiden), 13 `033` Kantenglättung eigene Blase, 14 `335` eingehende Blase (`gui_set_incoming_look`; bis 2026-11-28 teilte sie Pen 5 und war dem Nutzer zu dunkel), 15 `123` Eingabe, zugleich Kantenglättung der eingehenden Blase. `gui_redraw_all` lädt sie; die `SCR_PAL_*`-Nummern aus `screen.h` gelten in der GUI nicht.

### Lokaler Verlauf (Store)

Das Glue führt den Store aus `proto/store.c` (docs/STORE.md): beim Start, direkt nach dem Selbst-Chat und vor den Sitzungs-Chats, `store_open` plus die Chats mit Namen (`store_chat_jid` liefert Nummer, Gruppe oder nur zur Not die LID) und die letzten Zeilen je Chat über `store_load_tail` (2-KB-Lesepuffer) in die GUI; die dabei gezählten „ungelesen“-Marken werden durch ein `gui_select_chat` je Chat gelöscht, Chat 0 bleibt gewählt. `chat_for` bindet jeden GUI-Chat an seinen Store-Chat (`store_chat_get` über Nummer und LID, Pushname mit `STORE_NAME_PUSH`); eingehende Texte, eigene Zeilen (mit Referenz in der Sendewarteschlange und in `remember_sent`) und Acks landen über `store_add`/`store_set_status` im Store, geschrieben wird im leeren Empfangs-Slice (neben `log_flush`) und in `finish`. Die Store-Struktur (11,8 KB) liegt im Chip-RAM. Der Bootstrap vom Telefon ist seit e3cd1fe aus dem Standardbuild heraus.

**Cursor-Fade im Glue** (GUI d131f06): `gui_fade_tick(now_ms())` nach jeder Empfangsscheibe und in jedem Yield der Kryptografie; solange die Eingabezeile den Fokus hat (und keine Hilfe offen ist), sind die Empfangsscheiben 40 ms statt 200 ms lang, damit die 16 Stufen in 0,8 s nicht in 200-ms-Sprüngen laufen.

**Eigene Zeilen vom Telefon** (`on_own_text`, Kern a19ca3e): schickt das Telefon jemandem eine Nachricht, bekommt der A500 eine Kopie (DeviceSentMessage mit Ziel). Das Glue zeigt sie als eigene Blase im Zielchat (Status „gesendet“), legt den Chat bei Bedarf an (Name aus dem Store, sonst Nummer; eine LID läuft über den Sitzungseintrag auf die Nummer; Gruppen heißen „Gruppe“), schreibt sie als gesendet in den Store, spielt keinen Ton und zählt nichts ungelesen. Lauf 24: solche Zeilen erschienen unter „Du“.

**Der eigene Chat heißt immer „Du“** (`self_chat` im Glue): fester Name, `chat_named` gesetzt, kein Pushname und keine Nummer überschreiben ihn; auch wenn das eigene Telefon unter einer Adresse schreibt, die die Creds nicht als eigene kennen (Lauf 21: eigene Nachrichten unter der LID, der Sitzungseintrag führte zum Selbst-Chat, der den Pushname bekam), landet es per Sitzungseintrag im „Du“-Chat.

**Dateien zwischen den Läufen:** `tools/run-fsuae-net.sh` leert `build/fsuae-net` bei jedem Start; SYS:tachyon.chats/.msgs werden deshalb wie die Sitzungen aus `build/tachyon-a500.chats` / `.msgs` hineinkopiert und am Ende zurückgesichert (seit Lauf 21, in dem der Store jeden Start leer vorfand).

**Alle Chats löschen im Glue** (`wipe_history` in `bench/wa_probe_amiga.c`, auf `GUI_ACT_WIPE_HISTORY`): Endsemantik des Nutzers „Alle Chats löschen? Namen bleiben“: `store_wipe` leert den Nachrichtenverlauf (Sitzungen, Creds, Prekeys und Caches bleiben; die Namenszuordnung Nummer/LID → Name bleibt im Store als Nur-Name-Satz, `STORE_FLAG_NAMEONLY`; `store_start` überspringt solche Sätze, `store_chat_get` belebt sie beim nächsten Text mit Namen wieder; „Du“ bekommt dafür im Store den Namen „Du“), `gui_clear_all` vergisst die Chats, danach steht nur „Du“ wieder in der Liste; ein Kontakt erscheint beim nächsten Text sofort mit Namen. Statuszeile „Historie gelöscht“ (bei einem Dateifehler „Historie: Dateien nicht gelöscht (…)“) im unveränderten Verbindungszustand. Wartende oder gerade gesendete Zeilen verlieren ihre Blase und ihre Store-Verweise. Logzeile `store: chats wiped by the user`.

### Benachrichtigungston

`ui/sound.c` spielt ein 8-Bit-Sample über audio.device (Kickstart 1.3): `OpenDevice` mit Belegungskarte `{1,2,4,8}` und `ADIOF_NOWAIT` nimmt irgendeinen freien Kanal, `CMD_WRITE` mit `ADIOF_PERVOL` (Periode = 3 546 895 / Rate, Lautstärke 64, ein Zyklus) spielt asynchron per `BeginIO` (nicht `SendIO`: Exec löscht dort `io_Flags` vor dem Geräteaufruf, `ADIOF_PERVOL` ging verloren und das Sample lief mit der alten Kanalperiode, Läufe 18/19); läuft noch ein Sample, wird der neue Anstoß verworfen. Kein `devices/audio.h` im vbcc-Target, die `IOAudio`-Felder (AllocKey, Data, Length, Period, Volume, Cycles, WriteMsg hinter dem 32-Byte-`IORequest`, nicht `IOStdReq`) stehen in `sound.c`. Offline-Selbsttest in `bench/amiga/gui_demo.c` (`make run-gui`): 11 024 Bytes bei 11 025 Hz fertig nach 1 140 ms, 5 512 Bytes nach 640 ms, 11 024 Bytes bei 5 512 Hz nach 2 120 ms (vorher 440–500 ms unabhängig von der Rate). Das Glue lädt `SYS:notify.iff` (IFF 8SVX, mono, unkomprimiert; `tools/run-fsuae-net.sh` kopiert `build/notify.iff`, Variable `NOTIFY`) in 1-KB-Stücken und dezimiert es um 2^k direkt ins Chip-RAM, bis es in 8 KB passt (13 KB bei 22 050 Hz → 6,6 KB bei 11 025 Hz), vor den Core-Puffern. Gespielt wird bei jedem live eingehenden Text (`on_text`), nicht beim Laden des Verlaufs. Fehlt Datei, Kanal oder Chip-RAM, bleibt es still (eine Logzeile). Zwei Durchgänge beim Laden: erst die Spitze, dann Dezimierung mit Verstärkung auf Spitze 120 (die Datei des Nutzers hat Spitze 60 von 127, Effektivwert 4,7, im Lauf 18 kaum hörbar); die erste Wiedergabe, das Ende jeder Schreibung (`sound: write N done after T ms`, dazu ein `io_Error`) und beim Beenden der Stand werden geloggt. Der Ton ertönt mit der Blase, also erst nach der Entschlüsselung, bei einem Ratchet-Schritt 27 s nach dem Absenden am Telefon (Lauf 18: „kam total unpassend, mittendrin“).

### Tasten

| Taste | Wirkung |
|---|---|
| Tab | Fokus zwischen Chatliste und Eingabe; ein Zeichen tippen holt den Fokus ebenfalls in die Eingabe |
| Maus, linke Taste | Klick auf einen Listeneintrag wählt den Chat (`GUI_ACT_SWITCH`) und setzt den Fokus in die Eingabe; Klick ins Eingabefeld holt den Fokus; Klick in die obere Hälfte des Gesprächs blättert eine Seite zurück, untere Hälfte vor; Klick auf die Listenfußzeile blättert die Liste (linke Hälfte ↑, rechte ↓, ohne die Auswahl zu ändern). `SCR_KEY_MOUSE` aus `IDCMP_MOUSEBUTTONS`, Position über `scr_last_mouse`; rechte Taste bleibt wegen `WFLG_RMBTRAP` stumm. Kein Mausrad auf dem A500 |
| Auf / Ab | Fokus Liste: Chat wählen (das Gespräch folgt sofort, `GUI_ACT_SWITCH`); Fokus Eingabe: Verlauf zeilenweise |
| Shift+Auf / Shift+Ab | Verlauf seitenweise (24 Zeilen), in beiden Fokussen; der A500 hat keine PgUp/PgDn |
| Return | Fokus Liste: Chat öffnen (Fokus in die Eingabe); Fokus Eingabe: senden (`GUI_ACT_SEND`), Eingabe leeren |
| Links / Rechts | Cursor; mit Shift: Zeilenanfang / -ende (kein Home/End auf dem A500); auch Ctrl-A / Ctrl-E |
| Backspace, Del | Zeichen vor bzw. unter dem Cursor löschen; Ctrl-K löscht bis zum Ende |
| F2 | Einfügen ↔ Überschreiben |
| F3 | Neuer Chat: die Eingabezeile nimmt eine Rufnummer (Platzhalter „Neuer Chat: Rufnummer mit Landesvorwahl“, Marke `N`, Statuszeile „Neuer Chat: Nummer, Return. Esc“); Return mit ≥ 6 Ziffern → `GUI_ACT_NEW_CHAT`, `gui_take_outgoing` liefert nur die Ziffern (`+`, Leerzeichen, führende Nullen entfernt); Esc oder F3 verlässt den Modus (2026-11-29, RELEASE.md 7) |
| Esc | Eingabe löschen; bei leerer Eingabe zweimal hintereinander: `GUI_ACT_QUIT` |
| Amiga+Q | `GUI_ACT_QUIT` (Qualifier über `scr_last_qualifier`) |
| F1, Help | Hilfe ein/aus |
| D / E (in der Hilfe) | Sprache Deutsch / English (`GUI_ACT_LANGUAGE`, der Aufrufer schreibt `tachyon.lang`); die Hilfe bleibt offen und zeigt den Wechsel, die Hilfezeile nennt nur die jeweils andere Sprache |
| L (in der Hilfe), oder Klick auf die letzte Hilfezeile | „Alle Chats löschen (Namen bleiben)“: die Zeile wird zur Rückfrage „Alle Chats löschen? Namen bleiben. J = ja, sonst nein“; J oder Y liefert `GUI_ACT_WIPE_HISTORY`, der Aufrufer löscht Chat- und Nachrichtendateien (die Namenszuordnung bleibt) und ruft `gui_clear_all()`; jede andere Taste schließt die Hilfe ohne Folgen |

Umlaute: `scr_wait_key` liefert unter deutscher Keymap ISO-8859-1-Codes, die Eingabe hält sie so; `gui_take_outgoing` kodiert nach UTF-8 (`ä` → `C3 A4`), der Test prüft den Rundweg.

### Sprache

**Speichergrenze (Live-Lauf 32, 2026-12-01):** nach Stack und Client sind auf der 2-MiB-Maschine noch **12,2 KB Fast-RAM** frei (Lauf 30: 20,3 KB; Sprachtabelle plus Installer-Code kosteten ≈ 8 KB). Weitere GUI-Tabellen oder Code dürfen nicht mehr in den Code-Hunk wachsen: Kandidat zum Auslagern ist die Emoji-Glyphentabelle (8,5 KB `const` im Code-Hunk), die als Datei beim Start ins Chip-RAM geladen werden könnte (dort sind ≈ 100 KB frei).

Seit dem 2026-11-29 ist der Client zweisprachig, **Englisch ist der Standard** (Wunsch des Nutzers: „Standard Englisch, auch Screenshots. Wählen kann man dann im Client Deutsch/Englisch“). Jeder sichtbare Text hat eine Nummer in `enum lang_id` (`ui/lang.h`) und je eine Zeile in den zwei `const`-Tabellen `lang_en[]` / `lang_de[]`; `T(id)` liest beim Zeichnen aus der aktuellen Tabelle, `lang_set()` schaltet nur den Tabellenzeiger um – kein Suchen nach Strings zur Laufzeit. vbcc legt die Tabellen in den Code-Hunk zu den Strings, die sie ersetzen; die zweite Sprache kostet nur ihre eigenen Bytes: `build/amiga/wa_probe` 462 848 → 468 212 Byte (+5,4 KB, das ist zugleich das Fast-RAM-Delta, der Code-Hunk liegt im Fast-RAM).

Drei Stellen lesen die Tabelle: `ui/gui.c` (Kopf, Liste, Datumspillen „Today/Yesterday“ bzw. „Heute/Gestern“, Platzhalter, Statuszeilen-Hinweise, Hilfe samt Knopf und Rückfrage; Latin-1, weil die Texte direkt in die Zellen gehen), die Glue `bench/wa_probe_amiga.c` (Verbindungstexte der Statuszeile, „You“/„Du“ für den eigenen Chat, der Konsolenhinweis beim Start; UTF-8, `gui_set_connection` wandelt) und der Kern `tests/wa_probe_core.c` (die Medien-Platzhalter `<IMAGE>`, `<VOICE MESSAGE>`, `<STICKER>`, `<DOCUMENT>`, `<CONTACT>`, `<LOCATION>`, `<REACTION>`, `<VIDEO>`, `<AUDIO>` bzw. `<BILD>`, `<SPRACHNACHRICHT>`, `<DOKUMENT>`, `<KONTAKT>`, `<ORT>`, `<REAKTION>` – sie wandern wie Text in Store und GUI, also in der Sprache des Moments). Im Unity-Build teilen sich alle drei einen Tabellenzeiger; auf dem Host hat jedes Programm seine Kopie und startet englisch. Das Datum auf der Pille ist sprachabhängig: englisch ISO `2026-11-27`, deutsch `27.11.2026`.

**Umschalten** in der Hilfe (F1): Taste **D** = Deutsch, **E** = English; die Hilfezeile nennt nur die jeweils andere Sprache. `gui_set_language(de)` markiert alles als zu zeichnen (das Gespräch ganz, wegen der Datumspillen), der Schattenpuffer malt nur geänderte Zellen; die Hilfe bleibt offen und zeigt sofort die neue Sprache. `gui_pump` liefert `GUI_ACT_LANGUAGE`, die Glue schreibt `tachyon.lang` (neben `tachyon.chats` im Client-Verzeichnis, Inhalt `de` oder `en`) und benennt den eigenen Chat um („You“/„Du“, auch im Store). Beim Start liest `lang_load()` die Datei direkt nach der Verzeichniswahl, vor dem Konsolenhinweis; **ohne Datei: Englisch**. Die Rückfrage des Löschknopfs nimmt J und Y in beiden Sprachen.

**Screenshots und Demodaten:** `tests/gui_test.c` läuft zweimal (`make gui-test`): englische Demodaten nach `build/`, mit dem Argument `de` deutsche Texte und Daten nach `build/de/` (gleiche Prüfungen, `TX(en, de)` wählt die Erwartung); `make gui-docs-img` kopiert `gui-idle/help/history/emoji.png` englisch nach `docs/img/` und deutsch nach `docs/img/de/`; die Hilfe gibt es außerdem in der jeweils anderen Sprache (`gui-NN-help-de.png` im englischen Lauf, `help-en` im deutschen). Die Offline-Demo `bench/amiga/gui_demo.c` (`make run-gui`, `docs/img/fsuae-gui.png`) ist englisch.

### API (`ui/gui.h`)

| Funktion | Zweck |
|---|---|
| `gui_init(arena, size)` | nach `scr_open()`; teilt die Arena, liest die Topaz-Glyphen aus dem ROM-Font (`scr_font_glyphs`) und die Planes (`scr_planes`); `-1` unter 8 KiB |
| `gui_add_chat(jid, name)` → Index | bis 32 Chats; Name UTF-8 oder Latin-1 (wird erkannt), 24 Zeichen; bekannte JID liefert den vorhandenen Index |
| `gui_find_chat(jid)`, `gui_set_chat_name`, `gui_chat_jid`, `gui_chat_count`, `gui_current_chat`, `gui_select_chat` | Chatverwaltung; `gui_select_chat` setzt Ungelesen auf 0 und springt ans Ende |
| `gui_add_message(chat, from_me, ts, utf8, len, status)` → id | Text UTF-8 (`len` oder −1), bis 500 Byte (Schnitt an Codepunktgrenze); Unix-Sekunden, `HH:MM` wird mit `gui_set_tz` berechnet; `status` `GUI_ST_*`; 0 wenn nichts gespeichert werden konnte |
| `gui_set_status(chat, id, status)` | Haken nachziehen (`chat` ist nur ein Hinweis, die id ist eindeutig); −1 wenn die Nachricht schon verdrängt ist |
| `gui_set_connection(state, detail)` | `GUI_CONN_OFFLINE/CONNECTING/HANDSHAKE/ONLINE/ERROR` und Kurztext für die Statuszeile |
| `gui_set_time(unix_now)`, `gui_set_clock(hh, mm)`, `gui_set_tz(sek)` | Uhr und „Heute“ für die Datumspillen; Zeitzone in Sekunden östlich UTC (Default 0) |
| `gui_pump(key)` → `GUI_ACT_*` | ein Ergebnis von `scr_wait_key` (auch `SCR_KEY_TIMEOUT`); blockiert nie |
| `gui_action_chat()`, `gui_take_outgoing(buf, cap)` | Chat des letzten `SEND`/`SWITCH`; der Text als UTF-8 (NUL-terminiert, Länge zurück) |
| `gui_set_language(de)`, `gui_language()` | Sprache 0 Englisch / 1 Deutsch (ui/lang.h); markiert alles als zu zeichnen; `GUI_ACT_LANGUAGE` aus `gui_pump` nach D/E in der Hilfe |
| `gui_fade_tick(ms)` | Cursor-Fade: Stufe aus der Millisekundenuhr, höchstens ein `scr_set_pen` je Aufruf; `gui_fade_level()` die Stufe 0–16 (Tests) |
| `gui_redraw_dirty()` → gezeichnete Zellzeilen | nur Geändertes; `gui_redraw_all()` lädt die Palette und malt alles (Start, nach Fremdzeichnung) |
| `gui_set_text_mode(GUI_TEXT_FAST/OS)`, `gui_set_scroll_mode(GUI_SCROLL_BLIT/CPU/REDRAW)` | Zeichenpfade (Messung unten); Default schnell + ScrollRaster |
| `gui_set_bubble_style(radius, tail_len, tail_rows, tail_top)`, `gui_set_bubble_look(pad, aa)`, `gui_set_incoming_look(rgb, aa_pen)` | Blasenform (Default 4, 8, 4, oben; Luft und Glättung an) und Farbe der eingehenden Blase (Pen 14, Default `335` mit Pen 15 als Zwischenton); `make gui-bubbles` rendert Varianten nebeneinander (`build/gui-bubbles-vergleich.png`) |
| `gui_clear_all()` | vergisst alle Chats und Nachrichten (Arena und Textring leer, IDs laufen weiter), schließt die Hilfe, Fokus auf die leere Liste; Liste und Gespräch werden beim nächsten Redraw neu gemalt. Für `GUI_ACT_WIPE_HISTORY`, danach `gui_add_chat` von vorn |
| `gui_stats(&s)` | Nachrichten, Slots, Textring, Verworfenes, gezeichnete Zeilen, Scrolls |
| `gui_utf8_to_latin1`, `gui_latin1_to_utf8` | die Konvertierungen, auch einzeln nutzbar; Emoji werden zum Zwei-Byte-Code (siehe „Zeichnen“) |
| `gui_emoji_index(cp)`, `gui_set_log(fn)` | Glyphenindex eines Codepunkts (−1 = unbekannt); Zeilensenke für Einmal-Diagnosen wie `emoji: unknown U+1F9A9` |

### Einbindung in die Probe (Stand 2026-11-28)

Seit dem 2026-11-28 ist die Oberfläche in die A500-Probe eingebaut (`bench/wa_probe_amiga.c`; Unity-Build `bench/amiga/wa_probe_unity.c` zieht `ui/font8.c`, `ui/ftext.c`, `ui/gui.c` nach `ui/screen.c`). Im Pairing-/Login-Modus (`SYS:pair.txt`, also `make run-pair` und `make run-chat`) gehört der Hires-Schirm der GUI vom Programmstart bis 20 s nach dem Ende; der reine Verbindungstest (`make run-probe`) läuft weiter ohne Schirm. Die beiden Statuszeilen und das Konsolenfenster als Eingabe sind damit abgelöst (das CON:-Fenster bleibt als Fallback für getippte Zeilen und für das Log).

**Der Core meldet, die GUI zeigt.** `tests/wa_probe_core.c` kennt die GUI nicht; sein `wa_probe_io` hat sechs optionale Callbacks, alle nur berichtend (Protokollverhalten unverändert, Host-Glue und Simulator setzen sie nicht bzw. nur zum Mitzählen):

| Callback | wann | A500-Glue daraus |
|---|---|---|
| `on_state(state, detail)` | TLS beginnt, WebSocket offen, Noise angenommen, `<success>`, `<active/>`, Close, Fehler (`WA_CONN_*`) | `gui_set_connection` mit deutschem Kurztext; DNS und TCP meldet das Glue selbst |
| `on_time(unix)` | jedes Stanza mit `t=` (`<success>`, `<message>`, `<receipt>`, `<notification>`) | Uhr und „Heute“ laufen ab dann mit der Serverzeit (`now_ms`-Anker), vorher mit der Amiga-Uhr, wenn sie gestellt ist |
| `on_text(user, device, lid, pushname, ts, utf8, len)` | entschlüsselter Text, UTF-8 wie empfangen, `notify`-Attribut als Pushname | Chat anlegen oder finden (eigene Nummer/LID → Selbst-Chat „Du“, sonst `nummer@s.whatsapp.net` bzw. `lid@lid`, Name = Pushname, sonst Nummer), `gui_add_message(…, 0, ts, …)` |
| `on_sent(user, device, lid, text, msg_id, ok)` | `send_text` fertig (auch für das Skript-`CHAT_SEND` und Konsolenzeilen) | Nachrichten-ID ↔ GUI-ID merken (8 Einträge); Skripttext bekommt eine eigene Blase; `ok = 0` → `!` |
| `on_ack(msg_id, status)` | `<ack class=message>` (SENT, mit `error` FAILED), `<receipt>` (DELIVERED, `type=read` READ) | `gui_set_status` über die gemerkte ID; fremde IDs werden ignoriert |
| `chat_input_to(user, device, lid, line)` | einmal je Durchlauf der Linger-Schleife (≤ 1 s) | die nächste Zeile aus der GUI-Warteschlange mit dem Ziel des gewählten Chats, sonst eine Konsolenzeile an `chat_user`; Esc Esc / Amiga-Q → `/quit` |

**Takt.** Der Core blockt in `io->recv` bis zu 1 s; das Glue legt das IDCMP-Signal des Fensters (`scr_wake_mask`) in die Signalmaske von `WaitSelect`, sodass ein Tastendruck das Warten sofort beendet, zerlegt das Warten zusätzlich in 200-ms-Scheiben (Stacks ohne Signalmasken-Unterstützung: ein `-1` schaltet die Maske dauerhaft ab) und ruft `gui_tick()` (`scr_wait_key(0)`, `gui_pump`, Uhr, `gui_redraw_dirty`) nach jedem Aufwachen und alle 200 ms auch dann, wenn jeder `recv` Daten liefert (Live-Läufe 6 bis 7b: 117 bis 143 Ticks in rund drei Minuten, weil während der 60 s Empfang des Offline-Stapels kein Warten leer auslief; Tasten stauten sich, bis der Strom pausierte). Während der 68000 rechnet (X3DH ≈ 1 min) kommt derselbe Tick alle 200 ms aus dem `CRYPTO_YIELD`-Hook, der schon die Fortschrittspunkte druckt. Polls mit Timeout 0 (Heartbeat-Drain) laufen ungebremst durch; ein Wiedereintrittsschutz verhindert einen Tick im Tick, und solange ein QR-Code steht, zeichnet die GUI nicht (danach `gui_redraw_all`). Eine getippte Zeile wird sofort als ausstehende Blase (Uhr) gezeigt, in eine Warteschlange (4 Zeilen, 500 Byte UTF-8) gestellt und vom Core über `chat_input_to` abgeholt; Senden heißt dann wie bisher Bundle/X3DH bei neuer Sitzung (≈ 54 s, die GUI bleibt bedienbar), Verschlüsseln, `<message>`; der Haken kommt mit dem Server-Ack.

**Speicher.** Die Arena (48 KiB) liegt im **Chip-RAM**: auf der 2-MiB-Maschine lassen Probe (jetzt 600 KB Hunks) und TheWire13 rund 115 KB Fast-RAM (Live-Versuch 4), davon nehmen GUI-Code und -Statik schon ≈ 90 KB; Chip hat nach den 80 KiB Bitplanes ≈ 100 KB frei, und die Arena wird nur vom Modell gelesen (`gui_add_message` 3 ms). Fast-RAM bekommt die Arena nur, wenn über 1 MiB zusammenhängend frei ist. Das Log meldet `gui: … arena 48 KiB in Chip RAM, Fast RAM a -> b bytes free`, die `GUI:`-Zeile am Ende Ticks, Durchschnitt/Maximum je Tick, Ticks über 100 ms, Nachrichten, verworfene, gezeichnete Zeilen, Scrolls.

**Was auf dem Schirm steht** (Chatliste → Selbst-Chat „Du“, der `chat.txt`-Partner, die Partner der gespeicherten Sitzungen; Kopfzeile/Status): „Schlüssel werden berechnet“ → „Warte auf den TCP/IP-Stack“ → „DNS: web.whatsapp.com“ → „TCP zu a.b.c.d:443“ → „TLS 1.3 zu web.whatsapp.com“ → „WebSocket offen, Noise XX“ → „Noise XX steht, Anmeldung“ → „angemeldet als :N, passiv“ → „web.whatsapp.com, Noise XX, online“ → „Verbindung beendet“ / „Fehler: …“, am Ende „Ende – Taste schließt“ (20 s). Eingehende Texte stehen links (auch im Selbst-Chat, damit zu sehen ist, was vom Telefon kam), gesendete rechts mit Uhr → ✓ → ✓✓.

**Live-Lauf 6 (2026-11-28, BENCHMARKS.md Schritte 25 und 26):** GUI 1,5 s nach Programmstart, „online“ bei 54,7 s, 143 Ticks à 19 ms (Maximum 300 ms), die getippte Zeile als ausstehende Blase; die Verbindung endete im Offline-Stapel, bevor die Zeile gesendet wurde. Daraus behoben: ein Tick holt alle wartenden Tasten (vorher eine je 200 ms – „Zeitlupeneingabe“ während der 68000 rechnet), die Uhr folgt nur `t=`-Werten von Nicht-Offline-Stanzas und nie rückwärts.

**Live-Lauf 8 (2026-11-28, BENCHMARKS.md Schritt 27):** 22 Minuten online, vier in der GUI getippte Zeilen gesendet und vom Server bestätigt (Acks 1 bis 9 s später, auf dem Telefon zwei blaue Haken); 4626 Ticks à 8 ms (Maximum 280 ms). Tasten kamen gebündelt und das Layout war US (y/z, keine Umlaute); beides danach behoben (b78b358, f26953c), Prüfung in Lauf 9. **Lauf 9** bestätigte beides: deutsches Layout über `setmap d`, Tasten ohne Stau, fünf Zeilen gesendet mit Acks nach 0,5 bis 0,8 s, 1513 Ticks à 9 ms. Die Statustexte des Glues müssen UTF-8 sein (`gui_set_connection` konvertiert; Latin-1 ergab „Schl?ssel“, 2ccf385). **Läufe 11 bis 14:** der Empfangspfad stand bis Lauf 13 hinter nie quittierten `<status>`-Stanzas (Core-Fix 6359a93) und einer Sitzung unter der falschen Adresse (67149c6); in Lauf 14 kamen 12 Nachrichten in die GUI, zwei Chats. Vom Nutzer gemeldet: je Nachricht ≈ 4 s statt 1 s (Sitzungsdatei wird nach jeder Nachricht geschrieben, 1,3 s; Vorschlag an den Core: im Leerlauf schreiben), und der Wechsel in den zweiten Chat gelang nicht (Tab bis die Statuszeile „Tab Eingabe  Auf/Ab“ zeigt, dann Pfeiltasten; die Pfeiltasten über die deutsche Keymap sind live noch unverifiziert). Dazu drei Hebel vor Lauf 15: der Core schreibt die Sitzungsdatei nur noch nach strukturellen Änderungen oder im Leerlauf (3f2802d), der Hexdump kommt nur noch bei Fehlern, und das Glue puffert die Logzeilen bei offener GUI (1 KB, jeder `Write()` auf SYS: kostet ≈ 0,2 s; Flush im leeren Empfangs-Slice, alle 2 s im Yield-Hook, bei vollem Puffer und beim Beenden). Lauf 15 danach: Maus klappt, Pfeiltasten weiter nicht. Offline-Test mit der GUI-Demo (jede Taste wird jetzt geloggt, `key: raw 0x4D`): die Pfeile fehlen, solange das Fenster `IDCMP_VANILLAKEY` setzt, und kommen ohne an – Kickstart 1.3 liefert bei VANILLAKEY keine RAWKEY-Meldung für Tasten ohne Einzelzeichen. Die Konfigurationsänderung an FS-UAE (Port 1 leer, 2e122fb) bleibt als Vorsichtsmaßnahme. **Lauf 16:** Pfeiltasten bestätigt, erste Nachricht an einen fremden Kontakt gesendet und beantwortet; der Kontakt stand doppelt in der Liste (Sitzung unter der LID, Texte unter der Rufnummer). Seit cb0601b trägt jeder Sitzungseintrag die zweite Adresse (`sig_entry.alt`), und `chat_for` im Glue bildet beide Adressen eines Geräts auf einen Chat ab (neue Chats unter der kanonischen Adresse des Eintrags). **Listenregel (Nutzer, Lauf 17):** ein Eintrag zeigt den Namen, sonst die Telefonnummer, nie eine LID, und je Kontakt genau einen Eintrag. Umsetzung: Sitzungseinträge, die nur unter einer LID bekannt sind, erzeugen beim Start keinen Chat; ein LID-Absender ohne bekannte Nummer heißt bis zum ersten Pushnamen „Kontakt“, und sobald seine Nummer bekannt wird (`sig_entry.alt`, `sender_pn`), ersetzt sie den Platzhalter im selben Chat. Pushnamen sind nicht persistent; nach einem Neustart steht bis zur nächsten Nachricht die Nummer da (die lokale Datenbank der Verlaufs-Session soll die Namen speichern).

**Verlauf beim Start:** der A500 führt seinen eigenen Verlauf (docs/STORE.md: Chats mit Namen, letzte Zeilen, Status,
geladen in < 0,5 s, geschrieben im Leerlauf); das Glue hängt ihn über die vier Hooks aus STORE.md 4 ein. Der Verlauf des
Telefons (History-Bootstrap) wird nicht ausgewertet – gebaut, gemessen und auf Entscheidung des Nutzers wieder entfernt
(SIGNAL.md 7).

Offen bleibt: Zeitzone fest CET (`gui_set_tz(3600)`), Namen nur aus `notify` (keine Kontaktliste), Gruppen werden nicht angezeigt (der Core bestätigt sie nur), Esc Esc beendet den Lauf (für Tests riskant: ein Tipp-Fehler schließt die Verbindung).

### Nachrichtenspeicher

`gui_init` teilt die Arena in **Deskriptoren** (ein Viertel, 16 Byte je Nachricht) und den **Textring** (der Rest). Mit 48 KiB: 768 Deskriptoren (12 KiB) + 36 864 Byte Text, bei ≈ 50 Byte je Nachricht reichen beide gleich weit.

```
Deskriptor (16 Byte):  id:4  ts:4  toff:2  tlen:2  chat:1  flags:1 (Bit 0 from_me, Bits 1–3 Status)  hh:1  mm:1
Textring:              UTF-8 wie empfangen, zusammenhängend je Nachricht; passt der Text nicht mehr ans Ende,
                       beginnt er bei 0 (Lücke am Ende bleibt frei)
```

Beide sind Ringe in Ankunftsreihenfolge: ist einer voll, fällt die älteste Nachricht des ganzen Speichers (damit auch die älteste ihres Chats), bis Platz ist; `gui_stats().dropped` zählt. Ein Text länger als der Ring wird abgewiesen, 500 Byte pro Nachricht sind die Obergrenze. Nachrichten-IDs sind laufende 32-Bit-Nummern, `gui_set_status` sucht von der jüngsten rückwärts. Für das Gespräch wird je Chat rückwärts gelaufen (nächste ältere Nachricht desselben Chats, linear), umgebrochen wird nur, was in die 20 Zeilen plus Blätterabstand fällt; der Latin-1-Text der zuletzt umgebrochenen Nachricht bleibt gecacht.

Statischer Speicher der GUI außer der Arena: Chats 32 × 92 Byte, Zeilentabellen 2 × 25 × 16, Eingabe 2 × 401, Konvertierpuffer 504, Glyphentabelle 2 KiB (`font8_glyphs`), Zellzeile 320, Schattenpuffer 9 KiB – zusammen ≈ 18 KiB, mit Arena ≈ 66 KiB Fast-RAM (Budget in der README: 64 KiB neben den 80 KiB Bitplanes; die 2 KiB Überhang kauft der Schattenpuffer, der jede Neuzeichnung auf die geänderten Zellen beschränkt).

### Zeichnen

Jede Region wird als **Zellzeile** (Zeichen, Vordergrund, Hintergrund, Stil) zusammengesetzt; ein **Schattenpuffer** hält für jede Textzeile des Schirms (Kopf, 28 Listenzeilen, Fußzeile, 25 Gesprächszeilen (20 davon im 10-px-Raster belegt), 2 Eingabezeilen, Status, 13 Hilfezeilen; 2 993 Zellen × 3 Byte ≈ 9 KiB) die zuletzt gemalten Zellen. Gemalt werden nur Zellen, die sich davon unterscheiden, in Läufen (Lücken bis 2 Zellen werden mitgenommen, ein Aufruf statt zwei). Ein Statushaken kostet so zwei Zellen, die Uhr fünf, ein Tastenecho zwei.

**Erkenntnis der Messung (FS-UAE, zyklengenau):** in 640 × 256 mit vier Bitplanes nimmt die Bitplane-DMA während der sichtbaren Zeilen den gesamten Chip-Bus, die CPU bekommt insgesamt nur rund ein Drittel der Chip-Zugriffe. Eine 8 × 8-Zelle per CPU in die vier Planes kostet dadurch **≈ 280 µs** (im Fast-RAM wären es ≈ 100 µs), ein CPU-Fill ≈ 90 µs je Zelle – der Blitter füllt dieselbe Fläche fünfmal schneller (`RectFill` 464 × 200: 48 ms, CPU 280 ms), zahlt aber 1,5 ms Grundkosten je Aufruf. Daraus die Mischung:

- **Flächen und Leerläufe ab 3 Zellen: Blitter** (`scr_fill` → `RectFill`), darunter CPU.
- **Text: CPU** (`GUI_TEXT_FAST`, Default): `ui/ftext.c` schreibt die Zellen direkt in die vier Bitplanes – je Plane und Zeile ein Byte (Glyph, invertierter Glyph, `0xFF` oder `0x00`), die acht Zeilen mit festen Offsets (`move.b (a0)+,(80,a1)`), 32 Schreibzugriffe je Zelle. 280 µs gegen `Text()` mit 400 µs je Zeichen **plus 1,5 ms je Aufruf**; der Vorteil liegt vor allem bei kurzen Läufen (ein Haken, die Uhr, ein getipptes Zeichen), wo `Text()` fast nur Grundkosten hätte. **Warum das hier erlaubt ist:** das randlose Backdrop-Fenster deckt den ganzen Custom-Screen, sein Layer besteht aus einem ClipRect bei 0/0 auf der Screen-BitMap, nichts überlappt (Titelzeile dahinter, Menüs per `RMBTRAP` aus, Systemrequester öffnen auf der Workbench). Die Zelle (Spalte c, Zeile y) ist also in jeder Plane Byte `y·80 + c`. Einzige Gefahr: ein noch laufender Blit aus `RectFill`/`ScrollRaster`, dessen Randwort sich mit einer CPU-Zelle überschneidet – nach jedem Blitteraufruf merkt sich die GUI `blit_pending` und ruft vor dem nächsten CPU-Schreibzugriff `scr_wait_blit()`. Die Glyphen kommen zur Laufzeit aus dem ROM-Font (`TextFont.tf_CharData/tf_CharLoc` über `scr_font_glyphs`), im Binary liegt kein Font; die eigenen Symbole (Haken, Uhr, Pillenkappen, Pfeile, Zipfel) stehen auf den Codes 1–15.
- **`GUI_TEXT_OS`**: dieselben Zellzeilen über `scr_text_bg`/`scr_fill` (graphics.library `Text()` in JAM2); Symbole werden zu ASCII (`v`, `V`, `~`, `!`). Fallback, wenn kein Font oder keine Planes verfügbar sind.

Das Gespräch behält zusätzlich die zuletzt gemalte Zeilentabelle (Nachricht, Zeile, Blase, Status). Ist die neue Tabelle die alte um k Zeilen verschoben (neue Nachricht: nach oben; Blättern im Verlauf: nach oben oder unten), wird die Fläche um 10·k Pixel gescrollt, der Schatten mitverschoben und nur die k neuen Zeilen gemalt: `GUI_SCROLL_BLIT` mit `ScrollRaster` (Blitter, x 176–639 wortausgerichtet, die freie Fläche bekommt den Hintergrund-Pen; 68 ms für 464 × 200 Pixel), `GUI_SCROLL_CPU` mit einer Plane-Kopie durch die CPU (Langworte, 272 ms – im Hires-16-Farben-Modus chancenlos), `GUI_SCROLL_REDRAW` malt stattdessen alle geänderten Zeilen. Seitenweises Blättern (19 Zeilen) malt neu.

**Sprechblasenform.** Die Blase besteht weiter aus Zellen: links und rechts je eine Füllzelle im Blasen-Pen, dazwischen der Text. Die runden Ecken sitzen als Glyphen (Codes 0x10–0x15: oben links/rechts, unten links/rechts, beides für einzeilige Blasen) in den Füllzellen der ersten und letzten Zeile – Blasen-Pen auf dem Gesprächshintergrund, der Glyph trägt die Treppen der Rundung (4 Pixel: 2, 1, 0 je Glyphzeile, auf der Luftzeile 4). Die Spitze (Codes 0x16–0x19, nach unten oder oben) steht in der Zelle außerhalb der Blase neben der Zeile, an der die Ecke eckig bleibt; ihre Reihen werden aus Länge und Höhe berechnet (8 × 4: 8, 6, 4, 2 Pixel). Die Glyphen baut `gui_set_bubble_style` zur Laufzeit in die Symboltabelle, `gui_set_bubble_look` schaltet Luft und Glättung. Mit Luft ist das Zeilenraster 10 statt 8 Pixel (20 Zeilen): der Textrenderer malt den Glyph eine Zeile tiefer, die zwei Luftzeilen füllt die CPU je Lauf (`ftext_fill`, ein Blit wäre 1,5 ms Grundkosten für 8 Pixel); was der 8 × 8-Glyph nicht tragen kann – die Rundung auf den Luftzeilen, die innere Luftzeile einer Eckzelle, die Spitzenreihe auf der Luftzeile und die Zwischenton-Pixel der Glättung (Pen 15 `123` zwischen Pen 14 und Hintergrund, Pen 13 `033` zwischen Pen 4 und Hintergrund) – setzt `ftext_plot` maskiert pixelweise nach. Mehrkosten je Gesprächszeile ≈ 1 ms; der OS-Textpfad kennt keine Pixelzugriffe und malt eckige Blasen ohne Spitze.

**Emoji.** Seit 2026-11-28 sind Emoji 16 × 8 Pixel große Glyphen über zwei Zeichenzellen (auf dem 1:2-Hires-Pixel quadratisch), in bis zu sechs Farben. Die Gesichter stammen aus dem Set „230+ Emoji Pixel Art (8x8)“ von KabGames (https://kaboff.itch.io/230-emoji-pixel-art-8x8, CC0 1.0, vom Nutzer ausgesucht), in der Breite verdoppelt und auf die 16 Stifte der Oberfläche quantisiert (`ui/emoji_pens.txt`, 231 Karten, die PNG-Quellen liegen nicht im Repo); Herzen, Hände und Dinge sind von Hand gezeichnet (`ui/emoji_shapes.txt`, ohne dunkle Kontur). Welche Codepunkte welche Glyphe zeigen, steht lesbar in `ui/emoji_map.txt` (`U+1F642  1  :)  slightly smiling face`: Nummer auf dem Blatt – Reihe r, Spalte c = 16·r + c + 1 – oder `@name` einer Form, zwei ASCII-Zeichen für den OS-Textpfad, Name); mehrere Codepunkte dürfen eine Glyphe teilen (Stand: 186 Codepunkte, 108 Glyphen, davon eine das Logo). `tools/emoji16_gen.py` (`make emoji16`) erzeugt daraus `ui/emoji16.h`: je Glyphe 8 Zeilen à 5 Wörter – Maske (1 = eigene Farbe, 0 = Blasenhintergrund scheint durch) und vier Bitplanes – 80 Byte, ≈ 8,5 KB insgesamt, dazu die nach Codepunkt sortierte Tabelle (binäre Suche).

Im Latin-1-Text läuft ein Emoji als Zwei-Byte-Code im C1-Bereich (`0x9i 0x8j`, Index 16·i + j), den echter Text nie enthält; `cells_put` macht daraus zwei Zellen mit dem Stilbit `ST_EMOJI` (Zeichenbyte = Glyphenindex, rechte Hälfte `ST_EMOJI_R`), der Schattenpuffer bleibt unverändert, der Umbruch zählt zwei Zellen und trennt das Paar nie, die Listenvorschau endet nie auf einer halben Glyphe. Gezeichnet wird per CPU wie Text (`ftext_emoji`, je Zelle, Plane und Zeile ein Byte: `(Glyph & Maske) | (Hintergrundbit & ~Maske)`), keine Blits. Der OS-Textpfad (`Text()`) kennt keine Pixel und zeigt die zwei ASCII-Zeichen der Tabelle (`:D`, `<3`, `+1`). Vor dem Nachschlagen wird normalisiert: Variation Selectors (U+FE0E/FE0F), Hauttöne (U+1F3FB–1F3FF) und Keycap (U+20E3) fallen weg, eine ZWJ-Folge (U+200D) zeigt ihr erstes Emoji, ein Flaggenpaar (Regional Indicators) eine Flaggen-Glyphe. Ein Codepunkt in den Emoji-Bereichen (U+1F000–1FAFF, U+2600–27BF, U+2B00–2BFF) ohne Zeile in der Tabelle zeigt die Platzhalter-Glyphe (gelbes Gesicht mit Fragezeichen) und wird einmal je Lauf über `gui_set_log` gemeldet (`emoji: unknown U+1F9A9`; die Probe schreibt das ins Log, die Demo in `result.txt`), damit der Nutzer nach einem Lauf sagen kann, welches Emoji das war, und eine Zeile ergänzt wird. „?“ bleibt nur für Nicht-Emoji außerhalb von Latin-1. **Kosten** (FS-UAE, 2026-11-28): eine Gesprächszeile mit drei Emoji kommt in 187–193 ms an statt 157–160 ms mit ASCII an denselben Stellen, also ≈ 10 ms je Emoji. Die Glyphe selbst ist nicht der Grund: `ftext_emoji` für eine Halbzelle braucht 2,2 ms, und davon sind ≈ 1,5–2 ms die Grundkosten, die jeder `ftext_*`-Aufruf trägt (`ftext_text` eine Zelle 1,8 ms, acht Zellen 3,8 ms, `ftext_fill` 1 × 10 Pixel 3,0 ms, `ftext_plot` 0,4 ms, ein leerer Funktionsaufruf 0 ms; Code und Stack liegen im Fast-RAM, die Planes im Chip). Ein Emoji teilt die Zeile in mehr Läufe (Text, zwei Halbzellen, Text, dazu je Lauf die Luftzeilen-Füllung), jeder Lauf zahlt die Grundkosten. Wo die 1,5 ms je Aufruf herkommen, ist noch nicht gefunden; der nächste Hebel ist, je Gesprächszeile weniger Aufrufe zu machen (beide Halbzellen in einem Aufruf, Luft und Glyph zusammen). Der Erstanstrich bleibt bei 1,56–1,58 s.

### Messungen

Host (`make gui-test`, Zähler statt Uhr): die Skriptsitzung mit 15 Zuständen malt 516 Zellzeilen (davon 5 Scrolls); der OS-Pfad brauchte für ein volles Bild 235 Aufrufe und 693 Zeichen durch `Text()`.

FS-UAE (A500 zyklengenau, 512 KiB Chip + 1 MiB Fast, `make run-gui`, DateStamp-Ticks à 20 ms, Wiederholungen gemittelt), 2026-11-28. Erst die Bausteine, dann die Oberfläche; die Oberflächenzahlen gelten für die gewählte Blasenform (Luft, Glättung, 20 Zeilen), in Klammern der Stand davor (eckig, 25 Zeilen à 8 px):

| Baustein (58 Zellen = eine Gesprächszeile) | Messung |
|---|---|
| `ftext_text` 58 Zellen, Weiß auf Pen 1 (1 Plane Kopie, 1 invertiert, 2 Füllung) | 16,6 ms = **0,29 ms je Zelle** |
| `ftext_text` 58 Zellen, Weiß auf Pen 15 (3 Planes invertiert) | 22,4 ms |
| `ftext_text` 58 Zellen fett (generischer Pfad) | 55 ms – fett nur für zwei kurze Titel |
| `ftext_fill` 58 × 8 (CPU, Langwörter) | 9,8 ms; 58 × 234 (Flächenhintergrund): 280 ms |
| `scr_fill` 464 × 200 (`RectFill`) | **48 ms** – der Blitter füllt 5× schneller als die CPU |
| `scr_scroll_up` 464 × 200 um 8 (`ScrollRaster`) / `scr_scroll_direct` (`BltBitMap`, ohne Löschen) | 68 ms / 64 ms |
| `ftext_scroll_up` dieselbe Fläche per CPU | 272 ms |
| `gui_utf8_to_latin1` 58 ASCII-Byte / 29 Byte mit Umlauten und Emoji | 0,6 ms / 1,4 ms |
| `gui_add_message` (nur Modell) | 3,3 ms |
| Grundkosten je `ftext_*`-Aufruf: `ftext_text` 1 Zelle / 8 Zellen, `ftext_fill` 1 × 10, `ftext_emoji` Halbzelle, `ftext_plot`, leerer Aufruf | 1,8 / 3,8 ms, 3,0 ms, 2,2 ms, 0,4 ms, 0,0 ms – ≈ 1,5–2 ms je Aufruf, Ursache offen |

| Oberfläche | Messung | Ziel |
|---|---|---|
| Erstanstrich `gui_redraw_all` (42 Nachrichten, 5 Chats; eigener Renderer + Blitter-Flächen) | **1,58 s** (1,44 s) | < 1,6 s ✓ (vorher < 1,5 s) |
| dasselbe über `Text()`/`RectFill` (`GUI_TEXT_OS`) | 1,94 s (1,72 s) | – |
| eingehende Nachricht (eine Zeile) im offenen Chat: Blit-Scroll + neue Zeile + Listeneintrag + Kopfzeile | **180 ms** (140 ms) | < 200 ms ✓ (vorher < 150 ms) |
| dasselbe mit CPU-Plane-Kopie / mit Neuzeichnen aller Zeilen | 397 ms / 900 ms (357 / 720 ms) | – |
| eingehende Nachricht über zwei Zeilen | 240 ms (190 ms) | – |
| eingehende Nachricht mit drei Emoji / dieselbe mit ASCII statt der Emoji | 187–193 ms / 157–160 ms (≈ 10 ms je Emoji, siehe „Emoji“) | – |
| dieselbe einzeilige Nachricht ohne Luftzeilen (8-px-Raster) / ohne Glättung, gemessen später in der Folge mit 20 Nachrichten mehr im Chat | 207 ms / 197 ms | – |
| Tastenecho (`gui_pump` + `gui_redraw_dirty`, ein Zeichen) | **25 ms** | < 50 ms ✓ |
| Statushaken (Fußzelle + Listeneintrag, inkl. Neu-Layout) | 73 ms (80 ms) | < 100 ms (Herzschlag) ✓ |
| Chatwechsel (Kopf, Liste, 20 Gesprächszeilen) | 560 ms (480 ms) | – |
| Hilfe auf + zu (13 Zeilen malen, Gespräch darunter wiederherstellen) | 1,02 s (915 ms) | – |
| Fast-RAM | Screen 2 016 B; GUI-Statik ≈ 18 KiB + Arena 48 KiB (BSS) | 64 KiB (≈ 66) |

Die Blasenform selbst kostet weniger als das Wachsen des Chats: die Vergleichsschritte ohne Luft bzw. ohne Glättung liegen über dem Wert mit beidem, weil bis dahin 20 Nachrichten mehr im Chat stehen und das Layout je Nachricht linear rückwärts durch den Speicher läuft (`find_msg`); dieser Rücklauf ist der nächste Hebel, nicht das Malen. Was die Zahlen bestimmt: in diesem Bildschirmmodus kostet jede per CPU gemalte Zelle 0,29 ms und jeder Blitteraufruf 1,5–1,7 ms Grundkosten, ein Scroll der Gesprächsfläche 64 ms. Eine Gesprächszeile mit Blase (≈ 45 Zellen Text + 2 Füllungen) sind ≈ 16 ms, der volle Anstrich besteht aus rund 60 solcher Zeilen. Schneller ginge es nur mit weniger Zellen (schmalere Blasen, 3 statt 4 Bitplanes = mehr Bus für die CPU) oder einem Zeilenrenderer in Assembler (geschätzt 0,15 ms je Zelle, der Bus bleibt die Grenze).

### Offen

- Keine Maus; keine Auswahl/Kopie von Text.
- Emoji: 185 Codepunkte haben eine Glyphe (plus das Logo auf U+E000); Tiere, Essen, Fahrzeuge usw. zeigen den Platzhalter, bis jemand eine Zeile in `ui/emoji_map.txt` ergänzt (Gesichter aus dem Set, andere müssen gezeichnet werden). Tippen von Emoji gibt es nicht.
- Gruppen: der Absender steht als Text in der Nachricht („Thomas: …“), eine eigene Absenderzeile je Blase mit Farbe ist noch nicht vorgesehen.
- Beim Blättern im Verlauf verschiebt eine neu eintreffende Nachricht die Ansicht um ihre Zeilen (kein „neue Nachrichten“-Marker).
- Zeitzone fest über `gui_set_tz`; Sommerzeit müsste der Aufrufer wechseln, bereits gespeicherte `HH:MM` bleiben.
- Namen länger als 24 und Vorschauen länger als 14 Zeichen werden abgeschnitten, ohne Auslassungszeichen.
- Der Test liest Zellen über die Glyphentabelle zurück; fette Umlaute sind dabei mehrdeutig (ü/Ü), die Bilder sind richtig.
- Echte Hardware und eine deutsche Keymap mit echtem Tastendruck sind wie beim Bildschirmskelett noch nicht geprüft (die Demo wartet 60 s auf Tasten); der `ScrollRaster`-Pfad (OS-Textmodus) setzt voraus, dass die 1.3-Implementierung die freie Fläche mit dem BgPen füllt (in FS-UAE so), der schnelle Modus blittet direkt in die Screen-BitMap.
- Chatwechsel (0,55 s) und Hilfe (1,0 s) sind spürbar; ein Assembler-Zeilenrenderer wäre der nächste Hebel.
