# WhatsBench – Messprotokoll

Alle Werte aus FS-UAE 3.2.35 mit `accuracy = 1`, A500/OCS, 68000 @ 7,09 MHz PAL, Kickstart 1.3 rev 34.5, 512 KiB Chip + 1 MiB Fast. Code lief aus Fast-RAM (Loader-Default bei `MEMF_ANY`). Zeitbasis `DateStamp()` (1 Tick = 20 ms), Wiederholungen so gewählt, dass der Quantisierungsfehler < 1 % bleibt. Noch keine Messung auf echter Hardware.

## 2026-11-26 – Baseline: portable C-Referenz (`crypto/ref/x25519_ref.c`, vbcc 0.9h `-O=1023 -speed -cpu=68000`)

| Operation | Zeit/Op | Takte/Op (≈) | n |
|---|---:|---:|---:|
| X25519 (RFC 7748 5.2 #1) | 43,56 s | 309 M | 1 |
| X25519 (RFC 7748 6.1 shared) | 45,72 s | 324 M | 1 |
| `fe16_mul` (16×16 Limbs, Comba in C) | 16,16 ms | 114,6 k | 2000 |
| `fe16_sqr` (= mul) | 15,67 ms | 111,1 k | 2000 |
| `fe16_add` | 0,88 ms | 6,2 k | 20000 |
| `fe16_sub` | 1,31 ms | 9,3 k | 20000 |
| `fe16_mul121665` | 1,38 ms | 9,8 k | 20000 |

Korrektheit auf dem Ziel: RFC 7748 5.2 #1 und 6.1 bestanden (`RESULT: all vectors passed`).

### Einordnung

- Eine X25519-Operation besteht aus ca. 1300 Multiplikationen + 1270 Quadrierungen + 255 × (4 Add/Sub + 1 Mul121665). Mit den gemessenen Einzelwerten: 1300 × 16,2 + 1270 × 15,7 + 255 × 5,8 ≈ 42 s – deckt sich mit der Gesamtmessung; der Overhead liegt fast vollständig in `fe16_mul`.
- 256 MULU.W kosten auf dem 68000 mindestens 256 × 38…70 Takte ≈ 10–18 k Takte. Die C-Variante braucht 115 k Takte, also 6–11× zu viel: Schleifenverwaltung, Indexrechnung und die 64-Bit-Spaltensumme in C (Vergleich statt ADDX) dominieren.
- Realistisches Ziel für Hand-Assembler (`CPU000`): `fe16_mul` ≈ 20–25 k Takte (≈ 3 ms), `fe16_sqr` ≈ 60 % davon → X25519 ≈ 5–7 s. Noise XX braucht clientseitig 2–3 DH-Operationen → 10–20 s Handshake-Anteil. Ob das in WhatsApps Zeitlimits passt, ist offen (README, Risiken).

## 2026-11-26 – Schritt 1: `fe16_mul` in Assembler (`crypto/m68k/fe16_mul.s`, erzeugt von `tools/gen_fe16_mul.py`)

Comba, Radix 2^16, 256 × `move.w (a0)+ / mulu.w -(a1) / add.l / addx.w`, 48-Bit-Akkumulator in d0/d1, Reduktion `r_lo + 38·r_hi` mit `mulu.w #38`, zwei volle Faltungsdurchläufe. Argumente per vbcc `__reg` in a0/a1/a2. Gleiche Konfiguration wie Baseline.

| Operation | Zeit/Op | Takte/Op (≈) | n | Faktor zur Baseline |
|---|---:|---:|---:|---:|
| X25519 (beide Vektoren) | 12,28 s | 87 M | 1 | 3,5× |
| `fe16_mul` (asm) | 3,81 ms | 27,0 k | 5000 | 4,1× |
| `fe16_mul_c` (C, Vergleich) | 15,74 ms | 111,6 k | 2000 | – |
| `fe16_sqr` (= asm mul) | 3,66 ms | 26,0 k | 2000 | 4,3× |
| `fe16_add` (C) | 0,88 ms | 6,2 k | 20000 | – |
| `fe16_sub` (C) | 1,31 ms | 9,3 k | 20000 | – |
| `fe16_mul121665` (C) | 1,38 ms | 9,8 k | 20000 | – |

Korrektheit: asm == C limb-für-limb auf 1000 Inputs (Zufall, 0xFFFF-Limbs, Null/Eins), RFC 7748 5.2 #1 und 6.1 bestanden.

### Aufschlüsselung der 12,3 s

| Anteil | Rechnung | Zeit |
|---|---|---:|
| Mul + Sqr (asm) | ≈ 2570 × 3,7 ms | ≈ 9,5 s |
| Add/Sub/Mul121665 (C) | 255 × (4 × 0,88 + 4 × 1,31 + 1,38) ms | ≈ 2,6 s |
| Rest (cswap, Ladder-Overhead) | | ≈ 0,2 s |

Nächste Hebel in dieser Reihenfolge: dedizierte Quadrierung (136 statt 256 Produkte, ≈ −1,8 s), Add/Sub/Mul121665 in Assembler (≈ −2,2 s), Reduktion/Faltung in `fe16_mul` verschlanken (≈ −0,5 s). Prognose danach ≈ 7–8 s pro X25519.

## 2026-11-26 – Schritt 2: dedizierte Quadrierung `fe16_sqr` (asm, `crypto/m68k/fe16.s`)

120 Kreuzprodukte f[i]·f[j] (i<j) pro Spalte einmal gebildet, Summe verdoppelt (`add.l d0,d0 / addx.w d1,d1`), dann Übertrag der Vorspalte (in d4 geparkt, darf nicht mitverdoppelt werden) und Quadratterm f[k/2]² addiert: 136 statt 256 MULU.W. Reduktion/Faltung wie bei `fe16_mul`.

| Operation | Zeit/Op | Takte/Op (≈) | n | Faktor zur Baseline |
|---|---:|---:|---:|---:|
| X25519 (beide Vektoren) | 10,60 s | 75 M | 1 | 4,1× |
| `fe16_mul` (asm) | 3,72 ms | 26,4 k | 5000 | 4,3× |
| `fe16_sqr` (asm) | 2,39 ms | 17,0 k | 2000 | 6,6× |
| `fe16_add` / `fe16_sub` / `fe16_mul121665` (C) | 0,88 / 1,31 / 1,38 ms | | 20000 | – |

Korrektheit: `fe16_sqr` asm == C limb-für-limb auf 1000 Inputs, RFC 7748 bestanden. Ein erster Generator-Stand verdoppelte den Spaltenübertrag mit (968/1000 Fehler; genau die 32 Ein-Limb-Fälle mit Übertrag 0 bestanden) – vom Vergleichstest sofort gefangen.

Aufschlüsselung der 10,6 s: Mul ≈ 1300 × 3,72 = 4,8 s; Sqr ≈ 1270 × 2,39 = 3,0 s; Add/Sub/Mul121665 in C ≈ 2,6 s. Letztere sind jetzt ein Viertel der Laufzeit.

## 2026-11-26 – Schritt 3: `fe16_add`, `fe16_sub`, `fe16_mul121665` in Assembler

Add: ADDX-Kette über 16 Limbs. Sub: f + (2^256−76) per ADDX-Kette, dann − g per SUBX-Kette, Vielfache von 2^256 = c1 + 1 − b. Mul121665: 16 × `mulu.w #56129`, der 2^16-Anteil wandert als Limb in den Übertrag. Faltungen: wo 38·c ≤ 76 gilt, als billige X-Flag-Kette (`add.w` + 15 × `addx.w`), sonst ein Long-Durchlauf. Semantik identisch zu C.

| Operation | C | asm | Takte asm (≈) | Faktor |
|---|---:|---:|---:|---:|
| X25519 | – | **8,59 s** | 61 M | 5,1× zur Baseline |
| `fe16_add` | 0,88 ms | 0,203 ms | 1,44 k | 4,3× |
| `fe16_sub` | 1,31 ms | 0,258 ms | 1,83 k | 5,1× |
| `fe16_mul121665` | 1,38 ms | 0,432 ms | 3,06 k | 3,2× |
| `fe16_mul` | 15,74 ms | 3,72 ms | 26,4 k | 4,2× |
| `fe16_sqr` | – | 2,38 ms | 16,9 k | – |

Korrektheit: alle fünf Routinen limb-für-limb gleich der C-Version auf je 1000 Inputs (Zufall, 0xFFFF-Limbs, dünn besetzt), RFC 7748 5.2 #1 und 6.1 bestanden.

### Aufschlüsselung der 8,6 s

| Anteil | Rechnung | Zeit |
|---|---|---:|
| `fe16_mul` | 1300 × 3,72 ms | 4,84 s |
| `fe16_sqr` | 1270 × 2,38 ms | 3,02 s |
| Add/Sub/Mul121665 | 255 × (4 × 0,203 + 4 × 0,258 + 0,432) ms | 0,58 s |
| Ladder-Overhead, cswap, Aufrufe (C) | | ≈ 0,16 s |

### Wo die Untergrenze dieses Ansatzes liegt

Ein Produkt kostet `move.w (a0)+ / mulu.w -(a1) / add.l / addx.w` ≈ 8 + (38 + 2·Einsen + 6) + 8 + 4 ≈ 80 Takte bei zufälligen Operanden; 256 Produkte ≈ 21 k der 26,4 k Takte von `fe16_mul`. Der Rest (Spaltenwechsel ≈ 1,2 k, Reduktion ≈ 1,1 k, zwei Faltungen ≈ 1,2 k, Prolog) ist mit ≈ 0,4 k Ersparnis (X-Flag-Faltungen) fast ausgereizt. Karatsuba (eine Ebene, 192 Produkte) spart netto ≈ 3 k Takte pro Multiplikation (≈ −0,5 s), bei der Quadrierung praktisch nichts. Realistische Untergrenze dieser Architektur: **≈ 7,5 s pro X25519** auf 7,09 MHz. Weitere Faktoren gibt es nur noch über weniger Feldoperationen, nicht über schnellere.

Konsequenz für den Verbindungsaufbau: Schlüsselpaare (Basispunkt-Multiplikationen) lassen sich offline im Leerlauf vorberechnen. Online bleiben die DH-Operationen des Noise-Handshakes (XX: 2–3, IK bei Wiederverbindung: 2) → 17–26 s bei 8,6 s/Op. Ob WhatsApp das toleriert, entscheidet die Protokollrecherche (Phase 1), nicht weitere Mikrooptimierung.

## 2026-11-26 – Schritt 4: Karatsuba (eine Ebene) für `fe16_mul`

`_fe16_mul_kara`: f = f0 + 2^128·f1, g analog (je 8 Limbs). z0 = f0·g0, z2 = f1·g1, m = (f0+f1)(g0+g1) mit den beiden 9. Limbs als maskierte Korrekturen (konstante Laufzeit), z1 = m − z0 − z2 (17 Limbs), r[8..] += z1. 192 statt 256 MULU.W, dafür ≈ 110 zusätzliche Wort-Add/Sub mit Carry und ein 132-Byte-Stackrahmen. Beide Varianten bleiben im Generator; `_fe16_mul` ist ein `equ`-Alias auf die gewählte.

| Operation | Comba | Karatsuba | Differenz |
|---|---:|---:|---:|
| `fe16_mul` | 3,728 ms (26,4 k Takte) | **3,472 ms (24,6 k Takte)** | −6,9 % (−1,8 k Takte; Prognose −2,4 k) |
| X25519 | 8,60 s | **8,28 s** | −0,32 s |

Korrektheit: beide Varianten limb-für-limb gleich der C-Version auf 1000 Inputs, RFC 7748 bestanden. Karatsuba ist jetzt Standard. Zweite Ebene (4-Limb-Blöcke) lohnt nicht: 144 Produkte sparen weitere 48 × 80 ≈ 3,8 k, der Verwaltungsaufwand verdoppelt sich aber auf ≈ 5 k.

Aufschlüsselung der 8,28 s: Mul 1300 × 3,47 = 4,51 s; Sqr 1270 × 2,38 = 3,02 s; Add/Sub/Mul121665 0,58 s; Ladder in C ≈ 0,16 s.

## 2026-11-26 – Schritt 5: SHA-512, Ed25519- und XEdDSA-Verifikation (Baseline, C auf asm-Feldarithmetik)

Neu: `crypto/ref/sha512.c` (32-Bit-Wortpaare, kein 64-Bit-Runtime), `crypto/ref/ed25519.c` (erweiterte Edwards-Koordinaten, ref10-Formeln: Addition 9M, Verdopplung 4M+4S; Dekodierung mit `pow22523`; `sc_reduce` als TweetNaCl-`modL` in int32; Shamir-Doppel-Skalarmultiplikation ohne Fenster; XEdDSA-Konvertierung wie libsignal). Alles variable Laufzeit, da nur öffentliche Daten. Host: RFC 8032 (4 Vektoren + Negativtests), 64 Go-`crypto/ed25519`-Vektoren (48 gültig/16 manipuliert), 64 libsignal-`CalculateSignature`-Vektoren (48/16), 32 SHA-512-Vektoren – alle bestanden.

| Operation | Zeit/Op | Takte (≈) | Anmerkung |
|---|---:|---:|---|
| `ed25519_verify` (RFC 8032 TEST 3) | **14,80 s** | 105 M | 256 Verdopplungen ≈ 6,0 s, ≈ 192 Additionen ≈ 6,0 s, Dekodierung + 1 Inversion ≈ 1,3 s |
| `xeddsa_verify` (libsignal-Vektor) | **15,70 s** | 111 M | + Montgomery→Edwards-Inversion ≈ 0,65 s, Punkt A liegt anders |
| `sha512` (1 Block, C) | 67,4 ms | 478 k | vbcc-C mit 32-Bit-Paaren; 2–3 Blöcke pro Verifikation |
| X25519 (Kontrolle) | 8,26 / 8,28 s | | unverändert |

Korrektheit auf dem Ziel: SHA-512("abc"), RFC 8032 TEST 3, libsignal-Vektor, manipulierte Signatur abgelehnt.

Noise-Handshake online heute: 3 × 8,3 + 2 × 15,7 ≈ **56 s** (mit gepinntem Zwischenzertifikat ≈ 41 s).

Nebenbefund: `fe16_sub` war bei `h == g` nicht alias-sicher (C und asm schrieben h vor dem Subtrahieren). Reihenfolge getauscht (erst f − g, dann + 2^256 − 76), Ergebnisbits unverändert; alle fe16-Operationen sind jetzt für jede Alias-Kombination sicher. X25519 war nicht betroffen (kein `h == g` im Ladder-Code).

### Nächste Hebel für die Verifikation (Erwartung)

| Maßnahme | Ersparnis |
|---|---:|
| Verdopplung 3M+4S statt 4M+4S | 256 × 3,5 ms ≈ 0,9 s |
| Festbasis-Tabelle für B (4-Bit-Fenster, 512 Niels-Punkte ≈ 48 KiB, gemischte Addition 7M) statt Shamir-Anteil | ≈ 2,5 s |
| wNAF (w = 5) für A: 52 statt ≈ 128 Additionen | ≈ 2,3 s |
| Ziel | ≈ 9–10 s pro Verifikation |

## 2026-11-26 – Schritt 6: Verifikation mit Fenstern und Festbasis-Tabelle

`ge_double_scalarmult` nach ref10-Struktur: Verdopplung als p1p1 (4S + 3M, T nur berechnet, wenn eine Addition folgt), A über 8 gecachte ungerade Vielfache (Sliding Window w = 5, 8M je Addition), B über die hostseitig erzeugte Tabelle `crypto/ref/ed25519_btable.h` (B, 3B, …, 63B als affine Niels-Tripel, w = 7, 3 KiB, gemischte Addition 7M). Tabelle unabhängig mit reiner Python-Kurvenarithmetik geprüft.

| Operation | vorher | jetzt |
|---|---:|---:|
| `ed25519_verify` | 14,80 s | **9,34 s** |
| `xeddsa_verify` | 15,70 s | **9,98 s** |

Aufschlüsselung (XEdDSA): ≈ 253 Verdopplungen à 3M+4S ≈ 20 ms → 5,0 s; ≈ 43 A-Additionen à 8M ≈ 28 ms → 1,2 s; ≈ 32 B-Additionen à 7M ≈ 24 ms → 0,8 s; T-Vervollständigungen ≈ 0,3 s; Tabelle für A (1 Verdopplung + 7 Additionen) ≈ 0,25 s; drei Exponentiationen (Montgomery→Edwards-Inversion, Wurzel beim Dekodieren, Inversion beim Kodieren) ≈ 1,9 s; SHA-512 ≈ 0,2 s.

Noise-Handshake online damit: 3 × 8,3 + 2 × 10,0 ≈ **45 s** (mit gepinntem Zwischenzertifikat ≈ 35 s).

Fund dabei: Der KS-1.3-CLI-Stack (4000 Bytes) reichte für `xeddsa_verify` nicht mehr; `startup.s` schaltet jetzt auf einen eigenen 64-KiB-Stack (siehe `docs/TOOLCHAIN.md`).

Verbleibende Hebel bei der Verifikation: Verdopplungen dominieren (50 %) und lassen sich bei variabler Basis nicht reduzieren; die drei Exponentiationen (19 %) ließen sich auf zwei drücken, wenn `ge_tobytes` entfällt und stattdessen R dekodiert und projektiv verglichen wird – gleiche Kosten, kein Gewinn. Realistische Untergrenze ≈ 9 s, solange `fe16_mul` 3,5 ms braucht.

## 2026-11-26 – Schritt 7: Faltungen in mul/sqr als X-Flag-Ketten; symmetrische Primitive in C (Baseline)

Beide Faltungsdurchläufe nach der Reduktion in `fe16_mul`/`fe16_sqr` laufen jetzt als `add.w` + 15 × `addx.w` (38·c < 1482 passt ins Wort). Bitidentisch (Vergleichstest), −2 % je Multiplikation.

| Operation | vorher | jetzt |
|---|---:|---:|
| `fe16_mul` (Karatsuba) | 3,47 ms | **3,40 ms** |
| X25519 | 8,28 s | **8,08 s** |
| `ed25519_verify` | 9,34 s | **9,10 s** |
| `xeddsa_verify` | 9,98 s | **9,72 s** |

Symmetrische Primitive, portable C mit vbcc (`crypto/ref/sha256.c`, `crypto/ref/aes.c`), Korrektheit auf dem Ziel bestätigt (SHA-256("abc"), GCM-Testfall 2):

| Primitive (C) | Durchsatz | Einordnung |
|---|---:|---|
| SHA-256 | 3,5 KB/s (≈ 18 ms/Block, 130 k Takte) | unbrauchbar; Assembler erwartet ≈ 30 k Takte/Block |
| HMAC-SHA256 | 2,95 KB/s | folgt SHA-256 |
| AES-256 Blockverschlüsselung | 15,3 ms/Block (≈ 108 k Takte) | byteweise S-Box/xtime in vbcc-C ist 20–30× zu langsam; Ziel mit T-Tabellen ≈ 4–5 k Takte |
| AES-256-GCM | 250 B/s | GHASH bitweise (128 Schiebeschritte je Block) dominiert; 4-Bit-Tabelle nötig |
| AES-256-CBC Entschlüsselung | 100 B/s | InvMixColumns mit `gmul`-Schleifen; nur Referenz |

Noise-Frames sind klein (wenige hundert Bytes), Medien später groß: AES-GCM und SHA-256 sind damit nach der Kurvenarithmetik die nächsten Assembler-Kandidaten – und die ersten Kandidaten für das Blitter-Experiment (AES-Bitslicing, GHASH-XOR), weil hier der CPU-Baseline-Vergleich jetzt vorliegt.

## 2026-11-26 – Schritt 8: Festbasis-Comb, SHA-256- und AES/GHASH-Assembler

Alle Werte A500/FS-UAE (accuracy=1), DateStamp-Ticks, alle Vektorprüfungen bestanden (`make vamos` und FS-UAE).

| Operation | vorher (C) | jetzt | Faktor |
|---|---:|---:|---:|
| X25519-Schlüsselerzeugung (`x25519_base_comb`, 64×8 Comb-Tabelle 254 KB, constant-time) | 8,08 s (Leiter) | **3,06 s** | 2,6 |
| SHA-256 (`_sha256_block` asm, 1 KiB-Durchsatz) | 3,85 KB/s | **9,9 KB/s** | 2,6 |
| HMAC-SHA256 | 2,95 KB/s | 8,35 KB/s | 2,8 |
| AES-256 Blockverschlüsselung (T-Tabellen, 4 KiB) | 15,6 ms | **2,04 ms** (≈ 14,5 k Takte) | 7,7 |
| AES-256 Blockentschlüsselung (äquivalente inverse Chiffre) | ≈ 150 ms | **2,28 ms** | 66 |
| GHASH-Block (Shoup, 8-Bit-Tabellen, 2 Byte je Schritt) | ≈ 50 ms | **0,56 ms** (≈ 4 k Takte) | 90 |
| AES-256-GCM (1 KiB) | 250 B/s | **5,45 KB/s** | 22 |
| AES-256-CBC Entschlüsselung (1 KiB) | 100 B/s | **6,7 KB/s** | 67 |
| GCM-Schlüsselaufbau (Key-Schedule + 10 KiB GHASH-Tabellen) | – | 100 ms | einmalig je Sitzungsschlüssel |

Einordnung:
* Comb-Keygen 3,06 s statt der erwarteten ≈ 2,3 s: 64 Fenster × (8 Tabelleneinträge laden + maskiert auswählen + 7M-Addition); die Auswahl in C (3 × 8 × fe16_cmov + frombytes) kostet ≈ 0,8 s. Kandidat für Assembler, wenn Schlüsselerzeugung im Vordergrund läuft; die 812 Prekeys beim Pairing brauchen so ≈ 41 min im Hintergrund.
* SHA-256 asm: 6,1 ms je Block ≈ 43 k Takte, erwartet waren ≈ 30 k. Rotationen kosten auf dem 68000 2 Takte je Bit; der Nachrichtenfahrplan allein (48 × σ0/σ1) liegt bei ≈ 12 k Takten. Tuning zurückgestellt (HMAC/HKDF im Handshake sind klein; Medien-Hashing ist später relevant).
* AES: 16 Tabellenzugriffe je Runde à ≈ 50 Takte (clr, move.b aus dem Zustand, 2 × add.w, move.l (An,Dn.w), eor.l) ≈ 900 Takte/Runde, wie gerechnet. Ein-/Ausgabe byteweise (Nutzpuffer dürfen ungerade liegen – vamos verschleiert Address-Errors, echte Hardware nicht).
* GHASH: 8 Schritte × (16-Bit-Shift 32 Takte + 2 Reduktions-Lookups + 2 × 16-Byte-Tabellen-XOR) ≈ 4 k Takte. Die Blockoperation wird damit vom AES-Anteil dominiert (14,5 k).
* Noise-Transport: ein typischer Frame (≤ 1 KiB) kostet jetzt ≈ 0,2 s; Medien (MB) bleiben mit ≈ 5 KB/s ein Problem → Kandidat für Blitter-Bitslicing (siehe nächster Schritt) oder Akzeptanz (1 MB ≈ 3 min).

Fehler auf dem Weg (dokumentiert in docs/TOOLCHAIN.md): vbcc-Fehlkompilierung von `int8_t`-Byte-Casts in `comb_select` (nur auf dem Ziel sichtbar, Host korrekt); S-Box-Generator mit Shifts statt Rotationen; GHASH-16-Bit-Shift mit vertauschter `move.w`/`swap`-Reihenfolge. Alle drei durch die asm-gegen-C-Vergleiche im Harness gefunden, zwei davon in Sekunden mit `make vamos`.

## 2026-11-26 – Schritt 9: Blitter vs CPU (Custom-Chip-Hypothese)

Details und Bewertung in docs/CUSTOM-CHIPS.md. Kurz: 3-Quellen-XOR über 2 KiB CPU 6,70 ms, Blitter 2,06 ms (1,40 ms ohne Bitplane-DMA); Fixkosten ≈ 900 Takte je Blit; CPU in Fast RAM verliert bei laufendem Blitter 3,5 %, mit BLITHOG wird sie blockiert. Bit-sliced AES auf dem Blitter rechnet sich zu 1,5–2,2 KB/s gegen 5,45 KB/s auf der CPU → nicht umgesetzt. Blitter bleibt für WebSocket-Maskierung, Keystream-XOR und die Anzeige vorgesehen.

## 2026-11-27 – Schritt 10: Bit-sliced AES auf dem Blitter, Copper-gesteuert

Details in docs/CUSTOM-CHIPS.md Abschnitte 2 und 2b. A500/FS-UAE, 16 KiB AES-256 je Batch (1024 Blöcke), bitgenau gegen die CPU-Referenz.

| Variante | Zeit je 16 KiB | Durchsatz | CPU dabei |
|---|---:|---:|---:|
| CPU T-Tabellen (asm), Referenz | 2,32 s | 7,06 KB/s | 100 % belegt |
| Blitter, CPU-Executor in C (900 Takte je Blit) | 3,76 s | 4,36 KB/s | 100 % belegt |
| Blitter, CPU-Executor in asm (250 Takte je Blit) | 3,70 s | 4,43 KB/s | 100 % belegt |
| Blitter, Copper-Kette (0 CPU je Blit), Bitplane-DMA aus | **2,28 s** | **7,2 KB/s** | **90 % frei** |
| Blitter + CPU gleichzeitig (Copper-Kette + T-Tabellen) | 2,28 s für 31,5 KiB | **14,2 KB/s** | – |
| CTR-Batch: Zählerlanes von der CPU (C, 180 ms), Kette ab SBOX, XOR-Blit (20 ms) | 2,44 s | 6,7 KB/s (13,1 mit CPU) | 86 % frei |

Hypothese bestätigt und übertroffen: Die erste Rechnung (Abschnitt 2a in CUSTOM-CHIPS.md) sagte 1,5–2,2 KB/s für den Blitter voraus und riet ab; mit Blitter-seitiger Transposition, 113-Gatter-S-Box und Copper-Steuerung liefert der Blitter so viel wie die CPU, und beide zusammen das Doppelte. Preis: ≈ 100 KiB Chip-RAM (Arena) + 50 KiB Copper-Listen, Display-DMA aus während des Batches, zwei AES-Implementierungen.

Fehler auf dem Weg (docs/TOOLCHAIN.md, Abschnitt Stolperfallen): Konsolenausgabe im Blitter-Besitz (Deadlock), COPER als Fertig-Flag (Systemliste setzt es), VBL-Server schreibt COP1LC, zweimal falsch gezählte Copper-Blockgröße, Diagnose-Blits zerstörten die Schlüssel-Lanes, Rücktransposition mit der TIN- statt TOUT-Liste. 25 FS-UAE-Läufe à 2–5 Minuten.

## 2026-11-27 – Schritt 11: RSA-2048, X.509-Kette, TLS-1.2-Handshake (Montgomery in Assembler)

A500/FS-UAE, DateStamp-Ticks, alle Vektoren gegen Go (`tools/genvectors/rsa.go`, `tools/tlsserver`) bestanden.

| Operation | vorher | jetzt |
|---|---:|---:|
| `rsa_mont_mul` 2048 Bit (Comba, 16-Bit-Limbs, 48-Bit-Akkumulator) | 1,86 s (C) | **0,448 s** |
| `rsa_mont_sqr` 2048 Bit (Paarsymmetrie) | – | **0,340 s** |
| `rsa_pub_set` (n0inv, R² mod n: Verdoppeln + 5 Quadrierungen statt 2048 Verdoppelungen) | 6,94 s | **1,94 s** |
| RSA-2048 öffentliche Operation x^65537 (16 sqr + 1 mul + Konvertierungen) | 9,38 s | **7,68 s** |
| X.509-Kette web.whatsapp.com (Parsen + 2 RSA-2048-Verifikationen) | 32,7 s | **19,5 s** |
| TLS-1.2-Client-Handshake (1 Zertifikatsprüfung + RSA-Verschlüsselung + PRF + GCM-Schlüssel) | 34,3 s | **21,1 s** |
| Noise-XX-Client-Handshake (3 X25519 + HKDF + 6 GCM-Schlüsselaufbauten) | – | 25,3 s |

Einordnung: Verbindungsaufbau (TLS 21 s + Noise 25 s + Pairing-Signaturen) liegt jetzt bei ≈ 50 s. Größter Einzelposten bleibt X25519 (8,1 s je Operation, 3 im Noise-Handshake). Für RSA bliebe Karatsuba über den 128 Limbs (≈ −25 %) und das Entrollen der Comba-Innenschleife; beides zurückgestellt, weil der Zertifikatsweg nur einmal je Verbindung läuft und das Serverzertifikat zwischengespeichert werden kann (Fingerabdruck-Vergleich statt erneuter Verifikation: 19,5 s → Millisekunden bei unverändertem Zertifikat).

## 2026-11-27 – Schritt 12: AES-GCM-Bibliothek mit Keystream auf dem Blitter (`crypto/blit/blitgcm.c`)

Details in docs/CUSTOM-CHIPS.md Abschnitt 2c. A500/FS-UAE, AES-256-GCM, Puffer in Fast RAM, bitgenau gegen `aes_gcm_encrypt/decrypt` (Host: 168 Fälle inkl. Längen 0/15/16/16383/16384/16385/40000, mit/ohne AAD, in place, AES-128; FS-UAE: 40000 B + AAD, 64 KiB in drei Varianten, 192 KiB in place; Tag-Manipulation abgewiesen). Drei Läufe, alle PASS.

| Variante | Zeit | Durchsatz |
|---|---:|---:|
| CPU `aes_gcm_encrypt` (T-Tabellen + GHASH asm), Referenz | 192 KiB: 35,4 s | 5,56 KB/s |
| 64 KiB: Blitter-Kette + GHASH auf der CPU, keine CPU-Blöcke | 9,36 s | 7,0 KB/s |
| 64 KiB: Kette + GHASH + CPU-Eigenblöcke (dynamische Aufteilung) | 7,08 s | 9,3 KB/s |
| 64 KiB dito, Puffer im Chip-RAM (Chiffretext per XOR-Blit) | 7,06 s | 9,3 KB/s |
| **192 KiB verschlüsseln, in place (8 Ketten + 3807 CPU-Blöcke)** | **19,1 s** | **10,3 KB/s** |
| **192 KiB entschlüsseln, in place** | **18,8 s** | **10,4 KB/s** |
| Zählerlanes je Batch: C 120–140 ms → Assembler | | **20 ms** |
| CTR-Block auf der CPU: vbcc-Schleifen 2,8 ms → `bg_ctr_blocks` asm | | **2,12 ms** (AES-Block allein 2,04) |
| Copper-Kette je 16 KiB: 29 → 14 CPU-Neustarts (SBOX springt per COPJMP1 nach MIX) | 2,24 → **2,10 s** | |

Hypothese war 9–10 KB/s (Abschnitt 2b): bestätigt und im Dauerbetrieb leicht übertroffen. Die Kette (2,1 s je 16 KiB) ist die Untergrenze, die CPU ist darunter voll ausgelastet (GHASH ≈ 1460 Blöcke + ≈ 435 eigene AES-Blöcke je Kette, keine Leerläufe). Unter laufender Kette läuft CPU-Code aus Fast RAM ≈ 20 % langsamer als im Leerlauf (AES 2,04 → 2,42 ms, GHASH 0,58 → 0,72 ms) – in FS-UAE gemessen, auf Hardware offen. Kurze Nachrichten verlieren am Datenende (64 KiB: 9,3 KB/s; beim Verschlüsseln bleibt der GHASH des letzten Batches seriell). Preis: 173 KiB Chip-RAM (Arena + Copper-Listen), Anzeige während eines Aufrufs aus.

Fehler auf dem Weg: Tabellen-Shift der Zählerbits 6..31 um n statt n−6 (Host-Test mit simulierter Kettenlatenz `ctx.soft_polls`, sichtbar ab Block 62, vor dem ersten FS-UAE-Lauf gefunden); CTR-Block in C kostete 0,7 ms Overhead je Block (vbcc-Byte-Schleifen, Stack-Frames) – erst der Harness-Vergleich AES-Block gegen CTR-Block zeigte es, danach Assembler.

## 2026-11-27 – Schritt 13: S-Box-Gatter in 3-Eingangs-Blits gefaltet

Details in docs/CUSTOM-CHIPS.md Abschnitt 2d. 31 Fanout-1-Gatter des 113-Gatter-Netzes in ihre Verbraucher gefaltet (Minterm mit drei Quellen, 4 statt 2 × 3 Buszyklen je Wort): 226 → 164 Blits je S-Box-Runde, Zyklen −18 %. Host-Tests (blitaes, blitgcm) und FS-UAE Lauf 4 bitgenau.

| Variante | vorher | jetzt |
|---|---:|---:|
| Copper-Kette je 16 KiB AES-256 | 2,10 s | **1,83 s** |
| 64 KiB GCM, Blitter + GHASH (CPU nur GHASH) | 7,0 KB/s | 8,0 KB/s |
| 64 KiB GCM, Blitter + GHASH + CPU-Eigenblöcke | 9,3 KB/s | 10,2 KB/s |
| 192 KiB GCM verschlüsseln, in place | 10,3 KB/s | **11,0 KB/s** |
| 192 KiB GCM entschlüsseln, in place | 10,4 KB/s | **11,4 KB/s** |
| CPU `aes_gcm_encrypt` (Referenz) | 5,56 KB/s | 5,55 KB/s |

Einordnung: AES-256-GCM auf dem Medienpfad liegt jetzt beim Doppelten der CPU (1 MB ≈ 90 s statt 3 min). Für den Verbindungsaufbau ist das ohne Belang – der wird von X25519 (8,1 s) und XEdDSA-Verifikation (9,7 s) bestimmt, nicht von AES.

## 2026-11-27 – Schritt 14: TLS-1.3-Handshake auf dem 68000 (`crypto/ref/tls13.c`)

A500/FS-UAE, DateStamp-Ticks, Wiederabspielen der aufgezeichneten Go-Loopback-Session (`bench/tls13_vector.h`, ein selbstsigniertes RSA-2048-Zertifikat, deterministischer DRBG-Seed); Host-Vektoren und Live-Lauf siehe docs/PROTOCOL.md Abschnitt 7.

| Operation | Zeit |
|---|---:|
| X25519-Schlüsselpaar für `key_share` (Comb, vor der Verbindung berechenbar) | 3,16 s |
| **TLS-1.3-Client-Handshake online** (X25519-Shared-Secret + 1 Zertifikatsprüfung + `rsa_pub_set` Blattschlüssel + RSA-PSS-CertificateVerify + HKDF + 4 GCM-Schlüsselaufbauten) | **29,4 s** |
| davon X25519 (`x25519_ref`) | ≈ 8,1 s |
| davon RSA: 2 × `rsa_pub_set` (je 1,9 s) + 2 × öffentliche Operation (je 7,7 s) | ≈ 19,3 s |
| davon HKDF-SHA256, AES-GCM-Schlüsselaufbau, Record-Layer, Transkript | ≈ 2 s |
| TLS-1.2-Handshake (Vergleich, Schritt 11) | 21,1 s |
| X.509-Kette web.whatsapp.com (2 RSA-2048-Prüfungen), nach Korrektur der Kettenprüfung | 19,5 s (zwischenzeitlich 29,5 s, s. u.) |

Hochrechnung auf die Live-Kette (`*.whatsapp.net` ← DigiCert G2 TLS RSA CA1 ← gepinnter G2-Schlüssel): X25519 8,1 s + Kette 19,5 s + Blattschlüssel 1,9 s + RSA-PSS 7,7 s ≈ **37 s** ohne Cache; mit gepinntem Zwischenzertifikat (eine Prüfung weniger) ≈ 27 s; mit Zertifikatscache (Fingerabdruck statt Kettenprüfung) ≈ 18 s. Das Zeitlimit von 60 s ab Verbindungsbeginn gilt auch für den TLS-1.3-Flight (PROTOCOL.md Abschnitt 8, nachgemessen mit `TLS_HOLD`: 60,0 s → `close_notify`, 50 s angenommen); der Pong-Herzschlag greift erst nach dem WebSocket-Upgrade, innerhalb des TLS-Handshakes hilft nur Rechenzeit sparen – 37 s passen, ohne Zertifikatscache bleiben 23 s Reserve.

Nebenbefund und Korrektur: `x509_verify_chain` prüfte seit der Vertrauensanker-Änderung jedes Zertifikat zuerst unter dem gepinnten Wurzelschlüssel – für das Blatt eine vergeblich verbrauchte RSA-Operation (Kette 19,5 s → 29,5 s im ersten Lauf dieses Schritts). Jetzt eine Prüfung je Zertifikat (Aussteller als Nächstes in der Kette → dessen Schlüssel; letztes Zertifikat → gepinnter Schlüssel). Außerdem war `bench/tls_vector.h` nach der Neuaufzeichnung der TLS-1.2-Session (Extended Master Secret) veraltet, das Wiederabspielen scheiterte auf dem Ziel mit `finished mismatch`; der Header wird jetzt per Make-Regel aus `tests/vectors/tls_session.bin` erzeugt (`tools/gen_tls_vector.py`). Beide TLS-Replays erreichen CONNECTED (vamos und FS-UAE, Lauf 3: `RESULT: all vectors passed`).

Einordnung: Der A500-Verbindungsaufbau liegt mit TLS 1.3 bei ≈ 37 s TLS + 25 s Noise + Pairing-Signaturen, also ≈ 60–65 s ohne Caches. Die großen Hebel bleiben unverändert: Zertifikatscache (−19,5 s), gepinntes Zwischenzertifikat, Karatsuba/Entrollen in `rsa_mont_mul` (−25 % auf alle vier RSA-Schritte), und ein in Ruhe vorberechnetes X25519-Schlüsselpaar (bereits so gebaut: `tls13_client_start_kp`).

## 2026-11-27 – Schritt 15: Zertifikatscache im TLS-1.3-Handshake

A500/FS-UAE, dieselbe aufgezeichnete Session wie in Schritt 14, zweimal abgespielt: einmal mit leerem Cache (volle Kettenprüfung), einmal mit dem Fingerabdruck des Blatts im Cache (`x509_cache`, PROTOCOL.md Abschnitt 7). Alle Vektoren bestanden.

| Operation | Zeit |
|---|---:|
| TLS-1.3-Handshake online, Kette geprüft (Schritt 14) | 29,4 s |
| TLS-1.3-Handshake online, Zertifikat im Cache (X25519 + `rsa_pub_set` Blatt + RSA-PSS-CertificateVerify + HKDF + GCM) | 19,8 s |
| Ersparnis = eine Zertifikatsprüfung (`rsa_pub_set` 1,9 s + öffentliche Operation 7,7 s) | −9,6 s |
| **dito, zusätzlich der vorbereitete Blattschlüssel (`rsa_pub`, R² mod n) im Cache**, auf Treffer mit `rsa_pub_check` geprüft (ein Montgomery-Produkt statt `rsa_pub_set`) | **18,3 s** |
| Ersparnis `rsa_pub_set` 1,9 s − `rsa_pub_check` 0,45 s | −1,5 s |

Hochrechnung Live-Kette (2 Prüfungen und der Blattschlüssel gespart): 37 s → **≈ 16,5 s** (X25519 8,1 s + Schlüsselprüfung 0,45 s + RSA-PSS 7,7 s + ≈ 0,3 s Rest); mit dem 60-s-Fenster (Abschnitt 8) bleiben 43 s Reserve. Übrig als RSA-Posten nur noch die eine PSS-Prüfung (7,7 s, Karatsuba/Entrollen ≈ −25 %). Der Verbindungsaufbau mit warmem Cache liegt damit bei ≈ 16,5 s TLS + 25 s Noise. Der Cache ist ≈ 1,1 KiB (Fingerabdruck 32 Byte + `rsa_pub`); ein beschädigter Eintrag (`rsa_pub_check` schlägt fehl) zählt als Fehltreffer und wird nach der vollen Prüfung überschrieben – Hosttest mit verfälschtem R², kein Aussperren.

## 2026-11-27 – Schritt 16: Zwischenzertifikat mitgepinnt (`x509_verify_chain_pins`)

A500/FS-UAE, die echte zweistufige Kette von web.whatsapp.com (`tests/certs/`), einmal gegen den G2-Wurzelschlüssel allein, einmal gegen die Pin-Menge {CA1-Zwischenzertifikat, G2-Wurzel} (PROTOCOL.md Abschnitt 7). Alle Vektoren bestanden.

| Operation | Zeit |
|---|---:|
| Kette Blatt → CA1 → gepinnte G2-Wurzel (2 RSA-2048-Prüfungen) | 19,5 s |
| **Kette gegen Pin-Menge {CA1, G2}: vollständig am Zwischenzertifikat (1 Prüfung)** | **9,8 s** |

Hochrechnung TLS-1.3-Handshake auf der Live-Kette, kalt (kein Zertifikatscache): 37 s → **≈ 27,5 s** (X25519 8,1 s + Kette 9,8 s + Blattschlüssel 1,9 s + RSA-PSS 7,7 s); mit warmem Cache bleibt es bei ≈ 16,5 s (Schritt 15), der Pin greift nur beim ersten Kontakt und nach einer Blattrotation. Fällt DigiCert auf ein anderes Zwischenzertifikat zurück, läuft die Prüfung über die Wurzel (19,5 s) weiter, ohne Codeänderung.

Stand der TLS-Zeiten damit: kalt 27,5 s, warm 16,5 s, Fenster des Servers 60 s. Verbindungsaufbau gesamt (TLS + Noise mit ≈ 35–45 s) ≈ 50–70 s; größter Posten bleibt X25519 (8,1 s je Operation, 1 in TLS, 3 in Noise).

## 2026-11-27 – Schritt 17: Netzwerk live – TLS 1.3, WebSocket und Noise gegen web.whatsapp.com aus dem emulierten A500

Erster vollständiger Verbindungsaufbau vom Amiga-Binary aus (`make run-probe GAP=0`, docs/NETWORK.md): A500/FS-UAE wie oben, dazu die emulierte A2065 auf slirp (`network_card = a2065`), TheWire13 1.9.1 als Stack über `a2065fix.device` und unsere `utility.library` 37 für Kickstart 1.3, Programm `build/amiga/wa_probe` (407 KiB, vor dem Stack gestartet). Zeitbasis `DateStamp()` ab Programmstart; Zufall aus `SYS:seed.bin`, Uhrzeit aus `SYS:now.txt` (die Amiga-Uhr stand auf 1978).

| Phase | Dauer | Zeitpunkt |
|---|---:|---:|
| Warten, bis `bsdsocket.library` öffnet und `socket()` antwortet (Stack startet parallel) | 3,2 s | 3,26 s |
| DNS `web.whatsapp.com` → 57.144.245.32 (Resolver des Stacks, slirp-DNS 10.0.2.3) | 0,90 s | 4,18 s |
| TCP-Verbindung Port 443 (SYN → SYN/ACK über slirp-NAT) | 0,82 s | 5,02 s |
| X25519-Schlüsselpaar (Festbasis-Comb) | 3,42 s | 8,44 s |
| TLS-1.3-Handshake: ClientHello → Server-Flight → Kette am Pin CA1 (1 RSA) → RSA-PSS → Finished | 31,8 s | 40,28 s |
| WebSocket-Upgrade `/ws/chat` | 0,50 s | 40,78 s |
| Noise-ClientHello (statisches + ephemeres Schlüsselpaar, 2 Comb-Multiplikationen) | 6,8 s | 47,60 s |
| ServerHello (Netz, 350 Bytes) | 1,4 s | 48,98 s |
| `noise_client_finish` (3 DH, HKDF, AES-GCM) + XEdDSA-Prüfung des Zwischenzertifikats | 40,4 s | 89,40 s |
| XEdDSA-Prüfung des Blattzertifikats, Schlüsselvergleich | 11,1 s | 100,52 s |
| ClientFinish gesendet – **51,8 s nach ServerHello, 12 Pongs vom Herzschlag** | 0,3 s | 100,80 s |
| erster verschlüsselter Server-Frame (695 → 679 Bytes, Pair-Device-IQ) empfangen und entschlüsselt | 4,7 s | 105,48 s |

`RESULT: handshake ACCEPTED by web.whatsapp.com with our TLS 1.3/WS/Noise stack, 0.00 s hold, 12 pongs` – auf dem 68000 mit 7,09 MHz, Kickstart 1.3, über einen echten TCP/IP-Stack und einen SANA-II-Treiber.

### Einordnung

- **TLS 1.3: 31,8 s** gegen 27,5 s Hochrechnung (Schritt 16, kalt). Die Differenz sind Netz und Transport: zwei Umläufe über slirp (je ≈ 0,8–1,4 s), der Server-Flight kommt in 1460-Byte-Segmenten und wird Record für Record entschlüsselt, dazu WaitSelect/recv im Stack. Der Rechenanteil ist wie gemessen. Vom TCP-Connect bis zum eigenen Finished vergehen 35,3 s – innerhalb des 60-s-Fensters des Servers (PROTOCOL.md Abschnitt 8), aber ohne viel Luft für langsamere Netze; der Zertifikatscache (−11 s, Schritt 15) ist deshalb nicht optional.
- **Noise: 51,8 s** zwischen ServerHello und ClientFinish gegen die frühere Schätzung 35–45 s. Aufschlüsselung: 3 × X25519 (≈ 24 s) + 2 × XEdDSA (≈ 22 s) + HKDF/AES; die Schätzung hatte die zweite XEdDSA-Prüfung nicht enthalten. Die 12 Pongs (alle 4 s aus `CRYPTO_YIELD()`) haben die 10-s-Leerlaufgrenze überbrückt; der Server nahm den ClientFinish an und antwortete 4,7 s später (Entschlüsseln und Parsen auf dem 68000 inklusive).
- **Gesamt ≈ 100 s** vom Programmstart bis zum ersten entschlüsselten Server-Frame, ≈ 97 s ab TCP. Mit warmem Zertifikatscache ≈ 86 s. Nächste Hebel: XEdDSA-Verifikation (22 s für zwei Zertifikate; das Zwischenzertifikat ist stabil und ließe sich wie die TLS-Kette cachen → −11 s), die 6,8 s für die zwei Comb-Schlüsselpaare vor dem ClientHello (vorab berechnen, wie das TLS-Schlüsselpaar), und die 3,4 s TLS-Schlüsselpaar (ebenfalls vorab).
- **Speicher:** `Avail` nach dem Start beider Programme: Fast 872 Bytes frei, Chip 69 KiB frei. TheWire13 belegt Code 114 KiB + BSS 126 KiB + TCP-Pool (12 PCBs × 40 KiB = 480 KiB, ohne Konfigurationsschlüssel; fällt bei Knappheit auf 4 PCBs = 240 KiB zurück) + RX-Puffer; die Probe 407 KiB (Code 147 KiB, BSS 260 KiB inkl. 64 KiB Stack). Startet der Stack zuerst, bleibt kein Fast-RAM für die Probe (Loader-Fehler, kein `result.txt`). Für den Client heißt das: Stack und Client teilen sich 1 MiB Fast + 512 KiB Chip; der TCP-Pool des Stacks muss klein bleiben, der Client unter ≈ 400 KiB. **Nachtrag 2 MiB Fast** (`make run-probe FAST=2048`, NETWORK.md Abschnitt 6): Stack allein 1 369 712 Bytes Fast belegt, 727 KiB Fast und 447 KiB Chip frei; mit laufender Probe 190 KiB Fast und 447 KiB Chip frei. Der Stack nimmt mit 2 MiB ≈ 440 KiB mehr (12 statt 4 PCBs), die Startreihenfolge wird egal, die Zeiten ändern sich nicht. Der Netz-Client setzt deshalb 2 MiB Fast voraus; 1 MiB bleibt die Benchmark-Maschine.

## 2026-11-27 – Schritt 18: Schlüsselpaare vor dem Connect, Cache für das Noise-Zwischenzertifikat

Dieselbe Maschine und derselbe Ablauf wie Schritt 17 (`make run-probe GAP=0`, FS-UAE, A2065/slirp, TheWire13 über `a2065fix.device`), Programm `build/amiga/wa_probe` aus Commit b91672c. Zwei Änderungen in `tests/wa_probe_core.c`: `wa_probe_prepare` berechnet die drei X25519-Schlüsselpaare (TLS, Noise-Static, Noise-Ephemeral; Festbasis-Comb) **vor** dem TCP-Connect – auf dem Amiga sogar vor dem Warten auf den Stack, der parallel startet –, und das Zwischenzertifikat der Noise-Kette wird nach einmaliger XEdDSA-Prüfung als Fingerabdruck gecacht (`noise_cert_cache`, PROTOCOL.md Abschnitt 6; hier vorgewärmt aus dem Host-Lauf `make wa-probe GAP=6` über `build/wa_noise_cache.bin` → `SYS:noisecache.bin`, wie es im Client aus `ENVARC:` käme).

| Phase | Schritt 17 | Schritt 18 | Zeitpunkt (18) |
|---|---:|---:|---:|
| TLS-X25519-Schlüsselpaar | 3,42 s (nach Connect) | 4,62 s **vor** Connect, parallel zum Stackstart | 4,98 s |
| Noise-Static + -Ephemeral (2 Comb-Multiplikationen) | 6,8 s (nach WebSocket) | 7,32 s **vor** Connect, parallel zum Stackstart | 12,32 s |
| Warten auf `bsdsocket.library` | 3,2 s | 0,1 s (Stack war längst fertig) | 12,42 s |
| DNS + TCP-Verbindung | 1,7 s | 1,5 s | 13,90 s |
| TLS-1.3-Handshake (Kette am Pin CA1, 1 RSA, RSA-PSS, Finished) | 31,8 s | 31,5 s | 45,38 s |
| WebSocket-Upgrade | 0,5 s | 0,5 s | 45,84 s |
| Noise-ClientHello | 6,8 s | **0,3 s** | 46,10 s |
| ServerHello (Netz) | 1,4 s | 1,3 s | 47,44 s |
| `noise_client_finish` (3 DH, HKDF, AES-GCM) | ≈ 29,3 s | 28,8 s | 76,30 s |
| XEdDSA Zwischenzertifikat | 11,1 s | **0,0 s (Cache-Treffer)** | 76,30 s |
| XEdDSA Blattzertifikat, Schlüsselvergleich | 11,1 s | 11,0 s | 87,30 s |
| ClientFinish gesendet – nach ServerHello | 51,8 s (12 Pongs) | **40,1 s (9 Pongs)** | 87,56 s |
| erster verschlüsselter Server-Frame entschlüsselt | 4,7 s | 4,5 s | 92,08 s |
| **Verbindungsfenster TCP-Connect → erster Frame** | **100,5 s** | **78,2 s** | |
| Programmstart → erster Frame | 105,5 s | 92,1 s | |

`RESULT: handshake ACCEPTED by web.whatsapp.com with our TLS 1.3/WS/Noise stack, 0.00 s hold, 9 pongs, Noise cert cache hit` (`TIMING: keys 12180 ms (tls 4620 + noise 7320, before connect), dns 980 ms, tcp connect 480 ms, tls 31460 ms, ws 31900 ms, server hello 33520 ms, client finish 73620 ms, accepted 78180 ms`).

### Einordnung

- **−22,3 s im Verbindungsfenster**, gerechnet waren 21,3 s (3,4 + 6,8 + 11,1); der Rest ist Streuung im Netz. Alle drei Posten sind aus dem Fenster verschwunden: der ClientHello folgt 0,3 s nach dem WebSocket-Upgrade, die Prüfung des Zwischenzertifikats kostet nichts mehr.
- **Die Schlüsselpaare brauchen offline länger** (12,2 s statt 10,2 s), weil TheWire13 in derselben Zeit startet und den 68000 mitbenutzt – genau das ist der Gewinn: die Wartezeit auf den Stack (3,2 s) ist in den Schlüsselpaaren aufgegangen, der Programmstart bis zum ersten Frame fällt um 13,4 s. Im Client gehören die Schlüsselpaare in den Programmstart (Bildschirmaufbau, Konfiguration), noch vor jedem Connect.
- **Noise jetzt 40,1 s zwischen ServerHello und ClientFinish:** 3 × X25519-Leiter (≈ 24 s) + HKDF/AES-GCM (≈ 5 s) + 1 × XEdDSA (11 s). Der Herzschlag deckte es mit 9 Pongs ab. Nächster Hebel hier: die XEdDSA-Prüfung des Blatts (11 s; das Blatt wechselt mit dem Serverschlüssel, Seriennummer 366 seit mehreren Läufen – auch cachebar, mit Fehltreffer bei Wechsel) und die Leitern selbst (X25519-PLAN.md).
- **TLS bleibt 31,5 s**, davon ≈ 10 s RSA (eine Prüfung + `rsa_pub_set`), die der Zertifikatscache aus Schritt 15 spart, sobald der Amiga ihn aus einer Datei lädt wie jetzt den Noise-Fingerabdruck (`io.use_cache` ist in der Amiga-Probe noch 0). Damit läge das Fenster bei ≈ 68 s.
- **Speicher:** `Avail` nach beiden Programmen Fast 696 Bytes frei, Chip 133 KiB frei – die Probe ist mit den vorgezogenen Schlüsselpaaren nicht gewachsen (gleiche statischen Puffer, nur umgehängt). Live-Verbindungen für diesen Schritt: Host 2 (Cache leer → gefüllt, Treffer), vamos 1, FS-UAE 1.

## 2026-11-27 – Schritt 19: Pairing als verknüpftes Gerät aus dem emulierten A500

Dieselbe Maschine wie Schritt 18 mit 2 MiB Fast-RAM (`make run-pair FAST=2048`), Programm `build/amiga/wa_probe` im Modus `WA_MODE_PAIR` (PROTOCOL.md Abschnitt 11), Noise-Cache vorgewärmt, keine gespeicherten Zugangsdaten → QR-Pairing, 515-Neustart, Login-Verbindung. Das Telefon las den Code vom FS-UAE-Fenster ab (61 × 61 Module, 6 × 3 Pixel je Modul) und bestätigte das Pairing; `RESULT: PAIRED and LOGGED IN as <JID>:8 (scan -> sign 19.60 s, login connection 76.00 s)`.

| Phase | Dauer | Zeitpunkt |
|---|---:|---:|
| Companion-Identität (Noise-Static, Signal-Identität, signierter Prekey mit XEdDSA, Registrierungs-ID; vor dem Connect) | 18,28 s | 18,88 s |
| TLS-Schlüsselpaar + Noise-Ephemeral (vor dem Connect) | 6,52 s | 25,40 s |
| DNS + TCP-Connect | 1,3 s | 26,78 s |
| TLS-1.3-Handshake | 32,1 s | 58,96 s |
| WebSocket + Noise-ClientHello (300-Byte-Registrierungs-Payload) | 0,6 s | 59,60 s |
| ServerHello → ClientFinish (3 DH, HKDF, AES-GCM, XEdDSA Blatt; Zwischenzertifikat aus dem Cache) | 40,64 s (10 Pongs) | 101,48 s |
| erster Server-Frame (`pair-device` mit 6 Refs), Ack | 4,7 s | 106,22 s |
| QR V11 L kodieren (Maske 2 fest) + zeichnen (414 × 207 Pixel) | 0,78 s + 0,92 s | 107,98 s |
| Telefon scannt → `pair-success` | 18,26 s | 125,42 s |
| HMAC-SHA256 + Account-Signatur prüfen (XEdDSA) | **11,30 s** | 136,76 s |
| Geräte-Signatur (XEdDSA-Sign, `sc_muladd`) | **7,84 s** | 144,66 s |
| `SYS:tachyon.creds` schreiben, `pair-device-sign` senden | 0,4 s | 145,10 s |
| Server: `stream:error 515` + `xmlstreamend` (eine WebSocket-Nachricht) | 0,66 s | 145,58 s |
| neue TLS- und Noise-Ephemeral-Schlüsselpaare | 6,60 s | 152,40 s |
| Login-Verbindung: TCP, TLS (32,1 s), WebSocket, Noise (41,3 s, 87-Byte-Login-Payload) | 76,0 s | 228,70 s |
| `<success>` → eingeloggt | | 228,74 s |
| **Scan → `pair-device-sign`** | **19,60 s** | |
| **Programmstart → `<success>`** | **228,7 s**, 26 Pongs | |

### Einordnung

- **Der Server wartet.** 19,6 s zwischen Scan und Geräte-Signatur störten nicht; die 20-s-Gültigkeit der Codes zählt nur bis zum Scan. Die Pongs alle 4 s hielten die Verbindung.
- **XEdDSA dominiert:** Prüfung 11,3 s (wie beim Noise-Blattzertifikat) und Signatur 7,8 s – zusammen 19 s, davon 3 Festbasis-/Doppelbasis-Multiplikationen. Die Prüfung ist dieselbe `xeddsa_verify` wie in Noise; jeder Gewinn dort (X25519-PLAN.md) zählt hier doppelt.
- **Zwei volle Verbindungen** kosten 2 × (32 s TLS + 41 s Noise) = 146 s der 229 s. Der 515-Neustart ist vom Protokoll vorgegeben; die Login-Verbindung kommt bei jedem Programmstart wieder (76 s), das Pairing nur einmal. Hebel wie in Schritt 18: Zertifikatscache für TLS (−10 s), Blattzertifikat cachen (−11 s), schnellere Leitern.
- **Identität 18,3 s** vor dem Connect: drei Festbasis-Multiplikationen plus XEdDSA-Sign des Prekeys. Einmalig; bei gespeicherten Zugangsdaten entfällt sie, und der Lauf beginnt beim Login (76 s).
- **Speicher:** mit 2 MiB Fast nach Stack und Probe 177 KiB Fast + 437 KiB Chip frei (`avail.txt`); der QR-Schirm (4 Planes 640 × 256, 80 KiB Chip) und die Decoder-Arenen (2 × 6 KiB) passen.
- **Plattformtyp:** dieses Binary war 37 s vor der Umstellung auf `WA_PLATFORM_TYPE` FIREFOX gebaut (Header fehlte in den Make-Abhängigkeiten, behoben), das Pairing lief daher wie das Host-Pairing mit UNKNOWN; das Telefon zeigt „Anderes Gerät". Ein dritter Lauf mit FIREFOX (Gerät :9) brachte dieselben Zahlen plus ≈ 5 % für die Fortschrittspunkte (Prüfung 12,04 s, Signatur 8,14 s, Login-Verbindung 79,9 s, gesamt 234 s; PROTOCOL.md 11). Ein vierter Lauf (Login mit den Zugangsdaten von Gerät :9, PROTOCOL.md 11 „Nach `<success>`“): 10 Einmal-Prekeys in **32,9 s** vor dem Connect (3,3 s je X25519-Paar), Login-Verbindung 76,0 s, Prekey-Zählung 1,0 s, Upload von 10 Prekeys angenommen nach 1,3 s, `<active/>` angenommen 3,6 s nach `<success>`; Programmstart → aktiv 122 s. Live-Verbindungen für diesen Schritt: Host 2 (Pairing, Login), FS-UAE 3 (Pairing UNKNOWN, Pairing FIREFOX, Login mit Prekey-Upload).

## 2026-11-27 – Schritt 20: zweite Faltung auf Limb 0, Leitertausch als Index-Flip

Zwei Mikro-Schritte an der Feldarithmetik, beide bitidentisch zur C-Referenz (Vergleichstests auf je 1000 Inputs, RFC 7748, 256 Go-Zufallsvektoren auf dem Host, alle Vektoren unter vamos und in FS-UAE).

1. **Zweiter Faltungsdurchlauf nur noch auf Limb 0** (`tools/gen_fe16_asm.py`, `fold_last`). Nach der Reduktion gilt h < 2^256 und der Übertrag c < 39; Durchlauf 1 addiert 38·c ≤ 1444. Trägt er aus 2^256 hinaus, bleibt h < 1444 zurück, und die +38 des zweiten Durchlaufs kann Limb 0 nicht mehr verlassen. Dieselbe Schranke gilt für Add (h < 38), Sub (h < 76) und mit zwei Limbs für Mul121665 (h < 2^23). Aus 376 Takten (`mulu` + 15 × `addx`-Kette) werden 24 (`neg.w`, `and.w #38`, `add.w`), ohne Verzweigung, in allen fünf Routinen. Die C-Referenz behält ihre volle Kette (sie addiert dort Nullen).
2. **Konditionaler Tausch in der Montgomery-Leiter als Index-Flip** (`crypto/ref/x25519_ref.c`): (x2,z2) und (x3,z3) liegen in `pt[4]`, der Tausch kippt einen Index zwischen 0 und 2 per Maske statt zweimal 16 Limbs zu XOR-tauschen (≈ 1,6 k Takte je Schritt). Verzweigungsfrei; die Adresse hängt vom geheimen Bit ab, was auf dem 68000 ohne Cache keinen messbaren Unterschied macht.

| Operation | vorher | jetzt | Δ |
|---|---:|---:|---:|
| `fe16_mul` (Karatsuba) | 3,40 ms | **3,34 ms** | −2 % |
| `fe16_sqr` | 2,38 ms | **2,26 ms** | −5 % |
| `fe16_add` | 0,203 ms | **0,151 ms** | −26 % |
| `fe16_sub` | 0,258 ms | **0,206 ms** | −20 % |
| `fe16_mul121665` | 0,432 ms | **0,383 ms** | −11 % |
| X25519, nur Faltung | 8,08 s | 7,82 s | −3,2 % |
| **X25519, beides** | 8,08 s | **7,71 s** | **−4,6 %** |
| `ed25519_verify` | 9,10 s | **8,84 s** | −3 % |
| `xeddsa_verify` | 9,72 s | **9,44 s** | −3 % |
| Noise-XX-Client (3 X25519 + HKDF + GCM) | 25,3 s | **24,3 s** | −4 % |
| TLS-1.3-Handshake, Zertifikat im Cache | 18,1 s | 18,0 s | – |

### Einordnung

Die Leiter steht damit bei 7,7 s gegen die in Schritt 3 genannte Untergrenze von ≈ 7,5 s. Was übrig ist: 192 Produkte à ≈ 84 Takte (`move.w (a0)+` 8, `mulu.w -(a1)` 48 + 2·Einsen, `add.l` 8, `addx.w` 4) sind 16 k der 23,7 k Takte einer Multiplikation; Spaltenwechsel, Karatsuba-Buchhaltung, Reduktion und erste Faltung teilen sich den Rest, jeder Posten für sich schon knapp. Karatsuba für die Quadrierung (136 → 108 Produkte) kostet in der Buchhaltung, was es an Produkten spart; eine zweite Karatsuba-Ebene ebenso. Die vier Online-Leitern der Login-Verbindung kosten jetzt 30,8 s statt 32,3 s. Deutlich mehr bringt nur, Leitern aus dem Fenster zu nehmen: Noise `es` = DH(e_c, s_s) mit dem gecachten Server-Static vor dem Connect rechnen (−7,7 s, Gleichheitsprüfung nach dem ServerHello) und, falls der Server Tickets schickt und `psk_ke` erlaubt, TLS-Resumption ohne DH (−7,7 s).

## 2026-11-27 – Schritt 21: Login-Verbindung des A500 mit TLS- und Noise-Cache aus der Datei

Zwei Logins mit den Zugangsdaten von Gerät :9 (`make run-pair FAST=2048`, FS-UAE, 2 MiB Fast, Binary aus 426499e + Ticket-Log), fünf Minuten Abstand. Lauf 1 füllt `SYS:tlscache.bin` (585 Byte, `x509_cache_write`) und die zweite Hälfte von `SYS:noisecache.bin` (Blattzertifikat), Lauf 2 trifft beide. Zeiten ab TCP-Connect.

| Phase | Lauf 4 (Schritt 19, 16:30) | Lauf 1 (19:11, Caches füllen) | **Lauf 2 (19:19, Treffer)** |
|---|---:|---:|---:|
| Prekeys vor dem Connect | 32,9 s (10 neu) | 32,4 s (10 neu) | **0 s** (Batch lag vor) |
| drei X25519-Schlüsselpaare vor dem Connect | 6,6 s | 6,4 s | 6,6 s |
| TLS 1.3 | 32,0 s | 31,7 s | **20,3 s** (Cache HIT: Kette + `rsa_pub_set` gespart) |
| WebSocket-Upgrade + ClientHello → ServerHello | 1,7 s | 1,7 s | 1,6 s |
| Noise ServerHello → ClientFinish | 41,3 s | 39,4 s (Leiter 7,7 s) | **28,5 s** (Blatt-XEdDSA gespart) |
| **Login-Verbindung bis `<success>`** | **76,0 s** | **74,4 s** | **52,0 s** |
| Programmstart → `<success>` | 122 s | 117 s | **62 s** |
| Pongs in Noise | 9 | 9 | 6 |

Dazu: `<active/>` angenommen 2,0 s (Lauf 1) bzw. 5,7 s (Lauf 2) nach `<success>`; die 170-KB-Nachricht des Servers wird verworfen, die Verbindung bleibt; `tls: 0 NewSessionTicket(s)`.

### Einordnung

Von 76,0 s auf 52,0 s: −10,4 s TLS-Cache (eine RSA-2048-Prüfung + Schlüsselvorbereitung), −10,9 s Noise-Blatt-Cache (eine XEdDSA-Prüfung), −1,6 s schnellere Leiter. Der Startweg bis zum Login ist mit 62 s halbiert, weil der Prekey-Batch jetzt zwischen den Läufen gespeichert wird. Was bleibt (52 s): vier X25519-Leitern 30,8 s, RSA-PSS CertificateVerify ≈ 5 s, HKDF und zehn AES-GCM-Schlüsselaufbauten ≈ 5 s, Entschlüsseln/Parsen und Netz der Rest. Da der Server keine Tickets schickt, gibt es keine TLS-Resumption; der nächste Hebel ist die Vorausrechnung von Noise `es` mit dem gecachten Server-Static (−7,7 s → ≈ 44 s), danach bliebe nur noch Arithmetik an der Untergrenze. Live-Verbindungen für diesen Schritt: 2 (beide Logins, keine Fehlversuche).

## 2026-11-27 – Schritt 22: Noise `es` vor der Verbindung gerechnet

`noise_es_pre` (PROTOCOL.md Abschnitt 6): der Server-Static aus dem 96-Byte-Noise-Cache, `es` = DH(e_c, s_s) mit den Schlüsselpaaren vor dem Connect, im Handshake nur bei byteweiser Gleichheit mit dem entschlüsselten Static verwendet. Zwei Logins mit Gerät :9 (`make run-pair FAST=2048`, FS-UAE, 2 MiB Fast), Lauf A speichert den Static, Lauf B nutzt ihn.

| Phase | Schritt 21 (Caches) | Lauf A (19:31) | **Lauf B (19:38, `es` vorab)** |
|---|---:|---:|---:|
| `es` vor dem Connect | – | – | 8,0 s |
| drei X25519-Schlüsselpaare vor dem Connect | 6,6 s | 6,6 s | 6,6 s |
| TLS 1.3 (Cache HIT) | 20,3 s | 20,3 s | 20,3 s |
| Noise ServerHello → ClientFinish | 28,5 s | 28,9 s | **19,7 s** |
| **Login-Verbindung bis `<success>`** | **52,0 s** | **52,5 s** | **43,1 s** |
| Programmstart → `<success>` | 62 s | 62 s | 61 s |
| Pongs in Noise | 6 | 6 | 4 |

### Einordnung

Tagesbilanz der Login-Verbindung des A500: **76,0 s → 43,1 s** (−10,4 s TLS-Zertifikatscache, −10,9 s Noise-Blatt-Cache, −1,6 s schnellere Leiter, −8,8 s `es` vorab). Online stehen noch drei Leitern (TLS, `ee`, `se`; 23 s), beide mit frischem Server-Ephemeral und darum nicht vorab rechenbar, RSA-PSS CertificateVerify ≈ 5 s, HKDF und AES-GCM-Schlüsselaufbauten ≈ 5 s, Entschlüsseln/Parsen und Netz. Der Server schickt keine Tickets (keine TLS-Resumption), die Leiter liegt 3 % über der Untergrenze: ohne Protokollwechsel (Noise IK spart keinen DH) bleibt die Login-Verbindung bei etwa 40–43 s. Was den Start bis zum Login noch verkürzt, läuft außerhalb der Server-Uhr: Schlüsselpaare und `es` im Leerlauf des Clients, nicht erst beim Start. Live-Verbindungen für diesen Schritt: 2.

## 2026-11-27 – Schritt 23: Schlüsselpaare und `es` im Leerlauf, Start ohne Vorrechnen

`proto/nextkeys.c` (PROTOCOL.md Abschnitt 6): nach `<active/>` rechnet der Client, solange er online ist, TLS-Schlüsselpaar, Noise-Ephemeral und `es` für den nächsten Start und speichert sie (226 Byte); der nächste Start verbraucht den Datensatz vor dem ersten Byte auf der Leitung. Zwei Logins mit Gerät :9 (`make run-pair FAST=2048`, FS-UAE, 2 MiB Fast), Lauf C schreibt, Lauf D verbraucht.

| Phase | Schritt 22 (Lauf B) | Lauf C (19:50, schreibt) | **Lauf D (19:57, verbraucht)** |
|---|---:|---:|---:|
| Schlüssel vor dem Connect | 14,6 s (6,6 + `es` 8,0) | 14,6 s | **0,06 s** (aus dem Datensatz) |
| Programmstart → TCP-Connect | 17,5 s | 17,6 s | **4,2 s** |
| TLS 1.3 (Cache HIT) | 20,3 s | 20,3 s | 20,4 s |
| Noise ServerHello → ClientFinish | 19,7 s | 19,7 s | 19,7 s |
| Login-Verbindung bis `<success>` | 43,1 s | 43,3 s | 43,2 s |
| **Programmstart → `<success>`** | **61 s** | **61 s** | **47,4 s** |
| nächste Schlüssel, online gerechnet | – | 15,9 s (3 Pongs) | 18,0 s (4 Pongs) |

### Einordnung

Der Startweg des A500 bis zum Login: mittags 122 s (Prekeys 33 s + Schlüssel 7 s + Verbindung 76 s), jetzt **47 s**, davon 43 s die Verbindung selbst. Vor dem Connect rechnet der 68000 nichts mehr; alles Vorab-Rechenbare läuft in der vorigen Sitzung, während der Server ohnehin Ereignisse schickt (Herzschlag hält den WebSocket). Die 43 s der Verbindung bestehen aus drei Leitern mit frischem Server-Ephemeral (23 s), RSA-PSS CertificateVerify (≈ 5 s), HKDF/AES-GCM (≈ 5 s), Netz und Parsen; ohne Protokollwechsel bleibt das so. Die Prekey-Erzeugung (3,3 s je Schlüssel) gehört in dieselbe Leerlaufphase, sobald der Client länger online bleibt. Live-Verbindungen für diesen Schritt: 2.

Nachtrag (20:05): die Prekey-Erzeugung liegt jetzt ebenfalls in der Leerlaufphase nach `<active/>` (PROTOCOL.md Abschnitt 6, „Prekeys ebenfalls im Leerlauf“): vor dem Connect rechnet `wa_probe_prepare` gar nichts mehr. Offline im Simulator geprüft (136 Prüfungen); live nicht eigens gemessen, weil Server (6) und Charge (10 anstehend) an diesem Abend nichts zu erzeugen ließen – 3,3 s je Schlüssel, online mit Herzschlag wie die Schlüssel für den nächsten Start.

## 2026-11-27 – Schritt 24: Signal live – X3DH, erste Nachricht vom A500, Server-Ack

Vierter Live-Chat-Versuch (SIGNAL.md 6, `make run-chat … FAST=2048`, FS-UAE zyklengenau, A500 mit 2 MiB Fast): der Text des Nutzers an die eigene Nummer, gesendet vor `<active/>` (passiver Zustand), bestätigt vom Server. Zeiten seit dem TCP-Connect.

| Phase | Versuch 4 |
|---|---:|
| Programmstart → `<success>` | 60,4 s (Verbindung 42,5 s) |
| Bundle-Anfrage → Bundle des Telefons | 0,9 s |
| **X3DH als Initiator** (XEdDSA der Prekey-Signatur, 4 Leitern, 2 Schlüsselpaare, Ratchet-Leiter) | **64,16 s** (15 Pongs) |
| Sitzungsdatensatz schreiben (2×, SYS:) | 0,6 s + 0,6 s |
| Nachricht verschlüsseln (118 Byte Klartext → 265 Byte PreKeySignalMessage) | 0,28 s |
| `<message>` gesendet → `<ack class=message>` | **0,52 s** |
| Programmstart → Server-Ack | 129,3 s |
| Schlüssel für den nächsten Start (online) | 17,1 s (3 Pongs) |

### Einordnung

Der erste Text eines Amiga 500 an WhatsApp, auf dem Telefon angekommen (Selbst-Chat, vom Nutzer bestätigt): 129 s nach dem Programmstart liegt die Server-Bestätigung vor, davon 64 s X3DH auf dem 68000 (Erwartung aus dem Vektor-Runner war ~54 s; live kommt die XEdDSA-Prüfung der Prekey-Signatur dazu, 9,4 s). Beim zweiten Text an dasselbe Gerät entfällt X3DH (Sitzung im Datensatz): Verschlüsseln 0,3 s, Ack ~0,5 s. Die Antwort des Telefons kam nicht mehr an – nach `<active/>` gab die Stapel-Schleife mitten im 166-KB-History-Frame auf (SIGNAL.md 6, Versuche 4 und 5; Versuch 5 misst den Empfang auf dem 68000 mit **~3,2 KB/s**: TLS-Entschlüsselung, 166 KB ≈ 52 s); Schritt 25 ist der Empfang. Signal-Zeiten des Vektor-Runners unter FS-UAE (`make run`) stehen noch aus; unter vamos (nicht zyklengenau) laufen alle Vektoren durch.

## 2026-11-28 – Schritt 25: Offline-Stapel empfangen – 166-KB-Frame, X3DH als Responder (Live-Versuch 6)

Empfangslauf mit der Chat-GUI auf dem Schirm (SIGNAL.md 6, Versuch 6). Zeiten seit Programmstart.

| Phase | Versuch 6 |
|---|---:|
| Programmstart → `<success>` | 50,9 s (Verbindung 44,8 s) |
| 166 587-Byte-Frame: Empfang (164,5 KB in 58,8 s) | **2,8 KB/s** (Versuch 5 ohne Schirm 3,2 KB/s: der Schirm kostet ≈ 12 %) |
| Noise-Entschlüsselung des Frames an Ort und Stelle (AES-GCM, 166 KB, letzte 2 KB Empfang eingeschlossen) | **39 s** (4,3 KB/s) |
| Decodieren + 40 Hex-Logzeilen + Ack | 17 s (Logzeile 0,4 s) |
| **X3DH als Responder + erste Entschlüsselung** (613-Byte-PreKeySignalMessage) | **53,6 s** |

### Einordnung

Der Weg herein ist langsamer als der hinaus: 166 KB kosten eine Minute Empfang (TLS-Entschlüsselung) und 39 s Noise-Entschlüsselung – zusammen mehr als der ganze Login. Der History-Frame ist jetzt bestätigt und kommt nicht wieder; die laufenden Kosten sind die Offline-Nachrichten (je ~54 s für ein neues Gerät, danach ~1 s je Nachricht). Die GCM-Zeiten sind Software (`crypto/ref/aes.c`); der Blitter-AES/GCM (`crypto/blit`, Schritt 12) ist in der Probe noch nicht eingehängt – dort liegt der nächste Faktor 2–3.

## 2026-11-28 – Schritt 26: Chat-Oberfläche in der Probe (Live-Lauf 6, die Sicht der Oberfläche)

Derselbe Lauf wie Schritt 25 (dort der Empfangspfad), hier die Oberfläche: der erste Live-Lauf mit der eingebauten GUI (`ui/gui.c` in `bench/wa_probe_amiga.c`, UI.md „Einbindung in die Probe“; `make run-chat … CHAT_SEND='' CHAT_LINGER=300 FAST=2048`, Empfangslauf ohne Skripttext). Log `build/chat6.log`.

| Phase | Lauf 6 |
|---|---:|
| Programmstart → Schirm + GUI gemalt (1 Chat, Arena im Chip-RAM) | 1,48 s (bei 3,1 s) |
| Programmstart → `<success>` / `<active/>` | 50,9 s / 54,7 s (TLS 21,0 s, Noise-Handshake 22,6 s mit gespeichertem `es`) |
| `offline_preview`: 33 Stanzas (3 Nachrichten, 1 Quittung, 6 Benachrichtigungen, 23 Status) | 56,7 s |
| 166 587-Byte-Frame: erstes → letztes Byte | 58,0 s → 116,8 s (164,5 KB in 58,8 s = **2,8 KB/s**; Lauf 5 ohne Schirm 3,2 KB/s: der Schirm kostet ≈ 12 %) |
| Noise-Entschlüsselung des Frames an Ort und Stelle (davor stand der 68000 nicht an der Leitung) | 39 s (116,8 → 155,9 s) |
| Frame dekodieren (166 487-Byte-`pkmsg` des eigenen Telefons, zu lang: **bestätigt**, verworfen) | 17,8 s (173,7 s) |
| zweite Offline-Nachricht (613-Byte-`pkmsg`, `@lid`): X3DH als Responder + Entschlüsseln | **53,6 s** → `[protocol message, type 5]`, 454 Byte Klartext |
| Quittung senden | **fehlgeschlagen** (Verbindung weg), WebSocket geschlossen bei 234,5 s |
| GUI: Ticks / Mittel / Maximum / über 100 ms | 143 / 19 ms / 300 ms / 2 |
| Speicher nach Start beider Programme (SYS:avail.txt) | Fast 62 KB frei, Chip 255 KB frei |

Was zu sehen war: Kopfzeile mit grünem Punkt „online“, Uhr nach der Serverzeit, der Selbst-Chat „Du“; die vom Nutzer getippte Zeile als ausstehende Blase (Uhr-Symbol) mit Listeneintrag und Nachrichtenzahl in der Kopfzeile. Die Zeile wurde **nicht** gesendet: die Linger-Schleife, in der der Core getippte Zeilen abholt, wurde nie erreicht, weil die Verbindung im Offline-Stapel endete. Zwei Mängel der Oberfläche aus dem Lauf, beide behoben: das Tippen kroch (ein Zeichen je 200-ms-Tick, während der 68000 rechnet; jetzt holt ein Tick alle wartenden Tasten), und die Uhr sprang auf 16:03 des Vortags (das `t=` einer Offline-Nachricht wurde als Serveruhr genommen; jetzt zählen nur Stanzas ohne `offline` und nur vorwärts).

### Einordnung

Der Empfangspfad ist zwei Schritte weiter als in Lauf 5: die 166-KB-History-Stanza des Telefons ist zum ersten Mal **bestätigt** (sie sollte beim nächsten Login nicht mehr kommen), und eine echte Offline-Nachricht des Telefons wurde mit X3DH als Responder **entschlüsselt** (eine Protokollnachricht, Typ 5 – App-State-Schlüssel, kein Text). Dann wiederholt sich das Muster der Läufe 4 und 5: nach einer langen Rechenphase, in der der Socket kaum gelesen wird (17 s Decode ohne Lesen, 53 s X3DH mit 8-KB-Staging-Puffer), ist die Verbindung weg; dazu der 39-s-Stall am Frame-Ende. Verdacht: Nullfenster über eine Minute (8-KiB-Fenster + 8 KB Staging) gegen slirp/Server. Nächster Hebel liegt im Core (Signal-Sitzung): Staging-Puffer im Chip-RAM auf ~128 KB (frei: 255 KB) und ein Lesen auch in der Decode-Schleife. Die Oberfläche selbst war unauffällig: 19 ms je Tick, 300 ms Maximum, kein verlorenes Zeichen, Haken/Uhr/Zähler wie vorgesehen.

**Nachtrag Läufe 7 und 7b (2026-11-28, 10:50 und 10:56):** Lauf 7 endete bei 3,5 s ohne Verbindung („no memory for the receive buffers“: 96 KB Staging passten neben Schirm, 48-KiB-Arena und 258 KB Core-Puffern nicht ins Chip-RAM; seitdem Staging 64/32/16/8 KB nach Angebot, Arena 32 KiB). Lauf 7b: Schlüssel neu 16,5 s, `<success>` 66,8 s, `<active/>` 69,1 s, die 166-KB-Stanza kam trotz des Acks aus Lauf 6 wieder (59,1 s Empfang, 2,8 KB/s), und 39,6 s in ihre Entschlüsselung hinein setzte der Server die Verbindung zurück (`send` errno 54), bei nur 2,8 KB im 32-KB-Staging-Puffer – kein Nullfenster. Verdacht jetzt: kein Anwendungs-Keepalive (`<iq xmlns=w:p><ping/>`) zwischen `<active/>` und der Linger-Schleife; Hebel beim Core (Signal-Sitzung). Oberfläche: Tippen blieb zäh, weil der Yield-Hook die Uhr nur bei jedem 16. Aufruf las und AES-GCM nur alle 0,25 s yieldet (Tick alle 3–4 s); mit GUI prüft jeder Yield die Uhr (249803e). Chip-RAM nach den Puffern 13 KB, Fast 110 KB.

## 2026-11-28 – Schritt 27: Online bleiben – Keepalive in jeder Phase, vier Zeilen aus der GUI (Live-Lauf 8)

`make run-chat` wie Lauf 7b (2 MiB Fast, GUI, kein `CHAT_SEND`, Linger 300 s, Staging 32 KB), Start 11:10:38, Core mit dem Keepalive-Fix der Signal-Session (504b6aa: `<iq xmlns=w:p><ping/>` alle 20 s ab `<success>` aus `recv_frame`, `drain_poll` und der Chat-Schleife; zu lange Nachrichten bekommen `<ack>` + `<receipt type=sender>`). Erster Lauf, in dem die Verbindung den Offline-Stapel überlebt: 22 Minuten online, Ende regulär durch den Linger-Timer.

| Phase | Lauf 8 |
|---|---:|
| Programmstart → Schirm + GUI (1 Chat, Arena 32 KiB im Chip-RAM) | 1,46 s (bei 3,4 s) |
| Programmstart → `<success>` / `<active/>` | 72,1 s / 74,3 s (48,8 s ab Connect) |
| 166 587-Byte-Frame: erstes Byte → vollständig entschlüsselt | 77,8 s → 182,0 s (104,1 s: ≈ 60 s Empfang + ≈ 40 s GCM an Ort und Stelle), **kein Abbruch** |
| die zu lange Eigen-Telefon-Stanza | bestätigt **und quittiert** (`receipt type=sender`), verworfen (182,9 s) |
| 613-Byte-`pkmsg` (schon in Lauf 6 entschlüsselt, Quittung damals verloren, Server lieferte neu) | „old counter (duplicate)“ nach 0,04 s, bestätigt ohne Retry (188,8 s) |
| 293-Byte-`pkmsg` | entschlüsselt in 0,42 s → `[protocol message, type 17]` (193,7 s) |
| Stapelphase | **901,5 s** (bis 976 s): die eigenen Pong-Antworten alle 20 s hielten den 45-s-Ruhe-Timer am Leben (45 der 54 „Stapel-Stanzas“ waren `<iq type=result>` auf unsere Pings) – Fix der Signal-Session danach |
| `tachyon.next` (TLS + Noise für den nächsten Start) / 10 neue Prekeys | 18,9 s / 41,1 s, online |
| vier in der GUI getippte Zeilen → gesendet (`pkmsg` + device-identity, 183–216 Byte Signal) | 1039,6 / 1042,2 / 1044,7 / 1047,2 s, je ≈ 0,25 s Verschlüsseln |
| Server-Acks dazu | 1048,5 / 1049,1 / 1049,4 / 1049,8 s (**1 bis 9 s** nach dem Senden); auf dem Telefon mit zwei blauen Haken |
| Ende (Linger 300 s nach der Stapelphase), WebSocket geschlossen | ≈ 1338 s; Staging-Spitze 4955 von 32 768 Byte |
| GUI: Ticks / Mittel / Maximum / über 100 ms | 4626 / 8 ms / 280 ms / 5 |
| Speicher nach Start beider Programme (SYS:avail.txt) | Fast 61 KB frei, Chip 272 KB frei |

Bilanz der Verbindung: 81 Stanzas, 3 Acks gesendet, 4 Texte gesendet, 1 empfangen, 1 nicht entschlüsselbar, 1 zu lang.

### Einordnung

Die Hypothese aus Schritt 26 (der Server schließt, weil zwischen `<active/>` und der Linger-Schleife kein Anwendungs-Keepalive geht) ist bestätigt: mit dem Ping aus jeder Phase, auch während der 104 s Empfang und Entschlüsselung des langen Frames, blieb die Verbindung 22 Minuten offen, Pong-Antworten kamen alle 20 s. whatsmeow macht dasselbe aus einer eigenen Goroutine (20–30 s, unabhängig vom Empfang) und leert den Socket in drei entkoppelten Stufen; unser Äquivalent ohne Threads ist Staging-Puffer + Yield-Hooks + Ping, und es reicht.

Die GUI-Seite: 4626 Ticks statt 117 (Lauf 7b), weil die Linger-Schleife lang war und jede 200-ms-Scheibe leer auslief; während der 60 s Empfang gab es weiterhin keine Ticks (jeder `recv` lieferte Daten), deshalb kamen Tasten gebündelt – behoben nach dem Lauf in b78b358 (Fenster-Signal in der `WaitSelect`-Maske, Tick alle 200 ms auch bei Datenstrom), und das deutsche Tastaturlayout (y/z vertauscht, keine Umlaute: ROM-Keymap `usa0`) kommt ab Lauf 9 per `setmap d` von der Workbench-Disk (f26953c). Beides ist noch nicht live geprüft.

Der Host-Wrapper `tools/run-fsuae-net.sh` starb während des Laufs an einer gleichzeitigen Änderung derselben Datei (bash liest Skripte inkrementell); FS-UAE lief weiter, Ergebnis und Schlüsseldateien wurden von Hand zurückkopiert (`build/chat8-result.txt`). Skripte werden ab jetzt nicht mehr während eines Laufs geändert.

**Nachtrag Lauf 9 (2026-11-28, 11:36, mit a16d7a0 Drain-Fix, b78b358 Tastatur-Wecksignal, f26953c `setmap d`):** Login 55,4 s, `<active/>` 59,2 s; der Offline-Stapel brachte 10 Stanzas in 62,3 s (45 s Ruhe, die Pongs zählen nicht mehr) und **keinen 166-KB-Frame mehr** (die Quittung aus Lauf 8 hat gewirkt); Schlüssel für den nächsten Start 19,1 s. Fünf in der GUI getippte Zeilen gesendet (143,5 / 202,1 / 217,1 / 228,4 / 244,1 s), **jeder Server-Ack 0,5 bis 0,8 s** nach dem Senden. Deutsches Tastaturlayout bestätigt (y/z, Umlaute). GUI: 1513 Ticks à 9 ms (Maximum 300 ms, 5 über 100 ms), 5 Nachrichten; `WaitSelect` mit Signalmaske ohne Fehler (kein Rückfall geloggt). Staging-Spitze 68 Byte. Fast RAM nach Start beider Programme 59 KB frei. Regulär beendet bei ≈ 442 s (Linger 300 s ab Ende der Stapelphase). Noch offen: die Statustexte zeigten „Schl?ssel“ (Latin-1 statt UTF-8 im Glue, behoben in 2ccf385), und die erste Zeile kann erst nach Stapel-Ruhe und Vorberechnung gehen (≈ 84 s nach `<active/>`), Vorschlag an die Signal-Session: Zeilen auch in der Stapelphase abholen, Vorberechnung hinter die Chat-Schleife.

**Nachtrag Lauf 10 (2026-11-28, 11:47, mit 4825976: Zeilen auch in der Stapelphase, Vorberechnung als Leerlaufarbeit; 2ccf385 UTF-8-Statustexte, io_recv-Wakeup je Zeile):** `<active/>` bei 57,8 s; die erste in der GUI getippte Zeile ging bei 92,1 s raus, **mitten in der Stapelphase** (die endete erst bei 138,3 s nach 45 s Ruhe), Ack 0,5 s später; die Schlüssel für den nächsten Start wurden bei 157,5 s als Leerlaufarbeit berechnet (18,9 s), danach zwei weitere Zeilen (275,4 / 283,4 s) mit Acks nach 0,5 s. GUI 1521 Ticks à 8 ms (Maximum 300 ms). 32 Stanzas, 3 Texte gesendet, 0 empfangen. Fast RAM 59 KB frei. Regulär beendet; alle Dateien zurückkopiert. Damit ist die Kette Tippen → Senden → Server-Ack in jeder Phase nach `<active/>` bei ≈ 1 s.

**Nachtrag Lauf 11 (2026-11-28, 12:05, gleicher Stand wie Lauf 10):** `<success>` 56,1 s, `<active/>` 59,9 s; Offline-Stapel 11 Stanzas in 66,8 s (fünf Status-Stanzas fremder Kontakte, je 3–4 s Verarbeitung). Eine GUI-Zeile bei 76,5 s, mitten im Stapel, Ack erst **4,8 s** später: der Server-Ack lag in der Warteschlange hinter den gerade einlaufenden Status-Stanzas, nicht am Senden. Vorberechnung als Leerlaufarbeit bei 146,2 s (18,9 s). Server hält 9 Prekeys (Upload erst unter 5). GUI 1460 Ticks à 7 ms (Maximum 300 ms, 1 über 100 ms). Fast RAM 59 KB frei, Staging-Spitze 68 Byte. Regulär beendet nach 300 s Linger, alle Dateien zurückkopiert. **Empfangspfad weiter ungetestet:** 0 `<message>`-Stanzas, es kam während des Laufs keine Nachricht vom Telefon.

**Nachtrag Lauf 12 (2026-11-28, 14:04, gleicher Stand; Empfangstest, der Nutzer schickte vom Telefon in den Selbst-Chat):** `<active/>` 57,9 s, Stapel 10 Stanzas in 63,3 s, kein `<offline>`-Marker, 0 `<message>`, nichts gesendet. **Ursache des ausbleibenden Empfangs gefunden:** `<offline_preview>` meldete `message=5 receipt=21 notification=9`, zugestellt wurden aber nur dieselben fünf `<status from=status@broadcast type=media>`-Stanzas wie in Lauf 11, mit `offline=` von 3 auf 4 hochgezählt. Der Core quittiert `receipt`, `notification` und `message`, aber kein `<status>`; der Server stellt die unquittierten Status-Stanzas jeden Lauf neu zu und hält alles dahinter (die Nachrichten vom Telefon) zurück. whatsmeow behandelt `status` und `appdata` wie `message` (`client.go`, `nodeHandlers`) und schickt `<ack class=status id to participant type=media/>`. Fix im Core (Signal-Session) angestoßen; Lauf 13 soll die wartenden Nachrichten bringen. GUI 1464 Ticks à 6 ms (Maximum 60 ms), Fast RAM 59 KB frei.

**Nachtrag Lauf 13 (2026-11-28, 14:15, mit 6359a93: Ack für `<status>`/`<appdata>`/`<call>`):** `<active/>` 57,7 s; Vorschau `message=9 receipt=21 notification=9 status=24`. Die fünf alten Status-Stanzas kamen mit `offline=5` und wurden quittiert, danach lieferte der Server 19 weitere Status-Stanzas nach (alle quittiert, 25 Acks, je ≈ 3,5 s Verarbeitung) **und zum ersten Mal den Rest der Warteschlange**: ein `<receipt type=sender>` für eine alte eigene Nachricht und bei 144,2 s die erste `<message type=text>` vom Telefon (`<enc type=msg v=2>`, 130 Bytes). Deren Entschlüsselung scheiterte nach 27,7 s mit **MAC mismatch**; quittiert ohne Retry-Receipt (Pacing), Nachricht verloren. Eine GUI-Zeile ging bei 125,8 s raus, Server-Ack erst nach 14,4 s (Stau hinter den Status-Stanzas). Nutzer beendete mit `/quit` bei 173,8 s, kein `<offline>`-Marker (8 Nachrichten + Receipts warteten noch). Damit ist die Zustellung freigeräumt, offen ist der Signal-Ratchet für eingehende `msg` (Verdacht: je Lauf ein neues pkmsg mit frischem Base-Key, nur die aktuelle Sitzung behalten, das Telefon antwortet in einer älteren; Analyse bei der Signal-Session). GUI 456 Ticks à 7 ms, Fast RAM 59 KB frei.

**Nachtrag Lauf 14 (2026-11-28, 14:45, mit 67149c6: ein Gerät unter zwei Adressen, Entschlüsselung in der Sitzung der anderen Adresse):** **Empfang funktioniert.** `<active/>` 74,1 s; Vorschau `message=12 receipt=21 notification=9 status=1`. Erste Nachricht vom Telefon (`<enc type=msg>`, von seiner LID) bei 77,6 s in der unter der Rufnummer gespeicherten Sitzung entschlüsselt: Ratchet-Schritt 26,6 s, dann beide Einträge zu einer Sitzung zusammengelegt; jede weitere Nachricht vom Telefon **0,4 s**. Zwei `pkmsg` vom verknüpften Gerät :2 des Nutzers (X3DH als Responder 70,1 s, die zweite 0,4 s) und eine `pkmsg` eines fremden Kontakts (X3DH 69,8 s, Einmal-Prekeys 12 und 14 verbraucht, 28 übrig). **12 Nachrichten empfangen, 0 unentschlüsselbar, 12 Receipts**, alle Texte in der GUI (2 Chats, 12 Blasen, 5 Scrolls). Erstmals der Stapel-Endmarker `<ib><offline count=43/></ib>` (336,2 s), davor 25 Stanzas und 32 Acks; danach `<notification type=encrypt>` vom Server (Prekey-Nachschub, Server hält noch 6). Linger 300 s regulär beendet bei 492,5 s. GUI 1641 Ticks à 8 ms, Maximum 400 ms (6 über 100 ms, während der X25519-Leitern). Fast RAM 59 KB frei. Nichts gesendet. Staging-Spitze 3,4 KB. Offen: Cursortasten für den Chatwechsel (Nutzer kam nicht in den zweiten Chat; Pfeiltasten über die deutsche Keymap sind noch unverifiziert), und die 27 bzw. 70 s langen Signal-Schritte blockieren das Tippen.

**Nachtrag Lauf 15 (2026-11-28, Start 15:12:00, online 15:12:58 bis 15:17:58; Stand c07278b: Sitzungsdatei nur im Leerlauf, kein Hexdump, Logpuffer im Glue, Pfeiltasten in FS-UAE, Maus in der GUI, Prekey-Nachschub):** `<success>` 55,3 s, `<active/>` 58,1 s, Stapel leer (`<offline count=0>` nach 0,16 s). Der Server meldete 0 verbliebene Einmal-Prekeys, die 10 anstehenden wurden bei 61,4 s hochgeladen und angenommen; Schlüssel für den nächsten Start 20,0 s, 10 neue Prekeys 41,9 s, beides als Leerlaufarbeit. **Zwei live vom Telefon getippte Nachrichten: Empfang → Text in 0,46 s** (340,30 → 340,76 s und 348,58 → 349,04 s; Entschlüsseln 0,40 s), die Sitzungsdatei folgte 5 s später im Leerlauf. Damit ist die Empfangskette bei bestehender Sitzung unter einer halben Sekunde statt 4 s. Nichts gesendet. GUI 1252 Ticks à 9 ms (Maximum 320 ms), 10 Scrolls, Fast RAM 103 KB frei nach Init. Linger 300 s regulär beendet bei 358 s. Pfeiltasten und Maus sind nur am Schirm prüfbar (Nutzerrückmeldung ausstehend).
Rückmeldung: Maus klappt, Pfeiltasten nicht. Ursache offline mit der GUI-Demo gefunden: Kickstart 1.3 liefert bei `IDCMP_RAWKEY | IDCMP_VANILLAKEY` keine Cursor- und F-Tasten; das Fenster setzt seit ee35452 nur noch RAWKEY (UI.md „Tastatur“).

**Nachtrag Lauf 16 (2026-11-28, Start 15:47:02, online 15:48:02 bis 15:53:08; Stand ee35452, Binary aus einem sauberen Worktree, weil im Checkout fremde `proto/signal.*`-Änderungen lagen):** `<success>` 56,1 s, `<active/>` 59,8 s, Stapel 3 Stanzas in 3,7 s mit `<offline count=1>` (eine Status-Nachricht eines Kontakts, quittiert, nicht entschlüsselt). Prekeys: Server meldete 0, 10 hochgeladen (65,0 s), 10 neue in 44,9 s als Leerlaufarbeit. **Erste Nachricht an einen fremden Kontakt:** bei 136,0 s als `msg` in der bestehenden Sitzung aus Lauf 14 (kein X3DH nötig, 0,24 s verschlüsselt), dazu die DeviceSentMessage-Kopie an das eigene Telefon (138,3 s); Server-Ack nach 3,1 s, Zustell-Receipt 3,1 s, Lese-Receipt bei 319,7 s. **Antwort des Kontakts** bei 333,8 s (`msg`, 146 Bytes), Ratchet-Schritt 26,8 s, Text in der GUI. 2 gesendet, 1 empfangen, 0 unentschlüsselbar. GUI 1245 Ticks à 10 ms (Maximum 340 ms), 16 Scrolls, 3 Chats: der Kontakt erschien doppelt, einmal aus der unter seiner LID gespeicherten Sitzung (Startchat mit LID-Nummer), einmal unter der Rufnummer, unter der der Core eingehende LID-Absender seit 67149c6 meldet (Glue-Baustelle: eine Adresse je Gerät auch in der Chatliste). Pfeiltasten: vom Nutzer am Schirm bestätigt („Ja“), VANILLAKEY-Fix wirkt. Linger 300 s regulär beendet.

**Nachtrag Lauf 17 (2026-11-28, Start 16:30:45, online 16:31:45 bis 16:36:45; Stand 6ccda8f: runde Blasen 741f1e7, Verlaufs-Bootstrap 84d3eed/8a4c4b0, Benachrichtigungston 6ccda8f, ein Chat je Gerät 26969eb):** `<success>` 56,8 s, `<active/>` 59,8 s, Stapel leer. **Kein Verlauf:** keine `SYS:tachyon.history` vorhanden, kein Bootstrap vom Telefon (das schickt ihn nur einmal nach dem Pairing), `HISTORY: 0/0`. Der vom Nutzer gemeldete „Müll“ und die lange Ladezeit stammen aus einem zweiten FS-UAE-Fenster (Offline-Demo der Verlaufs-Session, 16:31 bis 16:33:53 parallel zum Live-Lauf, 144-KB-Vorlage, 87 s Parser), nicht aus diesem Lauf; Regel ein FS-UAE je Zeit gilt auch für Offline-Demos. 0 gesendet, 0 empfangen: Ton und Ein-Chat-Regel blieben ungetestet; Ton geladen (13 230 Bytes bei 22 050 Hz → 6 614 Bytes Chip bei 11 025 Hz, ein Kanal). Prekeys 10 hoch, 10 neu. **Speicher:** Binary 443 KB, Fast nach beiden Programmen 27 KB frei (Lauf 16: 59 KB), Chip nach den Puffern 6 KB; ein 64-KB-Verlaufspuffer hätte hier keinen Platz. GUI 1275 Ticks à 7 ms, 2 Chats (Du + ein Kontakt, dessen Sitzung noch unter der LID liegt). Entscheidung des Nutzers während des Laufs: Bootstrap vom Telefon fällt weg, stattdessen eigene lokale Datenbank (Verlaufs-Session). Chatliste künftig: Name, sonst Nummer, nie LID, ein Eintrag je Kontakt.

**Nachtrag Lauf 18 (2026-11-28, Start 16:51:44, online 16:52:43 bis 16:57:43; Stand b1bde25: Listenregel, Ton, Blasen):** `<active/>` 59,4 s, Stapel leer. Chatliste beim Start **ein Eintrag** („Du“; der Kontakt mit Sitzung nur unter der LID erscheint erst mit seiner nächsten Nachricht). Ping-Pong mit dem Telefon: drei empfangene Texte, **jeder 26,7 s** von der Stanza bis zur Blase, weil nach jeder eigenen Antwort ein DH-Ratchet-Schritt fällig ist (zwei X25519-Leitern plus Schlüsselpaar); zwei eigene Zeilen, Ack 0,7 s, Receipt 0,8 s. Nutzer: „Nachricht empfangen dauert wieder ewig“, Ton: von drei Anstößen (drei `on_text`) kam **einer** an, laut Nutzer nicht leise, aber „total unpassend, mittendrin“ (er ertönt mit der Blase, 27 s nach dem Absenden am Telefon). Verdacht für die zwei fehlenden: die Fertigmeldung des ersten `CMD_WRITE` wird nicht erkannt, der Kanal gilt als belegt; seit e7c1866 loggt das Glue „still playing“ und `io_Error`, außerdem wird das Sample beim Laden auf Spitze 120 gebracht (Faktor 2). Vorschlag an den Core: Sendekette des Ratchet-Schritts erst beim nächsten eigenen Senden oder im Leerlauf rechnen, Empfang dann ≈ 8 s. Speicher wie Lauf 17 (Fast 27 KB, Chip 6 KB nach den Puffern). GUI 1297 Ticks à 9 ms, 5 Nachrichten, 5 Scrolls. Linger 300 s regulär beendet.

**Nachtrag Lauf 19 (2026-11-28, Start 17:11:16, online 17:12:15 bis 17:17:15; Stand e3cd1fe: Ratchet-Sendeteil aufgeschoben 6be6ff7, Bootstrap aus dem Standardbuild, Binary 446 KB):** `<active/>` 59,0 s, Stapel leer. Eine eigene Zeile (Ack 0,2 s, Receipt 6,5 s), dann die Antwort des Telefons: **TEXT in 11,6 s** statt 26,7 s (eine Leiter plus Entschlüsselung), danach „sending chain … derived in idle time“ 16,5 s im Leerlauf (mit 4 Pongs) und ein vorberechnetes X25519-Paar in 4,6 s. Der Ratchet-Vorschlag wirkt. Ton: laut Log einmal an audio.device übergeben (bei der Blase), der Nutzer hörte nichts; kein zweiter Anstoß im Lauf, also noch kein `io_Error`-Eintrag. Nutzer: „Wo bleibt die gespeicherte History? … keinen Ton bei Incoming“, der Store war in diesem Stand noch nicht eingehängt. GUI 1262 Ticks à 7 ms, 1 Chat, 2 Nachrichten. Linger regulär beendet.
**Nachtrag Lauf 20 (2026-11-28, Start 17:56:14, online ≈ 17:57:10 bis 18:02:10; Stand 49fd00a: Bootstrap komplett entfernt, Store eingehängt, Ton per BeginIO, „Alle Chats löschen (Namen bleiben)“, Binary 440 364 Byte):** Login 47,5 s, `<active/>` 51,2 s. **Fast RAM 84 KB frei nach der GUI, 34 KB nach beiden Programmen** (avail.txt; Lauf 19 mit 446-KB-Binary ≈ 27 KB). Store: erster Lauf mit Store, 0 Chats geladen in 20 ms; am Ende SYS:tachyon.chats 292 Byte (2 Sätze: „Du“ und ein Kontakt mit Pushname) und SYS:tachyon.msgs 166 Byte (8 Nachrichten), die Prüfung des Ladens folgt im nächsten Lauf. Empfang: 5 Texte, vier vom eigenen Telefon in **0,40 s** (Blase), einer nach einem Ratchet-Schritt in 11,8 s (Sendekette danach im Leerlauf 11,3 s, Paar vorberechnet 4,7 s), einer von einem Dritten in 0,42 s; 3 eigene Zeilen gesendet, Server-Ack 0,34–0,70 s. **Ton: 5 Benachrichtigungen an audio.device, alle mit io_Error 0 abgeschlossen** (Sample 6 078 Byte bei 11 025 Hz, Spitze 120, Gain x1,0; die „done after“-Zeiten 1,4–18,9 s sind die Logverzögerung bis zur nächsten Leerlaufscheibe, nicht die Spieldauer). Kein Löschen im Log (Knopf nicht benutzt). GUI 1297 Ticks à 10 ms, Maximum 340 ms, 2 Chats, 8 Nachrichten, 0 verworfen. Linger regulär beendet.
**Nachtrag Lauf 21 (2026-11-28, Start 18:10:05, online ≈ 18:11:00 bis 18:16:00; gleicher Build 49fd00a):** Login 48,1 s, Fast 34 KB frei nach beiden Programmen. **Der Store fand beide Dateien nicht** („0 chats, 0 lines loaded“, 20 ms): `tools/run-fsuae-net.sh` macht bei jedem Start `rm -rf build/fsuae-net` und kopiert nur Creds, Prekeys, Next und Sitzungen aus `build/tachyon-a500.*` zurück; die Store-Dateien von Lauf 20 waren damit weg. Behoben im Skript (Kopie in beide Richtungen wie die Sitzungen). Der Löschen-Knopf wurde nicht gedrückt (keine Logzeile). Empfang: 2 Texte, einer nach Ratchet-Schritt in 13,3 s (Sendekette im Leerlauf 16,7 s, Paar 5,1 s), einer in 0,42 s; 2 Benachrichtigungen mit io_Error 0; nichts gesendet. GUI 1383 Ticks à 8 ms, Maximum 300 ms. Linger regulär beendet. Am Ende 2 Chats / 2 Nachrichten im Store, jetzt gesichert.
**Nachtrag Lauf 22 (2026-11-28, Start 18:46:29, online ≈ 18:47:25 bis 18:52:25; Build 351468c, Store-Dateien aus Lauf 21 eingespielt):** Login 51,4 s, Fast 34 KB frei. **Der Store lud beim Start: 2 Chats, aber nur 1 von 2 Zeilen in 60 ms** – der Lade-Callback des Glue gab 0 zurück, was `store_load_tail` als „Abbruch nach dieser Zeile“ nimmt (Rückgabe 1 = weiter; im Glue behoben). Beide gespeicherten Zeilen gehörten zum Dritten (Lauf 21: beide Texte mit `sender_pn`, keiner vom eigenen Telefon). Keine Texte empfangen oder gesendet, Löschen-Knopf laut Log nicht gedrückt; der Nutzer hat nur geschaut. GUI 1272 Ticks à 8 ms, Maximum 260 ms. Linger regulär beendet, Store-Dateien unverändert zurückgesichert.
**Nachtrag Lauf 23 (2026-11-28, Start 18:57:08, online ≈ 18:58:00 bis 19:03:00; Build be26a94):** Login 49,5 s, Fast 34 KB frei. **Store vollständig: 2 Chats mit Namen und 2 Zeilen in 60 ms geladen**, die Liste stand damit vor dem Login. Zwei Texte vom eigenen Telefon (unter der LID, `peer_recipient_pn`): der erste nach Ratchet-Schritt in 11,7 s, der zweite in 0,40 s; beide mit Ton (io_Error 0), Sendekette im Leerlauf 14,9 s, Paar 4,6 s. Nichts gesendet; **der Löschen-Knopf wurde auch in diesem Lauf nicht gedrückt** (keine Logzeile), Nur-Name-Sätze damit weiter ungetestet. GUI 1316 Ticks à 8 ms, Maximum 340 ms, 2 Chats, 4 Nachrichten. Store am Ende 2 Chats / 4 Nachrichten (46 Byte Log), zurückgesichert.
**Nachtrag Lauf 24 (2026-11-28, Start 19:06:46, online ≈ 19:07:50 bis 19:12:50; Build 573ee75 = Code be26a94):** Login 60,3 s, Fast 34 KB frei. Store beim Start 2 Chats / 4 Zeilen in 60 ms. **„Alle Chats löschen“ live geprüft:** bei 117,5 s „store: chats wiped by the user (store_wipe: ok), 1 chats left“ (Redraw-Tick 940 ms), danach eine eigene Zeile an die eigene Nummer (Ack 0,66 s, Receipt 5,5 s), zwei Texte vom eigenen Telefon (11,8 s nach Ratchet-Schritt, dann 0,42 s) und einer vom Dritten in 0,40 s, **dessen Chat mit Namen zurückkam** (Chatdatei danach: 2 Sätze, beide mit Pushname, Flags 0, der Dritte mit einem Fenstereintrag; Log 70 Byte = die 4 Zeilen nach dem Löschen). 3 Töne, io_Error 0. Nutzer-Befund: eine am Telefon an den Dritten geschickte Nachricht erschien unter „Du“ – das ist die DeviceSentMessage des eigenen Telefons (Kandidaten im Log: „msg: TEXT in 11.78 s (74 bytes)“ bei 156,8 s oder „TEXT in 0.42 s (94 bytes)“ bei 229,7 s; der Kern meldet heute kein Ziel); Kern (destinationJid, from_me) und Glue (eigene Blase im Zielchat, kein Ton) folgen. GUI 1229 Ticks à 9 ms, 2 Chats, 4 Nachrichten.
**Nachtrag Lauf 25 (2026-11-28, Start 19:35:02, online ≈ 19:35:55 bis 19:40:55; Build 4963dd7: Emoji-Glyphen + Logo a5abf7d, Telefon-Kopien im Zielchat a19ca3e/f1a00dd, Binary 453 580 Byte):** Login 47,4 s. **Fast RAM 71,8 KB frei nach der GUI, 21,7 KB nach beiden Programmen** (die Emoji-Glyphen kosten ≈ 12 KB; Lauf 24: 34 KB). Store 2 Chats / 4 Zeilen in 60 ms. 4 Texte vom eigenen Telefon an die eigene Nummer (0,40 s, 11,8 s, 0,40 s, 11,8 s – jeder Richtungswechsel eine Leiter), 3 eigene Zeilen gesendet (Ack 0,24–3,3 s); keine Zeile vom Telefon an einen Dritten in diesem Lauf, der neue `on_own_text`-Pfad blieb also unbenutzt (keine „our own line“-Logzeile). Keine „emoji: unknown“-Zeile: alle gesendeten Emoji sind in der Glyphentabelle. 4 Töne, io_Error 0. GUI 1219 Ticks à 14 ms (vorher 8–9: Emoji-Zeichnen), Maximum 740 ms, 15 über 100 ms, 11 Nachrichten. Linger regulär beendet.
**Nachtrag Lauf 26 (2026-11-28, Start 19:47:18, online ≈ 19:48:10 bis 19:53:10; Build 5a33b33 = Code 4963dd7):** Login 48,0 s, Fast 21,7 KB frei nach beiden Programmen (wie Lauf 25). Store 2 Chats / 9 Zeilen in 80 ms. 4 Texte vom eigenen Telefon an die eigene Nummer (11,8 / 0,44 / 11,8 / 11,8 s), 4 eigene Zeilen gesendet (Ack 0,38–3,7 s), 4 Töne mit io_Error 0. **Wieder keine Zeile vom Telefon an einen Dritten** (keine „our own line“-Logzeile), der `on_own_text`-Pfad ist live weiter ungetestet; alle Nachrichten liefen im Selbst-Chat. GUI 1245 Ticks à 13 ms, Maximum 980 ms, 17 Nachrichten. Linger regulär beendet; Log danach 560 Byte.
**Nachtrag Lauf 27 (2026-11-28, Start 20:03:10, online ≈ 20:04:00 bis 20:09:00; Build 80bbe70: fadender Cursor d131f06 + 40-ms-Empfangsscheiben bei Eingabefokus):** Login 47,6 s, Fast 21,0 KB frei nach beiden Programmen. Store 2 Chats / 9 Zeilen (Fenster 8 + 1) in 80 ms. 5 Texte vom eigenen Telefon an die eigene Nummer (0,52 / 0,46 / 12,3 / 0,46 / 11,9 s), 4 Zeilen gesendet (Ack 0,66–3,2 s), 5 Töne. **GUI 2960 Ticks** (statt ≈ 1250: die 40-ms-Scheiben beim Tippen) **à 9 ms**, Maximum 920 ms – der Fade kostet im Mittel nichts Messbares. Wieder keine Zeile vom Telefon an einen Dritten (keine „our own line“-Logzeile), der Zielchat-Pfad bleibt live ungetestet. Kosmetik: „sound: a write is still in flight at exit“ obwohl der Ton längst fertig war (die Fertigmeldung kam nur in Leerlaufscheiben; finish ruft jetzt notify_idle). Linger regulär beendet.
**Nachtrag Lauf 28 (2026-11-28, Start 20:13:57, Programmstart ≈ 20:14:16, Build 121723f, CHAT_LINGER 600 für ein Video des Nutzers): eingefroren bei ≈ 20:15:51, von mir um 20:19 beendet.** Login 57,6 s, `<active/>` 60,7 s, Offline-Text vom eigenen Telefon in 0,40 s mit Ton, Sitzungen geschrieben 65,5 s, `<notification type=encrypt>`: 0 Prekeys beim Server, Stapel wird im Leerlauf hochgeladen; 72,0 s Schlüsselpaar vorberechnet – die letzte Logzeile (SYS:result.txt zuletzt 20:15:29). Der Nutzer tippte um 20:15 eine Antwort (eigene Blase auf dem eingefrorenen Schirm). Zeitleiste aus den Host-Zeitstempeln der Gastdateien: SYS:tachyon.next 20:15:50 (die 20-s-Vorberechnung der nächsten Verbindung, also lief der Leerlaufblock durch; der Prekey-Upload davor schrieb SYS:tachyon.prekeys **nicht** – Ergebnis nicht `result` oder nicht gespeichert), SYS:tachyon.sessions 20:15:51 (= `save_sessions` nach `sig_encrypt` der getippten Zeile, 0,26 s ohne Ratchet-Schritt). Danach nichts mehr: kein Logflush (Leerlaufscheibe oder 2-s-Yield), GUI-Uhr und Cursor-Fade stehen auf 20:15, kein Guru, FS-UAE selbst reagierte. **Der Hänger liegt zwischen dem Sitzungsschreiben und der nächsten Empfangsscheibe: `send_node` der `<message>` (bsdsock_send) oder der Weg zurück in die Linger-Schleife**; die Logzeilen seit 72 s (Upload-Ergebnis, „keys: next connection’s“, „sessions written“, ggf. „msg: sent“) stecken im 1-KB-Logpuffer und sind verloren. Glue-Folge: Logpuffer vor der Übergabe einer Zeile an den Kern und in `on_sent` leeren (je 0,2 s), damit der nächste Hänger den Ort zeigt. Analyse des Sendepfads bei der Signal-Session. Store-Dateien unverändert gesichert (die Zeilen dieses Laufs waren noch nicht geflusht).
**Nachtrag Lauf 29 (2026-11-28, Start 20:23:24, Build ee816d8 mit Logflush um das Senden, CHAT_LINGER 600, Video-Versuch): wieder eingefroren, bei 152,7 s (≈ 20:26:15), von mir um 20:28 beendet. Ursache gefunden:** Log bis zur letzten Zeile vollständig („msg: sent message … (130 bytes Signal …)“, der on_sent-Flush griff). Davor: 82,9 s „server holds 4 prekeys“, 83,0 s „0 new one-time prekeys … 0 pending upload, 64 in the record“ (der Prekey-Satz ist voll, `WA_PREKEYS_MAX`), 105,0 s `<notification type=encrypt>` „0 left: the pending batch is uploaded at the next idle moment“ → `prekeys_low_notice = 1` ohne etwas Hochladbares. `idle_work` überspringt Nachlegen (Satz voll) und Upload (nichts pending), die Notiz bleibt stehen, `idle_work_due()` liefert wegen `prekeys_low()` immer 1, und die Linger-Schleife läuft `idle_work(); continue;` **ohne `recv_node` und ohne Yield** – sobald sonst keine Leerlaufarbeit mehr ansteht (hier nach Settle 123 s, Schlüsselpaar 130 s, Next-Keys 150 s und dem zweiten Send), dreht sie leer: GUI, Uhr und Fade stehen, kein Guru. Lauf 28 war mit großer Wahrscheinlichkeit derselbe Weg. Der neue Send-Timeout (ffdcd63) war nicht die Ursache, bleibt aber. Fix im Kern (Signal-Session): Notiz löschen, wenn weder Upload noch Nachlegen möglich ist; `idle_work_due` nur 1, wenn `idle_work` etwas tut. Vorher im Lauf: Login ≈ 76 s (TLS/Noise ohne Vorberechnung), zwei Zeilen gesendet, zwei Texte empfangen (12,9 s nach Ratchet-Schritt, 0,42 s), Töne ok. Store unverändert gesichert.
**Nachtrag Lauf 30 (2026-11-28, Start 20:35:33, online ≈ 20:37:25 bis 20:47:25; Build a8a9da4: Prekey-Nachschub mit Räumung + kein Leerlauf-Spin, Send-Timeout ffdcd63, Logflushes; CHAT_LINGER 600, Video des Nutzers): die vollen 10 Minuten ohne Hänger.** Login 54,8 s, `<active/>` 107,6 s (davor: Server hält 4 Prekeys → „record is full (64): the 10 oldest uploaded keys dropped“ → 10 neue in 46,8 s → „10 one-time prekeys uploaded and accepted“, SYS:tachyon.prekeys neu geschrieben; im Leerlauf bei 209 s der nächste Stapel für den nächsten Upload, 43 s). **8 Zeilen gesendet, 12 Texte empfangen** (eigenes Telefon; 0,40 s ohne, 12,0–12,9 s mit Ratchet-Schritt, Sendekette danach im Leerlauf 11,5–17,5 s), Server-Acks 0,5–4 s, einmal 23,4 s (hinter drei eingehenden Texten), 12 Töne mit io_Error 0. Fast RAM 70,3 KB nach der GUI, 20,3 KB nach beiden Programmen. Store 2 Chats / 9 Zeilen in 100 ms geladen, Log am Ende 1 501 Byte. GUI 5182 Ticks à 8 ms, Maximum 1180 ms, 29 Nachrichten. Linger regulär beendet, Caches und Dateien gesichert. Der Send-Timeout wurde nicht gebraucht (keine „send timeout“-Zeile).

**Nachtrag Lauf 31 (2026-12-01, Start 05:12:13, Build 6dd9c6d: Client englisch als Standard e310b98, Installer-Stand 0af76ad; Binary 468 212 Byte): Abbruch nach 49 s, „RESULT: no memory for the receive buffers“, kein Login.** Fast RAM 62,4 KB frei nach der GUI (Lauf 30: 70,3 KB; die Sprachtabelle und der Installer-Code kosten ≈ 8 KB). Ursache: 0af76ad reserviert vor den Empfangspuffern 128 KB `MEMF_PUBLIC` für den Start von TheWire13 (Tachyon:ready). Bei 62 KB freiem Fast kommt die Reserve aus dem Chip-RAM, und dem fehlen dann die 128 KB für den 180-KB-Nachrichtenpuffer (Lauf 30: nach den Puffern 10 KB Chip frei). Fix im Glue: die Reserve kommt nur aus Fast RAM und nur, wenn danach ≥ 64 KB Fast für den Stack bleiben (Lauf 30: 68 KB → 20 KB), halbiert von 128 KB bis 16 KB, sonst keine; die Größe steht im Log („mem: stack reserve N KB of Fast RAM“). Auf der 2-MiB-Maschine fällt die Reserve damit weg, der Stand von Lauf 30. Caches, Store (2 Chats / 9 Zeilen geladen) und Dateien unverändert gesichert.
**Nachtrag Lauf 32 (2026-12-01, Start 05:43:22, online ≈ 05:44:35 bis 05:51:10; Build 47b5464: Stack-Reserve nur aus Fast; Binary 468 556 Byte, englische Oberfläche): regulär beendet, `on_own_text` live bestätigt.** „mem: stack reserve 0 KB of Fast RAM (48 KB were free)“, Puffer wie gewohnt (10 Chip-Blöcke, 10 KB Chip / 60 KB Fast frei vor dem Stack), bsdsocket.library beim ersten Versuch. Login 57,6 s (TLS 34,4 s, Finish 57,2 s), Server hält 1 Prekey → 10 hochgeladen und akzeptiert, `<active/>` 72,1 s. **Offline-Stapel nach zwei Tagen Pause: `<offline_preview count=98>` (36 Nachrichten, 38 Receipts, 17 Notifications, 6 Status), 124 Stanzas, 67 Acks, `<offline count=97>` erst bei 394 s** – der Kern meldete bei 162 s „34 stanzas in 90.10 s, NO <offline> marker“, der Rest kam in der Online-Zeit nach. **30 Texte empfangen, davon 17 DeviceSentMessage-Kopien des eigenen Telefons an einen Dritten („msg: our own line, sent from the phone to … (LID)“) → eigene Blasen im Chat des Kontakts, kein Ton; 13 Zeilen des Kontakts mit Ton (13 Töne, io_Error 0).** Zwei neue Sitzungen als X3DH-Responder (pkmsg vom Gerät :0 des Kontakts): 48,6 s und 49,8 s, danach 0,40–0,62 s je Text; Prekeys 74/75 verbraucht, Sendeketten im Leerlauf 13,7 s / 10,0 s. Prekey-Satz voll → 9 älteste geräumt → 10 neue in 37,9 s für den nächsten Upload. Zwei `type=reaction`-Stanzas des Telefons wurden als Text mit Platzhalter angezeigt. Neu im Log: „prekeys: the server reports an identity change (not handled)“ (`<notification type=encrypt>` von einer Kontakt-LID; an die Signal-Session) und „emoji: unknown U+1F4A4“ (💤; an die GUI-Session). Store 2 Chats / 9 Zeilen in 80 ms geladen, am Ende 4 Chats (Du = „You“, drei Kontakte) / 3,9 KB Log. Fast RAM 62,2 KB nach der GUI, **12,2 KB nach beiden Programmen** (Lauf 30: 20,3 KB; die Sprachtabelle und der Installer-Code kosten ≈ 8 KB – die Reserve für den nächsten Code-Zuwachs ist aufgebraucht). GUI 1285 Ticks à 4 ms, Maximum 320 ms, 39 Nachrichten, 0 verworfen; nichts getippt. Kein „send timeout“, kein Guru.
**Nachtrag Lauf 33 (2026-12-01, Start 06:20:25, online ≈ 06:21:25 bis 06:26:25; Build 2897bd1: Identitätswechsel löscht die Sitzungen des Kontakts, Stapel-Uhr nach der Verarbeitung; Binary 469 740 Byte): ruhiger Lauf, regulär beendet.** Login 44,8 s (TLS 22,1 s, Finish 44,5 s – der schnellste bisher, Noise-Cache-Treffer, 8 Pongs), Server hält 10 Prekeys → kein Upload, `<active/>` 2,8 s nach `<success>`. Offline-Stapel 3 Stanzas in 3,8 s, **`<offline>`-Marker gesehen** (Lauf 32: Fehlalarm der 45-s-Uhr). Keine Texte in beide Richtungen (der Nutzer hat nur geschaut), kein Ton nötig. Store 4 Chats / 21 Zeilen in 460 ms geladen (Lauf 32: 9 Zeilen in 80 ms – das Laden skaliert mit dem Log, 3,9 KB), GUI nach 3,0 s mit allen vier Chats da. Fast RAM 61,4 KB nach der GUI, **11,4 KB nach beiden Programmen**. GUI 1313 Ticks à 3 ms, Maximum 40 ms, 0 über 100 ms (keine Nachrichten zu zeichnen). Caches, Store und Dateien gesichert.

**Stand zum Ende der Live-Serie (Läufe 20–33, 2026-11-28 bis 2026-12-01):** Der Client mit GUI läuft auf der 2-MiB-Maschine stabil durch 5 und 10 Minuten: Login 45–60 s aus den gespeicherten Schlüsseln, Text in beide Richtungen (eigenes Telefon, Dritte, Kopien des Telefons an Dritte im richtigen Chat), Ton, lokaler Verlauf mit Löschen bei bleibenden Namen, Prekey-Nachschub mit Räumung, kein Leerlauf-Spin mehr, Send-Timeout als Netz. Ungelöst bleiben die 68000-Kosten der Kryptografie (X3DH als Responder ≈ 50 s, Ratchet-Schritt ≈ 12 s, Login ≈ 45 s) und die Speicherlage: **11 KB Fast RAM nach beiden Programmen** – jeder weitere Code-Zuwachs im Client oder im Stack muss an anderer Stelle bezahlt werden (Chip-RAM, Tabellen in Dateien, kleinere Puffer). Offen für später: Identitätswechsel live (2897bd1 nur offline geprüft), Reaktionen als eigener Typ statt Platzhalter, Emoji-Glyphe U+1F4A4, PSK-Resumption für einen schnelleren Login.
**Nachtrag Lauf 34 (2026-12-01, Start 06:33:36, online ≈ 06:34:40 bis 06:44:40; Build 24151b2 = Code 2897bd1 + Emoji 17e287e; CHAT_LINGER 600, Test des Nutzers): regulär beendet.** Login 51,3 s, Server hält 10 Prekeys, `<active/>` 54,3 s, Offline-Stapel 1 Stanza mit Marker. **Erste getippte Zeile an einen Kontakt ohne Sitzung: Bundle holen 0,9 s, dann 68,2 s X3DH als Initiator** (XEdDSA-Prüfung des Signed Prekey, 4 Leitern, 2 Schlüsselpaare, 1 Ratchet-Leiter; 16 Pongs), Sitzung gespeichert; das Server-Ack dieser Zeile kam erst nach 23 s, weil direkt nach dem Senden die Leerlaufarbeit (Schlüssel der nächsten Verbindung, 17,3 s) den Empfang blockierte – Ack und Receipt lagen im Puffer (Verbesserung: Leerlaufarbeit erst ohne offenes Ack). Danach 4 Zeilen gesendet (Acks 0,46–0,66 s in gleicher Richtung), 2 Texte des Kontakts empfangen (je 10,5–10,9 s mit Ratchet-Schritt, Sendekette im Leerlauf 10,4–10,7 s), 2 Töne io_Error 0. Fast RAM 61,4 KB nach der GUI, 11,3 KB nach beiden Programmen. GUI 6838 Ticks à 3 ms, Maximum 1100 ms, 27 Nachrichten, 6 Scrolls. Nutzerfrage „warum so langsam“: ausschließlich 68000-Rechenzeit (X3DH, Ratchet), kein Netzproblem.
**Nachtrag Lauf 35 (2026-12-01, Start 06:49:06, online ≈ 06:50:10 bis 07:00:10; Build 24151b2; zweite Maschine: Standard-Amiga 1200 – 68020/14 MHz, Kickstart 3.1 40.068, 2 MiB Chip, kein Fast RAM, derselbe A2065 auf slirp; `NET_CONF=a1200-net.fs-uae NET_FAST=0`): läuft, aber nicht schneller als der A500.** Boot von DH0 mit den 1.3-Kommandos unter 3.1 ohne Befund, GUI nach 2,0 s, Stack-Reserve 0, Staging-Puffer 64 KB (Chip reichlich: 384 KB frei nach den Puffern), bsdsocket.library nach 16 Versuchen (12 s). **Login 44,8 s (TLS 19,5 s, Finish 44,4 s), Ratchet-Schritt 10,8–11,0 s, Sendekette 10,6–14,3 s, X25519-Paar 3,7 s – alles im Bereich des A500 (Lauf 33: 44,8 s / 10,5 s / 3,9 s).** Der 68020 ohne Fast RAM holt Code und Daten aus dem Chip-RAM, das er sich mit der AGA-DMA teilt; die Kurve-25519-Rechnung ist damit praktisch 68000-schnell. Erst Fast RAM (Trapdoor-Karte) brächte dem A1200 den erwarteten Faktor 2–3. Offline-Identität in 17,5 s. 3 Zeilen gesendet (Acks 0,32–0,34 s, Receipt 2,4 s bzw. 12,2 s hinter einem Ratchet-Schritt), 5 Nachrichten empfangen: 2 Texte (10,8 / 11,0 s), 3 Medien (0,44 / 1,02 / 0,96 s Entschlüsselung, 707–3187 Byte; eine ohne Text, Felder 31/35), 4 Töne io_Error 0. GUI 8643 Ticks à 3 ms, Maximum 680 ms. Kein avail.txt (Avail der 1.3-Disk schrieb unter 3.1 nichts). Caches, Store und Dateien gesichert.
**Nachtrag Lauf 36 (2026-12-01, Start 07:05:56, online ≈ 07:06:45 bis 07:16:45; Build e6d7191; Amiga 1200 mit 2 MiB Fast RAM, `NET_CONF=a1200-net.fs-uae NET_FAST=2048`; CHAT_LINGER 600): der schnellste Lauf der Serie.** Programm und GUI-Arena im Fast RAM, Stack-Reserve 128 KB genommen und beim Stack-Port wieder frei (5afa221), bsdsocket.library nach 3 Versuchen (3,8 s). **Login 11,3 s seit Connect (TLS 5,6 s, Finish 11,2 s), `<active/>` 12,6 s; Ratchet-Schritt 2,6 s, Sendekette im Leerlauf 3,2 s, X25519-Paar 0,8 s, Schlüssel der nächsten Verbindung 4,1 s, Entschlüsselung ohne Ratchet 0,12 s, Verschlüsselung 0,04–0,06 s** – gegenüber A500 und A1200 ohne Fast (44,8 s / 10,8 s / 3,7 s / 17 s) Faktor 4 bis 5. Vor dem DNS gingen 30 s verloren: „clock: no ntp.done after 30 s“ – der Installer-Wartepunkt auf mini_ntp griff, weil Kickstart 3.1 eine gesetzte Uhr liefert (kein now.txt-Pfad) und die Reserve genommen wurde; das Skript startet kein mini_ntp. Behoben im Glue: mit vorhandener now.txt (nur das Skript schreibt sie) entfällt der Wartepunkt. Verkehr: 4 Zeilen gesendet (Acks 0,16–0,18 s, Receipts 3,2 / 9,0 s), 2 Texte empfangen (2,6 s mit, 0,12 s ohne Ratchet-Schritt), 2 Töne io_Error 0; Offline-Identität vorab in 4,4 s (ohne Fast 17,5 s). Speicher am Ende: Chip 845 KB, Fast 614 KB frei. GUI 12 038 Ticks à 1 ms, Maximum 240 ms. Letzter Lauf des Tages; weiter am 2026-12-02.

![Drei Amigas im Vergleich: A500, A1200 Standard, A1200 mit Fast RAM](img/machines-2026-12-01.svg)

*Läufe 33, 35 und 36 nebeneinander (`docs/img/machines-2026-12-01.svg`, PNG daneben, englisch als `machines-2026-12-01.en.svg`/`.png`): jede Zeile mit eigener Skala; der Standard-A1200 ohne Fast RAM ist so langsam wie der A500, mit 2 MiB Fast Faktor 4 bis 5 schneller.*
