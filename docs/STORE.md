# Lokaler Speicher: Chats und Nachrichten auf SYS: (`proto/store.c`, Stand 2026-11-28)

Was der A500 selbst gesehen hat, bleibt über Programmstarts erhalten: die Chatliste mit Namen, die letzten Zeilen jeder
Konversation, Sende- und Lesestatus. Beim Start steht die Liste damit **vor dem Login** (der ≈ 50 s dauert). Dieselben
Sätze füllt später der Verlaufs-Sync des Telefons (Bootstrap inline, siehe SIGNAL.md 7; On-Demand später), erkennbar an
einem Quelle-Flag je Nachricht.

Das Modul ist freistehend (kein libc, 32-Bit-Arithmetik, keine vorzeichenbehaftete Division), macht **keine eigene
Ein-/Ausgabe** und **schreibt nie von selbst**: Dateizugriffe gehen über vier Callbacks (`store_io`: `size`, `read`,
`append`, `replace`), und Änderungen bleiben im Speicher, bis der Aufrufer im Leerlauf `store_flush` ruft (Lehre aus
3f2802d: eine Dateischreibung kostet auf dem A500 ≈ 0,2 bis 1,3 s, je nach Dateisystem).

## 1. Zwei Dateien

| Datei | Form | Inhalt | Schreiben |
|---|---|---|---|
| `SYS:tachyon.chats` | kleine Satzdatei, ein fester Satz (138 Byte) je Chat, FNV-1a-Prüfsumme am Ende | beide Adressen (Rufnummer, LID), Anzeigename und seine Quelle, Zeit der letzten Nachricht, ungelesen, Gruppen-/Archiv-Flag, **Offsets und Status der letzten 8 Nachrichten** im Log | immer **ganz** und atomar: `.tmp`, alte löschen, umbenennen (wie der Sitzungsdatensatz) |
| `SYS:tachyon.msgs` | Append-Log mit Längenpräfix | je Nachricht: Richtung, Quelle, Art, Zeitstempel, Text (≤ 500 Byte UTF-8, GUI-Grenze) | nur **angehängt**, nie umgeschrieben; mehrere Nachrichten gehen in einem `Write` hinaus |

Ein Statuswechsel (Haken) ändert **keinen Logsatz**, sondern den Eintrag im Chatsatz: nur die letzten 8 Nachrichten je Chat
werden je wieder angezeigt, nur deren Status muss stimmen. Was aus dem Fenster von 8 fällt, behält im Log seinen Status
zum Zeitpunkt des Schreibens (Bits 4–6 des Flagbytes) – für eine spätere vollständige Anzeige („Blättern in die
Vergangenheit“) genügt das als Näherung; wer es genau will, hängt dann einen Statussatz-Typ an (Platz im Magic-Byte).

### 1.1 `SYS:tachyon.chats`

```
0   "TCHT"
4   u8  Version (1)
5   u8  Fenstergröße (STORE_TAIL = 8)
6   u16 Anzahl Sätze n (≤ 32)
8   u32 Länge des Logs beim Schreiben
12  n Sätze à 138 Byte:
      0   char[24]  Rufnummer (Ziffern) bzw. Gruppen-ID, NUL-terminiert; leer, wenn nur die LID bekannt ist
      24  char[24]  LID-Nutzerteil, leer wenn unbekannt
      48  char[41]  Anzeigename UTF-8 (≤ 40 Byte, an Codepunkt-Grenze gekürzt)
      89  u8  Namensquelle (0 keiner, 1 Pushname, 2 Verlaufs-Sync, 3 Adressbuch)
      90  u8  Flags (Bit 0 Gruppe, Bit 1 archiviert)
      91  u16 ungelesen
      93  u32 Zeit der letzten Nachricht (Unix)
      97  u8  belegte Fenstereinträge
      98  8 × { u32 Log-Offset, u8 Status }   (älteste zuerst)
12+138n  u32 FNV-1a über alles davor
```

Alle Zahlen Big-Endian. Beim Laden wird **alles** geprüft: Magic, Version, Fenstergröße, Satzzahl gegen die Dateigröße,
Prüfsumme, Wertebereiche; eine abgeschnittene, verbogene oder fremde Datei wird **abgelehnt** (`STORE_ERR_FORMAT`), der
Speicher bleibt leer, das Log unangetastet – der nächste `store_flush` schreibt eine frische Chatdatei, das Log wächst
weiter hinten an. Die Prüfsumme ist Integritätsschutz gegen Kürzung und Bitfehler, kein kryptografischer (die Datei ist
unsere eigene; die Sitzungsdatei hat ihre SHA-256, weil dort Schlüssel liegen).

Ist das Log **kürzer** als im Chatsatz vermerkt (gekürzt oder ersetzt), fallen alle Fenstereinträge weg, die hinter dem
Dateiende lägen (`refs_dropped`, Speicher „dirty“, `log_truncated` für die Logzeile); die Chats selbst bleiben.

### 1.2 `SYS:tachyon.msgs`

```
0   u8  0xA5 (Magic)
1   u8  Flags: Bit 0 von mir, Bits 1–2 Quelle (0 lokal gesehen, 1 Bootstrap, 2 On-Demand), Bit 3 Art (0 Text, 1 Platzhalter „[Bild]“ …), Bits 4–6 Status beim Schreiben
2   u32 Zeitstempel (Unix)
6   u16 Textlänge (≤ 500)
8   Text UTF-8
```

Kein Chatschlüssel im Satz: der Zugang geht immer über den Chatsatz (Offset). Ein späterer Satztyp mit Chatadresse ist
über ein anderes Magic möglich, falls das Log einmal ohne Chatdatei wiederhergestellt werden soll.

## 2. Laden: nie das ganze Log

`store_open` liest die Chatdatei (≤ 4,4 KB, ein `read`) und erfragt die Loglänge (`size`). `store_load_tail` liest **einmal
die letzten Bytes des Logs** in einen Puffer des Aufrufers (16–32 KB decken die jüngsten Nachrichten aller Chats ab) und
liefert daraus jeden Fenstereintrag, dessen Satz vollständig im Puffer liegt; ältere Einträge kosten je **einen `read`**
(höchstens 8 je Chat, ≤ 256 insgesamt). Reihenfolge: Chat für Chat, je Chat älteste zuerst – direkt für `gui_add_chat` /
`gui_add_message`. Der Callback (`store_msg_cb`) gibt **1 zurück, um weiterzuladen**; 0 bricht ab (Rückgabe von
`store_load_tail` = bis dahin gelieferte Nachrichten). Ein Satz ohne Magic oder mit unmöglicher Länge wird übersprungen und gezählt (`bad_refs`).

## 3. Schreiben: gepuffert, im Leerlauf

`store_add` legt den Satz in einen 2-KB-Puffer (≈ 10 Nachrichten) und trägt Offset und Status ins Fenster des Chats ein;
der Offset (= Loglänge einschließlich Puffer) ist die Referenz, über die `store_set_status` später den Haken setzt.
Nichts geht zur Datei, bis `store_flush`: erst ein `append` mit allen gepufferten Sätzen, dann – wenn sich an Chats etwas
geändert hat (Name, Status, ungelesen, neue Nachricht) – ein `replace` der Chatdatei. Läuft der Puffer vorher voll,
hängt `store_add` ihn sofort an (ein `Write`; selten). Reihenfolge Log vor Chatdatei: der Chatsatz zeigt nie auf einen
Offset, der noch nicht in der Datei ist (ein Absturz zwischen beiden lässt höchstens Logsätze ohne Verweis zurück).

**Namen sofort merken:** `store_chat_name(chat, name, quelle)` übernimmt einen Namen, wenn seine Quelle **mindestens so
gut** ist wie die gespeicherte: Pushname (`notify`-Attribut einer Nachricht) < Verlaufs-Sync (`Conversation.name` /
`displayName`) < Adressbuch (App-State). Ein geänderter Pushname ersetzt den Pushnamen, nie einen Adressbuchnamen; ohne
Namen zeigt die GUI die Nummer. Die Datei folgt im nächsten Leerlauf.

**Zwei Adressen, ein Chat:** `store_chat_get(rufnummer, lid, gruppe)` findet einen Chat über **eine** der beiden Adressen
und lernt die fehlende dazu (eine LID-Sitzung, deren Nummer später aus `sender_pn` bekannt wird, bleibt derselbe Chat;
SIGNAL.md 2.5 „Ein Gerät, zwei Adressen“). `store_chat_jid` liefert die kanonische Adresse für die GUI
(`nummer@s.whatsapp.net`, `id@g.us`, sonst `lid@lid`) – dieselbe Form wie `chat_for` im Glue.

**Grenzen:** 32 Chats (wie die GUI); ein 33. verdrängt den Chat mit der ältesten letzten Nachricht (ein LID-Chat ohne
Nachrichten hat Zeit 0 und geht zuerst). 8 Nachrichten je Chat im Fenster, der Text an der GUI-Grenze von 500 Byte an
einer UTF-8-Grenze gekürzt. Speicherbedarf des Moduls ≈ 11,3 KB (Chats 5,2 KB, Schreibpuffer 2 KB, Dateibild 4,4 KB) plus
der Ladepuffer des Aufrufers (16 KB in der Demo), nur beim Start.

**Alle Chats löschen, Namen bleiben** (`store_wipe`, Hilfe-Button der GUI): das Log wird über `io.replace` geleert (0 Byte);
Chatsätze **mit Namen** bleiben als „nur Name“-Einträge (Nummer, LID, Name und Quelle, Gruppen-Flag; Fenster, letzte Zeit und
ungelesen auf 0, Flag `STORE_FLAG_NAMEONLY`, Abfrage `store_chat_nameonly(s, i)`), Sätze ohne Namen entfallen; dann wird die
Chatdatei geschrieben. Die GUI listet „nur Name“-Einträge nicht; `store_load_tail` liefert für sie nichts. Kommt die nächste
Nachricht des Kontakts, löscht `store_chat_get` das Flag – der Chat lebt wieder, der Name steht sofort. Ein Absturz zwischen
den beiden Schritten hinterlässt höchstens Verweise hinter dem (leeren) Logende, die `store_open` verwirft. Keine eigene
`delete`-Operation in der `store_io` nötig. Sitzungs-, Zugangs-, Prekey- und Cache-Dateien kennt der Store nicht.

## 4. Einbindung (geplant; das Glue `bench/wa_probe_amiga.c` gehört der Integrations-Session)

| Stelle im Glue | Aufruf |
|---|---|
| Start, nach `gui_init` und vor den Sitzungs-Chats | `store_open`, je Chat (ohne `store_chat_nameonly`) `gui_add_chat(store_chat_jid, name)`, `store_load_tail` → `gui_add_message(…, status)`; **der Callback gibt 1 zurück (weiter), 0 bricht das Laden ab** – Lauf 22 lud mit 0 nur eine Zeile; danach die ungelesenen Marken wieder löschen (`gui_select_chat` je Chat, der neueste Chat bleibt gewählt) und `store_chat_unread` aus der GUI übernehmen |
| `chat_for(user, lid, pushname)` | `store_chat_get(user, lid, 0)`, bei Pushname `store_chat_name(…, STORE_NAME_PUSH)` |
| `on_text` | `store_add(chat, 0, ts, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, text, len, &ref)` |
| `on_sent` / `on_ack` | `store_add(chat, 1, ts, STORE_ST_PENDING, …, &ref)` und die Referenz neben der GUI-ID in `remember_sent`; `on_ack` → `store_set_status(chat, ref, status)` |
| Leerlauf-Slice (dort, wo `log_flush` läuft) und `finish` | `if (store_dirty()) store_flush()` |
| `on_history` (Bootstrap, SIGNAL.md 7) | je behaltener Nachricht `store_add(…, STORE_SRC_BOOTSTRAP, …)`, Namen mit `STORE_NAME_SYNC`; `SYS:tachyon.history` (proto/histfile.c) wird damit überflüssig und entfällt, sobald das Glue den Store führt |

Die `store_io` des A500: `Open`/`Seek`/`Read`/`Write`/`Close` je Aufruf (die Demo misst damit); `replace` wie
`write_sessions` (`.tmp`, `DeleteFile`, `Rename`); `append` öffnet `MODE_READWRITE` und `Seek(OFFSET_END)`.

## 5. Messungen (FS-UAE, A500, Kickstart 1.3, 512 KiB Chip + 1 MiB Fast, `make run-store`, 2026-11-28)

| Vorgang | Zeit |
|---|---|
| `store_open` ohne Dateien | 80 ms |
| 12 × Chat anlegen + Name, 40 × `store_add` (nur Speicher) | 100 ms |
| `store_flush`: 40 Nachrichten in **einem** `Write` + Chatdatei (1 672 Byte) | 180 ms |
| `store_flush`: **eine** Nachricht + Chatdatei (der typische Leerlauf-Fall) | 180 ms |
| `store_flush`: nur Chatdatei (Statuswechsel) | 140 ms |
| `store_open` + 12 Chats in die GUI + `store_load_tail` (40 bzw. 50 Nachrichten, **ein** `Read` des Log-Endes, 0 Seeks) | 420 / 460 ms |
| Vollbild danach (`gui_redraw_all`) | 1 140 ms |

Zum Vergleich: der Sitzungsdatensatz kostete nach jeder Nachricht 1,3 s (3f2802d). Der Store schreibt im Leerlauf, 0,2 s.

Host-Test `make store-test` (107 Prüfungen, ASan/UBSan): Rundreise, Anhängen über mehrere Starts, Status auf
Fenstereinträgen, Namensvorrang, Verdrängung bei 33 Chats, Fenster von 8, UTF-8-Kürzung bei 40 und 500 Byte, gekippte
Bytes / abgeschnittene / leere / fremde Chatdatei abgelehnt, gekürztes Log (Verweise entfallen, Anhängen am echten Ende),
Satz ohne Magic übersprungen, Laden mit großem Puffer (ein Read) und ohne Puffer (ein Read je Nachricht) gleich.

## 6. Offen

- Glue-Einbindung (Abschnitt 4) steht aus; bis dahin schreibt das Glue den Bootstrap nach `SYS:tachyon.history`.
- Gruppen: der Absender je Nachricht (`participant`) hat im Satz noch kein Feld; bis dahin wie in der GUI als Textpräfix.
- Kein Blättern über die letzten 8 hinaus; das Log hat alles, ein Rückwärtslesen (Sätze haben kein Rückwärts-Längenfeld)
  bräuchte entweder einen Index oder ein Längenfeld am Satzende – vorgesehen, nicht gebaut.
- Archiv-Flag wird gespeichert, aber von niemandem gesetzt.
