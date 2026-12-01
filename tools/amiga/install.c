/*
 * Tachyon - SetupTachyon: the installer on the release disk and the setup tool in the installed directory (docs/RELEASE.md).
 * Kickstart 1.3, freestanding (no C library). A dialogue in a CON: window, in German.
 *
 * Model (the user's decision, 2026-11-29): everything lives in ONE directory, <partition>Tachyon (DH0:Tachyon by default):
 * the client, TheWire13 and its tools in C/, the libraries in Libs/, the drivers in Devs/Networks/, the configuration in S/,
 * the per-user files the client writes, this program as SetupTachyon, and the one batch file the setup writes:
 * StartTachyon. Nothing outside that directory is touched - no Startup-Sequence, no C:, LIBS:, DEVS: or S: of the user's
 * Workbench. The user starts Tachyon with "execute DH0:Tachyon/StartTachyon" (and may put that line into their own
 * Startup-Sequence). Run SetupTachyon from the directory later to change adapter, addresses, keymap or clock: it rewrites
 * StartTachyon and S/thewire13.conf only.
 *
 * TheWire13 reads S:thewire13.conf and opens LIBS:bsdsocket.library, the A2065 driver needs LIBS:utility.library, SetMap
 * looks in DEVS:Keymaps: StartTachyon therefore points S:, LIBS: and DEVS: at the Tachyon directory while the stack and the
 * client start and sets them back to SYS: afterwards (Kickstart 1.3 has no multi-assign).
 *
 * The only case in which the setup writes outside the directory: a partition without any Workbench on it (no C/Execute,
 * C/Run ...) cannot run a batch file at all - then, and only with the user's yes, the Commodore commands and system files
 * are copied from the user's Workbench 1.3 disk to the partition (files that exist there are never replaced).
 *
 * Unattended: SYS:install.answers on the disk (one answer per line, in the order of the questions; empty = Return) answers
 * the questions and is echoed - the release test uses that. DOS requesters are off (pr_WindowPtr = -1).
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/exec.h>
#include <proto/dos.h>

struct ExecBase *SysBase;
struct DosLibrary *DOSBase;

#define SRC_DIR    "TachyonInstall:Tachyon"       /* the payload on the release disk */
#define SRC_SELF   "TachyonInstall:Install"       /* this program, copied as SetupTachyon */
#define WB_VOLUME  "Workbench1.3:"
#define EXTRAS_VOLUME "Extras 1.3:"
#define COPYBUF    16384UL

static BPTR con, owncon, autof; static int errors, unattended, skipped;
static char errlog[512];   /* the error lines, repeated in install.log */
static UBYTE *copybuf;

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s, int cap) { int i = 0; while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0; }
static void scat(char *d, const char *s, int cap) { int n = slen(d); scpy(d + n, s, cap - n); }
static int seq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void out(const char *s) { if (con) Write(con, (APTR)s, slen(s)); }
/* error line: on the console and remembered for install.log */
static void err(const char *a, const char *b) { out(a); out(b); out("\n"); errors++; scat(errlog, a, sizeof errlog); scat(errlog, b, sizeof errlog); scat(errlog, "\n", sizeof errlog); }
static void outn(ULONG v) { char b[12]; int i = 11; b[i] = 0; do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v); out(b + i); }

/* one line from the console (CON: hands over whole lines) or from the answers file; trailing newline/blanks removed */
static int ask(const char *prompt, char *buf, int cap)
{
    LONG n = 0;
    out(prompt);
    if (autof) {
        char c; while (n + 1 < cap && Read(autof, &c, 1) == 1) { buf[n++] = c; if (c == '\n') break; }
        if (n == 0) { Close(autof); autof = 0; }
        else { buf[n] = 0; out(buf); if (buf[n - 1] != '\n') out("\n"); }
    }
    if (!autof) n = Read(con, buf, cap - 1);
    if (n <= 0) { buf[0] = 0; return 0; }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) n--;
    buf[n] = 0;
    return 1;
}
static int yes(const char *prompt, int dflt)
{
    char b[16];
    ask(prompt, b, sizeof b);
    if (!b[0]) return dflt;
    return b[0] == 'j' || b[0] == 'J' || b[0] == 'y' || b[0] == 'Y';
}

/* "DH0:" + "C" -> "DH0:C"; "DH0:C" + "Run" -> "DH0:C/Run" */
static void join(char *d, const char *base, const char *name, int cap)
{
    int n;
    scpy(d, base, cap); n = slen(d);
    if (n && d[n - 1] != ':' && d[n - 1] != '/') scat(d, "/", cap);
    scat(d, name, cap);
}
static int exists(const char *path) { BPTR l = Lock((STRPTR)path, SHARED_LOCK); if (l) { UnLock(l); return 1; } return 0; }
static int is_dir(const char *path)
{
    struct FileInfoBlock *fib; BPTR l; int r = 0;
    if (!(l = Lock((STRPTR)path, SHARED_LOCK))) return 0;
    fib = (struct FileInfoBlock *)AllocMem(sizeof *fib, MEMF_PUBLIC | MEMF_CLEAR);
    if (fib) { if (Examine(l, fib)) r = fib->fib_DirEntryType > 0; FreeMem(fib, sizeof *fib); }
    UnLock(l);
    return r;
}
static void mkdir_p(const char *path)         /* one level; the parent must exist */
{
    BPTR l;
    if (is_dir(path)) return;
    if ((l = CreateDir((STRPTR)path)) != 0) UnLock(l);
    else err("  Verzeichnis nicht anlegbar: ", path);
}
static int copy_file(const char *src, const char *dst)
{
    BPTR in, o; LONG n; int ok = 1;
    if (!(in = Open((STRPTR)src, MODE_OLDFILE))) { err("  nicht lesbar: ", src); return 0; }
    if (!(o = Open((STRPTR)dst, MODE_NEWFILE))) { Close(in); err("  nicht schreibbar: ", dst); return 0; }
    while ((n = Read(in, copybuf, COPYBUF)) > 0) if (Write(o, copybuf, n) != n) { ok = 0; break; }
    if (n < 0) ok = 0;
    Close(o); Close(in);
    if (!ok) { err("  Fehler beim Kopieren: ", dst); DeleteFile((STRPTR)dst); }
    return ok;
}
/* src directory -> dst directory (created), recursively; skip = a name not to copy at this level; overwrite = 0 leaves
 * files the target already has alone (counted in `skipped`). Returns files copied */
static int copy_tree(const char *src, const char *dst, const char *skip, int overwrite)
{
    struct FileInfoBlock *fib; BPTR l; int n = 0; char s[200], d[200];
    if (!(l = Lock((STRPTR)src, SHARED_LOCK))) return 0;
    fib = (struct FileInfoBlock *)AllocMem(sizeof *fib, MEMF_PUBLIC | MEMF_CLEAR);
    if (!fib) { UnLock(l); return 0; }
    mkdir_p(dst);
    if (Examine(l, fib)) while (ExNext(l, fib)) {
        if (skip && seq(fib->fib_FileName, skip)) continue;
        join(s, src, fib->fib_FileName, sizeof s); join(d, dst, fib->fib_FileName, sizeof d);
        if (fib->fib_DirEntryType > 0) n += copy_tree(s, d, 0, overwrite);
        else if (!overwrite && exists(d)) skipped++;
        else { if (copy_file(s, d)) n++; out("."); }
    }
    FreeMem(fib, sizeof *fib); UnLock(l);
    return n;
}
static int write_text(const char *path, const char *text)
{
    BPTR f = Open((STRPTR)path, MODE_NEWFILE); LONG n = slen(text);
    if (!f) { err("  nicht schreibbar: ", path); return 0; }
    if (Write(f, (APTR)text, n) != n) errors++;
    Close(f);
    return 1;
}
/* wait until a volume answers (the user inserts a disk); the user may name another device. 1 = found, src filled */
static int wait_volume(const char *what, const char *volume, char *src, int cap)
{
    char b[64]; int i;
    out("\nBitte "); out(what); out(" einlegen\n(beliebiges Laufwerk), dann Return.\n");
    for (;;) {
        ask("> ", b, sizeof b);
        if (b[0] == 'q' || b[0] == 'Q') return 0;
        if (b[0]) { scpy(src, b, cap); if (src[slen(src) - 1] != ':') scat(src, ":", cap); if (exists(src)) return 1; out("  "); out(src); out(" nicht gefunden.\n"); continue; }
        for (i = 0; i < 10; i++) { if (exists(volume)) { scpy(src, volume, cap); return 1; } Delay(25); }
        out("  '"); out(volume); out("' nicht gefunden. Return = nochmal,\n  Laufwerk eingeben (DF0:), q = Abbruch.\n");
    }
}
/* one "key=value" line of an existing S/thewire13.conf -> value (for the defaults when the setup runs again) */
static void conf_get(const char *path, const char *key, char *val, int cap)
{
    BPTR f; LONG n, i = 0, k; char *t;
    val[0] = 0;
    if (!(f = Open((STRPTR)path, MODE_OLDFILE))) return;
    t = (char *)copybuf; n = Read(f, t, COPYBUF - 1); Close(f);
    if (n <= 0) return;
    while (i < n) {
        for (k = 0; key[k] && i + k < n && t[i + k] == key[k]; k++) ;
        if (!key[k] && i + k < n && t[i + k] == '=') { LONG j = i + k + 1, m = 0; while (j < n && t[j] != '\n' && t[j] != '\r' && m + 1 < cap) val[m++] = t[j++]; val[m] = 0; return; }
        while (i < n && t[i] != '\n') i++;
        i++;
    }
}

int main(void)
{
    static char target[64], dir[80], adapter[128], unit[8], ip[20], mask[20], gw[20], dns[20], keymap[16], src[64], b[200], p[200], q[200];
    static char text[2400];
    int dhcp = 1, clock = 0, kind, n, settings_only = 0;
    struct Process *me;

    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 0);
    if (!DOSBase) return 20;
    me = (struct Process *)FindTask(0); me->pr_WindowPtr = (APTR)-1;
    con = Output();
    if (!con || !IsInteractive(con)) { owncon = Open((STRPTR)"CON:0/0/640/256/Tachyon Setup", MODE_NEWFILE); con = owncon; }
    if (!con) return 20;
    copybuf = (UBYTE *)AllocMem(COPYBUF, MEMF_PUBLIC);
    if (!copybuf) { out("Kein Speicher.\n"); return 20; }
    autof = Open((STRPTR)"SYS:install.answers", MODE_OLDFILE);
    if (autof) { unattended = 1; out("(Antworten aus SYS:install.answers)\n"); }
    settings_only = !exists(SRC_DIR);                                  /* started from the installed directory, not the disk */

    out("Tachyon - WhatsApp fuer den Amiga 500\n");
    out(settings_only ? "Setup: Einstellungen aendern\n" : "Installation in ein Verzeichnis auf der Festplatte\n");
    out("===========================================================\n");
    out("Alles kommt in EIN Verzeichnis (DH0:Tachyon). Ausserhalb\n");
    out("wird nichts veraendert, auch nicht die Startup-Sequence.\n");
    out("Start danach:  execute DH0:Tachyon/StartTachyon\n");
    out("Braucht: 2 MiB Fast-RAM, SANA-II-Netzwerkadapter, eine\n");
    out("Partition mit Workbench (sonst wird sie von der eigenen\n");
    out("Workbench-1.3-Diskette kopiert).\n\n");

    /* 1. partition and directory */
    for (;;) {
        ask("Partition [DH0:]: ", b, sizeof b);
        scpy(target, b[0] ? b : "DH0:", sizeof target);
        if (target[slen(target) - 1] != ':') scat(target, ":", sizeof target);
        if (exists(target)) break;
        out("  "); out(target); out(" nicht erreichbar (formatiert? gemountet?)\n");
    }
    join(dir, target, "Tachyon", sizeof dir);
    if (settings_only) { join(p, dir, "Tachyon", sizeof p); if (!exists(p)) { out(dir); out(" enthaelt keine Installation - Abbruch.\n"); return 10; } }
    {   struct InfoData *id = (struct InfoData *)AllocMem(sizeof *id, MEMF_PUBLIC | MEMF_CLEAR); BPTR l = Lock((STRPTR)target, SHARED_LOCK);
        if (id && l && Info(l, id) && id->id_NumBlocks > id->id_NumBlocksUsed && id->id_BytesPerBlock) {
            ULONG freek = ((ULONG)(id->id_NumBlocks - id->id_NumBlocksUsed) / 2UL) * ((ULONG)id->id_BytesPerBlock / 512UL);
            out("  "); out(target); out(" "); outn(freek); out(" KB frei");
            out(freek < 900 && !settings_only ? " - unter 900 KB, wird trotzdem versucht.\n" : ".\n");
        }
        if (l) UnLock(l); if (id) FreeMem(id, sizeof *id);
    }
    out("  Verzeichnis: "); out(dir); out(exists(dir) ? " (vorhanden)\n" : " (neu)\n");
    /* StartTachyon assigns Tachyon: - a volume of that name would win every lookup and break the start */
    {   struct FileInfoBlock *fib = (struct FileInfoBlock *)AllocMem(sizeof *fib, MEMF_PUBLIC | MEMF_CLEAR); BPTR l = Lock((STRPTR)target, SHARED_LOCK);
        if (fib && l && Examine(l, fib) && (seq(fib->fib_FileName, "Tachyon") || seq(fib->fib_FileName, "tachyon"))) {
            out("  ACHTUNG: die Platte heisst selbst \"Tachyon\" - der Start\n");
            out("  braucht den Assign Tachyon:. Bitte die Platte umbenennen\n");
            out("  (Relabel), sonst startet Tachyon nicht.\n");
        }
        if (l) UnLock(l); if (fib) FreeMem(fib, sizeof *fib);
    }

    /* 2. adapter and addresses; the present configuration is the default when the setup runs again */
    join(p, dir, "S/thewire13.conf", sizeof p);
    conf_get(p, "device", adapter, sizeof adapter); conf_get(p, "dhcp", b, sizeof b); if (b[0] == '0') dhcp = 0;
    out("\nWo laeuft Tachyon / welcher Netzwerkadapter?\n");
    out("  1  plipbox am Parallelport (Firmware 0.5)\n");
    out("  2  A2065 Zorro-II-Ethernet (a2065.device noetig)\n");
    out("  3  anderer SANA-II-Treiber (Name eingeben)\n");
    out("  4  FS-UAE / WinUAE: emulierte A2065 (network_card = a2065,\n");
    out("     slirp-NAT; a2065.device noetig; DHCP vom Emulator)\n");
    if (adapter[0]) { out("  bisher: "); out(adapter); out("\n"); }
    for (;;) { ask("Auswahl [1]: ", b, sizeof b); kind = b[0] ? b[0] - '0' : 1; if (kind >= 1 && kind <= 4) break; }
    scpy(unit, "0", sizeof unit);
    if (kind == 1) scpy(adapter, "devs:networks/plipbox.device", sizeof adapter);
    else if (kind == 2 || kind == 4) scpy(adapter, "devs:networks/a2065fix.device", sizeof adapter);
    else { ask("Treiber (devs:networks/x.device): ", adapter, sizeof adapter); if (!adapter[0]) scpy(adapter, "devs:networks/plipbox.device", sizeof adapter); ask("Unit [0]: ", b, sizeof b); if (b[0]) scpy(unit, b, sizeof unit); }
    if (kind == 4) { dhcp = 1; out("  Emulator: DHCP (slirp: 10.0.2.15, Gateway 10.0.2.2).\n"); }
    else {
        out("\nIP-Adresse per DHCP (vom Router) oder fest?\n");
        dhcp = yes(dhcp ? "DHCP verwenden? [j] " : "DHCP verwenden? [n] ", dhcp);
    }
    if (dhcp) { scpy(ip, "192.168.77.5", sizeof ip); scpy(mask, "255.255.255.0", sizeof mask); scpy(gw, "192.168.77.1", sizeof gw); scpy(dns, "192.168.77.1", sizeof dns); }
    else {
        ask("IP-Adresse [192.168.1.50]: ", ip, sizeof ip); if (!ip[0]) scpy(ip, "192.168.1.50", sizeof ip);
        ask("Netzmaske [255.255.255.0]: ", mask, sizeof mask); if (!mask[0]) scpy(mask, "255.255.255.0", sizeof mask);
        ask("Gateway [192.168.1.1]: ", gw, sizeof gw); if (!gw[0]) scpy(gw, "192.168.1.1", sizeof gw);
        ask("DNS-Server [Gateway]: ", dns, sizeof dns); if (!dns[0]) scpy(dns, gw, sizeof dns);
    }

    /* 3. keymap, clock */
    out("\nTastaturbelegung setzen? d = deutsch, gb, f, ... (Datei aus\n");
    out("DEVS:Keymaps oder von der Extras-Diskette); Return = keine\n");
    out("(die Workbench hat sie meist schon gesetzt; im Emulator: d).\n");
    ask("Keymap [-]: ", keymap, sizeof keymap);
    if (keymap[0] == '-' || seq(keymap, "us") || seq(keymap, "usa0")) keymap[0] = 0;
    if (kind == 4) { clock = 0; out("\nEmulator: die Uhr kommt vom Host, kein SetClock.\n"); }
    else {
        out("\nBatterieuhr (A501, A500 Plus, Erweiterung mit Uhr)?\nDann: SetClock LOAD beim Start, mini_ntp schreibt die\nNetzzeit hinein. Ohne Uhr kommt sie bei jedem Start aus\ndem Netz.\n");
        clock = yes("Uhr vorhanden? [n] ", 0);
    }

    /* 4. the directory: our files (replaced by the ones on the disk), SetupTachyon, the driver */
    mkdir_p(dir);
    if (!settings_only) {
        out("\nKopiere nach "); out(dir); out(" ");
        n = copy_tree(SRC_DIR, dir, 0, 1);
        join(p, dir, "SetupTachyon", sizeof p); if (copy_file(SRC_SELF, p)) n++;
        out(" "); outn((ULONG)n); out(" Dateien.\n");
        if (n < 5) { out("Installationsdiskette (TachyonInstall:) fehlt - Abbruch.\n"); return 10; }
    }
    join(p, dir, "S", sizeof p); mkdir_p(p); join(p, dir, "Devs", sizeof p); mkdir_p(p); join(p, dir, "Devs/Networks", sizeof p); mkdir_p(p);
    if (kind == 2 || kind == 4) {
        join(q, dir, "Devs/Networks/a2065.device", sizeof q);
        if (exists(q)) out("\na2065.device ist schon im Verzeichnis.\n");
        else {
            out("\nDer a2065.device (Aminet driver/net/a2065v216a.lha) liegt\nnicht auf dieser Diskette. Pfad zur Datei, z.B.\nDF1:a2065.device; Return = spaeter nach Devs/Networks.\n");
            ask("a2065.device: ", b, sizeof b);
            if (b[0] && copy_file(b, q)) out("  kopiert.\n");
        }
    } else if (kind == 3) {
        ask("Treiberdatei kopieren von (Return = spaeter): ", b, sizeof b);
        if (b[0]) { const char *base = adapter; int i; for (i = 0; adapter[i]; i++) if (adapter[i] == '/' || adapter[i] == ':') base = adapter + i + 1; join(q, dir, "Devs/Networks/", sizeof q); scat(q, base, sizeof q); if (copy_file(b, q)) out("  kopiert.\n"); }
    }
    /* S/thewire13.conf (in the directory; StartTachyon makes it S: for the stack) */
    scpy(text, "device=", sizeof text); scat(text, adapter, sizeof text); scat(text, "\nunit=", sizeof text); scat(text, unit, sizeof text);
    scat(text, "\n\ndhcp=", sizeof text); scat(text, dhcp ? "1" : "0", sizeof text);
    scat(text, "\n\nip=", sizeof text); scat(text, ip, sizeof text); scat(text, "\nnetmask=", sizeof text); scat(text, mask, sizeof text);
    scat(text, "\ngateway=", sizeof text); scat(text, gw, sizeof text); scat(text, "\n\ndns=", sizeof text); scat(text, dns, sizeof text);
    scat(text, "\ndns2=", sizeof text); scat(text, dns, sizeof text);
    scat(text, "\n\nhostname=tachyon\ndomain=lan\nmtu=1500\n\nsocket_rx_buffer=8192\ntcp_window=8192\n\nlog_enabled=0\n", sizeof text);
    join(p, dir, "S/thewire13.conf", sizeof p); write_text(p, text);
    /* StartTachyon */
    scpy(text, "; Tachyon - Start (von SetupTachyon geschrieben, docs/RELEASE.md)\n; ", sizeof text);
    scat(text, kind == 4 ? "FS-UAE, " : "", sizeof text); scat(text, adapter, sizeof text);
    scat(text, dhcp ? ", DHCP" : ", feste IP ", sizeof text); if (!dhcp) scat(text, ip, sizeof text);
    scat(text, clock ? "; Batterieuhr" : "; keine Uhr", sizeof text);
    if (keymap[0]) { scat(text, "; Keymap ", sizeof text); scat(text, keymap, sizeof text); }
    scat(text, "\n; Aendern: SetupTachyon in diesem Verzeichnis starten.\nfailat 21\nassign Tachyon: ", sizeof text); scat(text, dir, sizeof text);
    scat(text, "\n; TheWire13 liest S:thewire13.conf und LIBS:bsdsocket.library,\n; der A2065-Treiber LIBS:utility.library: fuer den Start zeigen\n; S:, LIBS: und DEVS: ins Tachyon-Verzeichnis, danach zurueck.\n", sizeof text);
    scat(text, "assign S: Tachyon:S\nassign LIBS: Tachyon:Libs\nassign DEVS: Tachyon:Devs\n", sizeof text);
    if (clock) scat(text, "setclock load\n", sizeof text);
    scat(text, "stack 50000\n", sizeof text);
    if (keymap[0]) { scat(text, "SYS:System/SetMap ", sizeof text); scat(text, keymap, sizeof text); scat(text, "\n", sizeof text); }
    scat(text, "echo \"Tachyon startet: Oberflaeche, dann TheWire13, dann die Uhr.\"\n", sizeof text);
    scat(text, "; markers (docs/RELEASE.md 3): ready = the client is loaded, the\n; stack may start; netready = the stack answers and the client\n; freed its reserve, mini_ntp can load; ntp.done = clock set.\ndelete >NIL: Tachyon:ready\ndelete >NIL: Tachyon:netready\ndelete >NIL: Tachyon:ntp.done\nrun >NIL: Tachyon:Tachyon\nTachyon:C/WaitReady Tachyon:ready 120\n; the stack reports into this window (IP, DNS)\nrun Tachyon:C/TheWire13\nTachyon:C/WaitReady Tachyon:netready 120\n", sizeof text);
    scat(text, clock ? "Tachyon:C/mini_ntp --save-rtc >Tachyon:ntp.log\n" : "Tachyon:C/mini_ntp >Tachyon:ntp.log\n", sizeof text);
    scat(text, "echo >Tachyon:ntp.done \"ok\"\n", sizeof text);
    scat(text, "assign S: SYS:S\nassign LIBS: SYS:Libs\nassign DEVS: SYS:Devs\n", sizeof text);
    scat(text, "echo \"Tachyon laeuft auf dem eigenen Schirm. Beenden: Esc Esc.\"\n", sizeof text);
    join(p, dir, "StartTachyon", sizeof p); write_text(p, text);
    out("\nGeschrieben: "); out(dir); out("/StartTachyon und S/thewire13.conf\n");

    /* 5. a partition without a Workbench cannot execute the batch file: offer the Workbench disk (nothing existing is replaced) */
    {   static const char *need[] = { "C/Execute", "C/Run", "C/Wait", "C/Stack", "C/Echo", "C/Failat", "C/Assign", "L/Disk-Validator", 0 }; int i, missing = 0;
        for (i = 0; need[i]; i++) { join(p, target, need[i], sizeof p); if (!exists(p)) { if (!missing) { out("\nAuf "); out(target); out(" fehlt:"); } out(" "); out(need[i]); missing++; } }
        if (clock) { join(p, target, "C/SetClock", sizeof p); if (!exists(p)) { if (!missing) { out("\nAuf "); out(target); out(" fehlt:"); } out(" C/SetClock"); missing++; } }
        if (keymap[0]) { join(p, target, "System/SetMap", sizeof p); if (!exists(p)) { if (!missing) { out("\nAuf "); out(target); out(" fehlt:"); } out(" System/SetMap"); missing++; } }
        if (missing) {
            out("\nOhne diese Workbench-Kommandos laeuft StartTachyon nicht.\n");
            if (yes("Von der Workbench-1.3-Diskette nach DH0: kopieren? [j] ", 1) && wait_volume("Workbench-1.3-Diskette", WB_VOLUME, src, sizeof src)) {
                static const char *dirs[] = { "C", "L", "Libs", "Devs", "S", "System", "Prefs", "Utilities", 0 };   /* no Fonts: Tachyon draws its own, topaz is in ROM */
                out("Kopiere von "); out(src); out(" (nur Fehlendes)\n"); skipped = 0; n = 0;
                for (i = 0; dirs[i]; i++) {
                    join(p, src, dirs[i], sizeof p); join(q, target, dirs[i], sizeof q);
                    if (!exists(p)) continue;
                    out(" "); out(dirs[i]);
                    n += copy_tree(p, q, seq(dirs[i], "S") ? "Startup-Sequence" : 0, 0);   /* the disk's Startup-Sequence is not ours to install */
                }
                out("\n "); outn((ULONG)n); out(" Dateien kopiert, "); outn((ULONG)skipped); out(" schon vorhanden.\n");
            } else out("Dann spaeter von Hand nachholen.\n");
        } else out("Workbench-Kommandos sind da.\n");
    }
    /* 6. the keymap file into the directory (DEVS: points there while StartTachyon runs) */
    if (keymap[0]) {
        join(p, dir, "Devs/Keymaps", sizeof p); mkdir_p(p);
        join(q, dir, "Devs/Keymaps/", sizeof q); scat(q, keymap, sizeof q);
        if (!exists(q)) {
            join(p, target, "Devs/Keymaps/", sizeof p); scat(p, keymap, sizeof p);
            if (exists(p)) { if (copy_file(p, q)) { out("Keymap "); out(keymap); out(" aus DEVS:Keymaps uebernommen.\n"); } }
            else if (wait_volume("Extras-1.3-Diskette (Devs/Keymaps)", EXTRAS_VOLUME, src, sizeof src)) {
                join(p, src, "Devs/Keymaps/", sizeof p); scat(p, keymap, sizeof p);
                if (copy_file(p, q)) { out("Keymap "); out(keymap); out(" kopiert.\n"); }
                else out("Keymap nicht gefunden - bis dahin US-Belegung.\n");
            } else out("Ohne die Datei bleibt es bei der US-Belegung.\n");
        }
    }

    /* install.log in the directory: what was chosen (support), and the marker the release test waits for */
    scpy(text, "Tachyon-Setup: dir=", sizeof text); scat(text, dir, sizeof text); scat(text, " device=", sizeof text); scat(text, adapter, sizeof text);
    scat(text, dhcp ? " dhcp=1" : " dhcp=0 ip=", sizeof text); if (!dhcp) scat(text, ip, sizeof text);
    scat(text, " keymap=", sizeof text); scat(text, keymap[0] ? keymap : "-", sizeof text); scat(text, clock ? " clock=1" : " clock=0", sizeof text);
    scat(text, kind == 4 ? " emulator=1" : "", sizeof text);
    scat(text, " errors=", sizeof text); { char e[12]; int i = 11; ULONG v = (ULONG)errors; e[i] = 0; do { e[--i] = (char)('0' + v % 10); v /= 10; } while (v); scat(text, e + i, sizeof text); }
    scat(text, "\n", sizeof text); scat(text, errlog, sizeof text);
    join(p, dir, "install.log", sizeof p); write_text(p, text);
    out("\n===========================================================\n");
    if (errors) { out("Fertig mit "); outn((ULONG)errors); out(" Fehlern (siehe oben).\n"); } else out("Fertig.\n");
    out("Starten:  execute "); out(dir); out("/StartTachyon\n");
    out("(die Zeile darf in die eigene Startup-Sequence, vor LoadWB)\n");
    out("Erster Start: Maus bewegen (Zufall), dann QR-Code scannen\n");
    out("scannen (Einstellungen > Verknuepfte Geraete). F1 = Tasten.\n");
    if (!unattended) { out("Return beendet das Setup.\n"); ask("", b, sizeof b); }
    FreeMem(copybuf, COPYBUF);
    if (owncon) Close(owncon);
    CloseLibrary((struct Library *)DOSBase);
    return errors ? 5 : 0;
}
