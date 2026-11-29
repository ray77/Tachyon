/* Tachyon - WaitReady <file> [seconds]: block until the file exists, at most <seconds> (default 120). StartTachyon uses it
 * twice (docs/RELEASE.md 3): "WaitReady Tachyon:ready" between "run Tachyon:Tachyon" and the start of TheWire13 - the
 * stack sizes its pools from the memory that is free when it starts, and a fixed "wait 10" lost the race whenever the
 * 460 KB client took longer to load from an OFS hard disk (the stack then took 1.9 MB and the client died with "no
 * memory for the receive buffers") - and "WaitReady Tachyon:netready" before mini_ntp: TheWire13 takes every free byte
 * at start, so the client holds a reserve while the stack starts and frees it, writing netready, once the stack
 * answers; only then can mini_ntp (or any other command) be loaded. Kickstart 1.3 batch files cannot loop, hence this
 * helper. Returns 0 when the file appeared, 5 when it did not (StartTachyon runs with failat 21, so the start goes on
 * either way). Freestanding, no C library (bench/amiga/startup.s), Kickstart 1.3. */
#include <exec/types.h>
#include <exec/execbase.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/exec.h>
#include <proto/dos.h>

struct ExecBase *SysBase; struct DosLibrary *DOSBase;
extern char *cmdline; extern ULONG cmdlen;   /* bench/amiga/startup.s: the CLI command line */

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void out(BPTR con, const char *s) { if (con) Write(con, (APTR)s, slen(s)); }

int main(void)
{
    struct Process *pr; APTR oldwin; BPTR con, l; ULONG i, n, secs = 120, polls; char name[64];
    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 0);
    if (!DOSBase) return 20;
    con = Output();
    /* arguments: the file name, optionally the seconds */
    i = 0; n = cmdlen; if (!cmdline) n = 0;
    while (i < n && cmdline[i] == ' ') i++;
    { int k = 0; while (i < n && cmdline[i] > ' ' && k < 63) name[k++] = cmdline[i++]; name[k] = 0; }
    while (i < n && cmdline[i] == ' ') i++;
    if (i < n && cmdline[i] >= '0' && cmdline[i] <= '9') { secs = 0; while (i < n && cmdline[i] >= '0' && cmdline[i] <= '9') secs = secs * 10 + (ULONG)(cmdline[i++] - '0'); }
    if (!name[0]) { out(con, "WaitReady <Datei> [Sekunden]\n"); CloseLibrary((struct Library *)DOSBase); return 5; }
    pr = (struct Process *)FindTask(0); oldwin = pr->pr_WindowPtr; pr->pr_WindowPtr = (APTR)-1;   /* no requesters */
    polls = secs * 2;
    for (i = 0; i < polls; i++) {                                                                 /* 0.5 s per poll */
        if ((l = Lock((STRPTR)name, SHARED_LOCK)) != 0) { UnLock(l); break; }
        Delay(25);
        if ((i & 15) == 15) out(con, ".");                                                        /* a dot every 8 s */
    }
    pr->pr_WindowPtr = oldwin;
    if (i < polls) { out(con, name); out(con, " ist da.\n"); }
    else { out(con, name); out(con, " kam nicht - weiter.\n"); }
    CloseLibrary((struct Library *)DOSBase);
    return i < polls ? 0 : 5;
}
