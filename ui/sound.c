/* ui/sound.c - see sound.h. audio.device as of Kickstart 1.3: OpenDevice performs the channel allocation
 * (ioa_Data = allocation map, ioa_Length = its size, ln_Pri = precedence), CMD_WRITE plays ioa_Length bytes from
 * ioa_Data ioa_Cycles times, ADIOF_PERVOL takes period and volume from the request. CloseDevice frees the channel. */
#include <exec/types.h>
#include <exec/io.h>
#include <exec/ports.h>
#include <exec/nodes.h>
#include <proto/exec.h>
#include <proto/alib.h>                      /* BeginIO: an inline jsr through io_Device, no amiga.lib */
#include "sound.h"

/* devices/audio.h, the part we use. struct IOAudio embeds a plain struct IORequest (32 bytes: Message, Device, Unit,
 * Command, Flags, Error), NOT an IOStdReq: with the 48-byte IOStdReq every field below sat 16 bytes too far and
 * audio.device read key, data, length and period from our io_Actual/io_Length/io_Data (live runs 18/19: a write
 * "finished" after 60 ms, one stray noise).
 * The write goes out with BeginIO, not SendIO: exec's SendIO clears io_Flags before it calls the device, which
 * drops ADIOF_PERVOL, and the sample then plays at whatever period the channel had (offline self-test: 11024 bytes
 * at 11025 Hz "done" after 500 ms instead of 1000, the same for 5512 Hz). */
struct snd_IOAudio {
    struct IORequest ioa_Request;
    UWORD  ioa_AllocKey;
    UBYTE *ioa_Data;
    ULONG  ioa_Length;
    UWORD  ioa_Period;
    UWORD  ioa_Volume;
    UWORD  ioa_Cycles;
    struct Message ioa_WriteMsg;
};
#define SND_ADIOF_PERVOL  0x10               /* ADIOB_PERVOL = 4 */
#define SND_ADIOF_NOWAIT  0x20               /* ADIOB_NOWAIT = 5: fail instead of waiting for a channel */
#define SND_PAL_CLOCK     3546895UL
#define SND_ADCMD_PERVOL  35                 /* devices/audio.h: set period and volume of the channel */
static int snd_mode;                             /* 0 = ADIOF_PERVOL on the write, 1 = ADCMD_PERVOL first */
void snd_set_mode(int m) { snd_mode = m; }

static struct MsgPort      snd_port;
static struct snd_IOAudio  snd_req;
static UBYTE               snd_map[4] = { 1, 2, 4, 8 };   /* any single channel */
static int                 snd_have, snd_inflight;
static const UBYTE        *snd_data;
static ULONG               snd_len;
static UWORD               snd_period, snd_volume;

int snd_open(void)
{
    LONG sig;
    if (snd_have) return 0;
    sig = AllocSignal(-1);
    if (sig < 0) return -1;
    snd_port.mp_Node.ln_Type = NT_MSGPORT; snd_port.mp_Flags = PA_SIGNAL;
    snd_port.mp_SigBit = (UBYTE)sig; snd_port.mp_SigTask = FindTask(0);
    snd_port.mp_MsgList.lh_Head = (struct Node *)&snd_port.mp_MsgList.lh_Tail;
    snd_port.mp_MsgList.lh_Tail = 0;
    snd_port.mp_MsgList.lh_TailPred = (struct Node *)&snd_port.mp_MsgList.lh_Head;
    snd_req.ioa_Request.io_Message.mn_ReplyPort = &snd_port;
    snd_req.ioa_Request.io_Message.mn_Length = sizeof snd_req;
    snd_req.ioa_Request.io_Message.mn_Node.ln_Type = NT_REPLYMSG;
    snd_req.ioa_Request.io_Message.mn_Node.ln_Pri = 0;     /* precedence: an ordinary sound, any program may steal the channel */
    snd_req.ioa_Request.io_Flags = SND_ADIOF_NOWAIT;
    snd_req.ioa_AllocKey = 0;
    snd_req.ioa_Data = snd_map; snd_req.ioa_Length = sizeof snd_map;
    if (OpenDevice((STRPTR)"audio.device", 0, (struct IORequest *)&snd_req, 0) != 0) {
        FreeSignal(sig); snd_port.mp_SigTask = 0; return -2;
    }
    snd_have = 1; snd_inflight = 0;
    return 0;
}

void snd_set_sample(const UBYTE *chip_data, ULONG len, ULONG rate, UWORD volume)
{
    snd_data = chip_data; snd_len = len & ~1UL;
    snd_period = rate ? (UWORD)(SND_PAL_CLOCK / rate) : 0;
    snd_volume = volume > 64 ? 64 : volume;
}

int snd_busy(void)
{
    if (!snd_have || !snd_inflight) return 0;
    if (CheckIO((struct IORequest *)&snd_req)) { WaitIO((struct IORequest *)&snd_req); snd_inflight = 0; return 0; }
    return 1;
}

int snd_play(void)
{
    if (!snd_have || !snd_data || snd_len < 2 || !snd_period) return 0;
    if (snd_busy()) return 0;
    if (snd_mode == 1) {                                                 /* set period/volume with their own command, synchronously */
        snd_req.ioa_Request.io_Command = SND_ADCMD_PERVOL;
        snd_req.ioa_Request.io_Flags = 0;
        snd_req.ioa_Period = snd_period; snd_req.ioa_Volume = snd_volume;
        DoIO((struct IORequest *)&snd_req);
    }
    snd_req.ioa_Request.io_Command = CMD_WRITE;
    snd_req.ioa_Request.io_Flags = SND_ADIOF_PERVOL;
    snd_req.ioa_Data = (UBYTE *)snd_data; snd_req.ioa_Length = snd_len;
    snd_req.ioa_Period = snd_period; snd_req.ioa_Volume = snd_volume; snd_req.ioa_Cycles = 1;
    snd_req.ioa_Request.io_Message.mn_Node.ln_Type = NT_MESSAGE;
    BeginIO((struct IORequest *)&snd_req);                               /* keeps io_Flags; the reply arrives at snd_port */
    snd_inflight = 1;
    return 1;
}

void snd_close(void)
{
    if (!snd_have) return;
    if (snd_inflight) { AbortIO((struct IORequest *)&snd_req); WaitIO((struct IORequest *)&snd_req); snd_inflight = 0; }
    CloseDevice((struct IORequest *)&snd_req);
    if (snd_port.mp_SigTask) { FreeSignal((LONG)snd_port.mp_SigBit); snd_port.mp_SigTask = 0; }
    snd_have = 0; snd_data = 0;
}

ULONG snd_decimate(UBYTE *dst, const UBYTE *src, ULONG n, int shift, ULONG gain256)
{
    ULONG i, o = 0, step = 1UL << shift;
    for (i = 0; i < n; i += step) {
        LONG v = (LONG)(BYTE)src[i];
        if (gain256 != 256) {                                           /* fixed point 8.8, clamped to the 8-bit range */
            LONG m = v < 0 ? -v : v;
            m = (LONG)(((ULONG)m * gain256) >> 8);
            if (m > 127) m = 127;
            v = v < 0 ? -m : m;
        }
        dst[o++] = (UBYTE)(BYTE)v;
    }
    return o;
}

ULONG snd_peak(const UBYTE *src, ULONG n)
{
    ULONG i, peak = 0;
    for (i = 0; i < n; i++) { LONG v = (LONG)(BYTE)src[i]; if (v < 0) v = -v; if ((ULONG)v > peak) peak = (ULONG)v; }
    return peak;
}

LONG snd_last_error(void) { return snd_have ? (LONG)snd_req.ioa_Request.io_Error : -1; }

void snd_debug(ULONG *size, ULONG *off_data, ULONG *off_period, ULONG *unit, ULONG *key)
{
    *size = sizeof snd_req;
    *off_data = (ULONG)((UBYTE *)&snd_req.ioa_Data - (UBYTE *)&snd_req);
    *off_period = (ULONG)((UBYTE *)&snd_req.ioa_Period - (UBYTE *)&snd_req);
    *unit = (ULONG)snd_req.ioa_Request.io_Unit;
    *key = snd_req.ioa_AllocKey;
}
