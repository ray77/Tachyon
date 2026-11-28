/* ui/sound.h - one 8-bit sample on one Paula channel through audio.device (Kickstart 1.3), for the notification
 * sound of the chat interface. Freestanding: no libc, no devices/audio.h (the vbcc kick13 target ships none).
 *
 * The sample lives in Chip RAM (Paula reads it by DMA) and is played asynchronously (SendIO); a play request while
 * the previous one still sounds is dropped. snd_open allocates any one of the four channels with ADIOF_NOWAIT, so a
 * machine whose channels are all taken simply stays silent. */
#ifndef TACHYON_UI_SOUND_H
#define TACHYON_UI_SOUND_H
#include <exec/types.h>
#include <stdint.h>

int  snd_open(void);                                   /* 0 = a channel is ours; <0 = no audio.device / no channel / no signal */
void snd_close(void);                                  /* stops a running sample, frees the channel and the signal */
/* The sample: signed 8-bit PCM in Chip RAM, len even and >= 2, rate in Hz (PAL period = 3546895 / rate).
 * The buffer stays the caller's; it must outlive the last snd_play (snd_close waits for a running write). */
void snd_set_sample(const UBYTE *chip_data, ULONG len, ULONG rate, UWORD volume);
int  snd_play(void);                                   /* 1 = started, 0 = busy or no sample/channel */
int  snd_busy(void);                                   /* 1 while a write is in flight */
void snd_debug(ULONG *size, ULONG *off_data, ULONG *off_period, ULONG *unit, ULONG *key);   /* layout + allocation facts for a self-test */
void snd_set_mode(int mode);                           /* 0 = ADIOF_PERVOL on the write (default), 1 = ADCMD_PERVOL before it */
/* Decimate n signed 8-bit samples by 2^shift into dst (every 2^shift-th sample), scaled by gain256/256 with clamping
 * (256 = unchanged); returns the number written. snd_peak gives the largest magnitude of n samples (for the gain). */
ULONG snd_decimate(UBYTE *dst, const UBYTE *src, ULONG n, int shift, ULONG gain256);
ULONG snd_peak(const UBYTE *src, ULONG n);
LONG  snd_last_error(void);                            /* io_Error of the last completed write (0 = fine), -1 without a channel */

#endif
