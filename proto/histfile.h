/*
 * Tachyon - SYS:tachyon.history, the local chat history on disk (docs/SIGNAL.md 7.3): what the phone's bootstrap
 * delivered (proto/histsync.h), loaded into the chat interface at every start. A record stream so that later sessions
 * can APPEND the lines sent and received live without rewriting the file:
 *
 *   byte 0        HF_VERSION (1)
 *   records       u8 type, u16 len (big-endian, of the payload), payload
 *     type 1 chat     u32 last_ts, u8 flags (bit 0 group, bit 1 archived, bits 2-3 name source HS_NAME_*), u8 jid_len, jid,
 *                     u8 alt_len, alt, u8 name_len, name              - the n-th chat record has index n (0-based)
 *     type 2 message  u16 chat index, u32 ts, u8 flags (bit 0 from me, bits 1-2 kind HS_KIND_*, bit 3 own message: status
 *                     in bits 4-6), u8 len, text (UTF-8, no NUL)
 *   An unknown type is skipped by its length; a record cut short by a crash ends the file (what came before it stands).
 *   No global checksum (appending must stay a plain Write). Written as .tmp + Rename like the session record.
 * Freestanding C, 32-bit arithmetic, no allocation.
 */
#ifndef TACHYON_HISTFILE_H
#define TACHYON_HISTFILE_H
#include <stdint.h>
#include "histsync.h"

#define HF_VERSION 1
#define HF_REC_CHAT 1
#define HF_REC_MSG  2
#define HF_CHAT_MAX (3 + 4 + 1 + 1 + HS_JID_MAX + 1 + HS_USER_MAX + 1 + HS_NAME_MAX)   /* a chat record, with header */
#define HF_MSG_MAX  (3 + 2 + 4 + 1 + 1 + HS_TEXT_MAX)
#define HF_ALL_MAX  (1 + HS_MAX_CHATS * (HF_CHAT_MAX + HS_MSGS_PER_CHAT * HF_MSG_MAX))    /* 31 937 bytes for a full result */

uint32_t hf_header(uint8_t *out, uint32_t cap);                                           /* the version byte; bytes written, 0 = no room */
uint32_t hf_chat_record(uint8_t *out, uint32_t cap, const hs_chat *c);
uint32_t hf_msg_record(uint8_t *out, uint32_t cap, uint32_t chat_idx, const hs_msg *m);
uint32_t hf_write_all(uint8_t *out, uint32_t cap, const hs_result *r);                    /* header + every chat with its messages */

typedef struct hf_reader {
    void *ctx;
    /* return 0 to stop reading */
    int (*chat)(void *ctx, uint32_t idx, const char *jid, const char *alt, const char *name, uint32_t last_ts, int is_group, int archived, int name_src);
    int (*msg)(void *ctx, uint32_t chat_idx, uint32_t ts, int from_me, int kind, const char *text, uint32_t len);
} hf_reader;
/* walks the file; returns the number of records delivered, -1 = not a history file (version) */
int hf_read(const uint8_t *in, uint32_t len, const hf_reader *rd);

#endif
