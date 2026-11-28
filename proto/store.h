/*
 * Tachyon - the local store (docs/STORE.md): what this device itself has seen, kept on SYS: across starts so the
 * chat list stands with names and the last lines before the login.
 *
 * Two files. SYS:tachyon.chats is a small record file (one fixed record per chat: both addresses, display name and
 * its source, time of the last message, unread count, the offsets and statuses of the last STORE_TAIL messages),
 * written whole and atomically (.tmp + rename) by the caller's io.replace. SYS:tachyon.msgs is an append-only log
 * of message records with a length prefix; nothing in it is ever rewritten (a status change lives in the chat
 * record's tail entry, which is all that is ever shown again). Loading reads the chats file and the last bytes of
 * the log once, then at most STORE_TAIL seeks per chat for older references - never the whole log.
 *
 * The module does no I/O of its own and never writes by itself: store_add/store_chat_name only change memory,
 * store_flush (called by the glue in idle time) appends the buffered records and rewrites the chats file when
 * something changed. Freestanding, 32-bit arithmetic, no libc.
 */
#ifndef TACHYON_STORE_H
#define TACHYON_STORE_H
#include <stdint.h>

#define STORE_CHATS_MAX 32                        /* as the chat list (GUI_MAX_CHATS); a 33rd chat evicts the oldest */
#define STORE_TAIL      8                         /* messages per chat whose offsets the chat record keeps */
#define STORE_TEXT_MAX  500                       /* bytes of UTF-8 per message (GUI_TEXT_MAX), cut at a code point */
#define STORE_USER_MAX  24                        /* phone number / LID user part / group id digits, with NUL */
#define STORE_NAME_MAX  40                        /* display name bytes UTF-8, without NUL */
#define STORE_BUF       2048                      /* pending log appends between two flushes */

#define STORE_FILE_CHATS 0                        /* io file ids */
#define STORE_FILE_MSGS  1

/* message record flags (log byte 1) and tail status */
#define STORE_SRC_LOCAL     0                     /* seen by this device */
#define STORE_SRC_BOOTSTRAP 1                     /* a history sync from the phone (not built; reserved) */
#define STORE_SRC_ONDEMAND  2                     /* later on-demand history sync */
#define STORE_KIND_TEXT  0
#define STORE_KIND_MEDIA 1                        /* text is a placeholder ("[Bild]") */
#define STORE_ST_PENDING   0                      /* as GUI_ST_* */
#define STORE_ST_SENT      1
#define STORE_ST_DELIVERED 2
#define STORE_ST_READ      3
#define STORE_ST_FAILED    4

/* name sources, higher wins: a pushname never overwrites an address-book name */
#define STORE_NAME_NONE    0
#define STORE_NAME_PUSH    1                      /* notify attribute of a message */
#define STORE_NAME_SYNC    2                      /* history sync conversation name / displayName */
#define STORE_NAME_CONTACT 3                      /* address book (app state contact action) */

#define STORE_FLAG_GROUP    1
#define STORE_FLAG_ARCHIVED 2
#define STORE_FLAG_NAMEONLY 4                     /* after store_wipe: only the addresses and the name are kept, no chat (not listed) */

#define STORE_OK          0
#define STORE_ERR_IO     -1
#define STORE_ERR_FORMAT -2                       /* chats file: magic, version, size or checksum wrong; nothing loaded */
#define STORE_ERR_ARG    -3

/* chats file: "TCHT", version, tail, u16 chats, u32 log length, records, u32 FNV-1a over everything before it */
#define STORE_VERSION   1
#define STORE_HDR_SIZE  12
#define STORE_REC_SIZE  (STORE_USER_MAX * 2 + STORE_NAME_MAX + 1 + 1 + 1 + 2 + 4 + 1 + STORE_TAIL * 5)   /* 138 */
#define STORE_IMG_MAX   (STORE_HDR_SIZE + STORE_CHATS_MAX * STORE_REC_SIZE + 4)                         /* 4432 */
/* log record: 0xA5, flags (bit0 from_me, bits1-2 source, bit3 kind, bits4-6 status when written), u32 ts, u16 len, text */
#define STORE_MSG_HDR   8
#define STORE_MSG_MAGIC 0xA5

typedef struct store_io {
    void *ctx;
    int32_t (*size)(void *ctx, int file);                                        /* bytes, -1 when the file is missing */
    int32_t (*read)(void *ctx, int file, uint32_t off, void *buf, uint32_t n);   /* bytes read (short at the end), < 0 error */
    int (*append)(void *ctx, int file, const void *buf, uint32_t n);             /* 0 ok */
    int (*replace)(void *ctx, int file, const void *buf, uint32_t n);            /* whole file, atomically; 0 ok */
} store_io;

typedef struct store_ref { uint32_t off; uint8_t status; } store_ref;
typedef struct store_chat {
    char user[STORE_USER_MAX];                    /* phone number digits, or the group id; empty when only the LID is known */
    char lid[STORE_USER_MAX];                     /* LID user part, empty when unknown */
    char name[STORE_NAME_MAX + 1];
    uint8_t name_src, flags, n_tail, used;
    uint16_t unread;
    uint32_t last_ts;
    store_ref tail[STORE_TAIL];                   /* oldest first */
} store_chat;

typedef struct store {
    const store_io *io;
    uint32_t log_len;                             /* the log's length including buffered appends */
    uint16_t n, buf_len;
    uint8_t dirty, log_truncated;                 /* log_truncated: the log was shorter than the chats file recorded */
    store_chat chat[STORE_CHATS_MAX];
    uint8_t buf[STORE_BUF];
    uint8_t img[STORE_IMG_MAX];
    /* counters for the log line */
    uint32_t appended, flushes, chats_written, refs_dropped, loaded, seeks, bad_refs;
} store;

int  store_open(store *s, const store_io *io);                     /* loads the chats file: chats loaded (>= 0) or STORE_ERR_* (store empty) */
int  store_chat_find(const store *s, const char *user, const char *lid);         /* by either address; -1 */
int  store_chat_get(store *s, const char *user, const char *lid, int is_group);  /* find (learning a missing address) or create */
int  store_chat_name(store *s, int c, const char *name, int src);  /* 1 when the name changed (src >= the current source) */
void store_chat_unread(store *s, int c, uint16_t unread);
int  store_chat_jid(const store *s, int c, char *jid, uint32_t cap);             /* "<user>@s.whatsapp.net" / "<id>@g.us" / "<lid>@lid" */
/* a message: appended to the buffer (a full buffer is flushed to the log first), its tail entry made; *ref = log offset */
int  store_add(store *s, int c, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len, uint32_t *ref);
int  store_set_status(store *s, int c, uint32_t ref, int status); /* 1 when the message is still in the tail */
int  store_flush(store *s);                                        /* appends, then the chats file if dirty; 0 ok */
int  store_dirty(const store *s);                                  /* something waits for a flush */
/* "Alle Chats löschen, Namen bleiben": the log is emptied (io.replace, 0 bytes), chat records with a name stay as name-only
 * entries (addresses, name and its source, group flag; no tail, last time and unread 0, STORE_FLAG_NAMEONLY), records without
 * a name go; then the chats image is written. store_chat_get revives a name-only chat on its next message (flag cleared, the
 * name is there at once); store_load_tail skips them. STORE_OK / STORE_ERR_IO (memory is reset either way). */
int  store_wipe(store *s);
int  store_chat_nameonly(const store *s, int c);                   /* 1: a wiped chat that only keeps its name (not for the list) */
/* the tail messages of every chat, oldest first per chat, in chat index order; scratch holds the log's last bytes
 * (one read; 16-32 KB covers the recent ones), older references cost one read each. Call before adding messages.
 * The callback RETURNS 1 TO CONTINUE and 0 to stop the load (the return value of store_load_tail then counts the
 * messages delivered so far, this one included) - a glue that returns 0 by habit gets exactly one message. */
typedef int (*store_msg_cb)(void *ctx, int chat, uint32_t ref, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len);
int  store_load_tail(store *s, uint8_t *scratch, uint32_t scratch_len, store_msg_cb cb, void *ctx);
const char *store_errstr(int e);

#endif
