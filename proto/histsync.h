/*
 * Tachyon - the phone's history bootstrap (docs/SIGNAL.md 7): a streaming protobuf parser for whatsmeow's HistorySync
 * that keeps, in a fixed 30 KB result, the HS_MAX_CHATS most recent conversations with their names and the
 * HS_MSGS_PER_CHAT newest text messages each, while the 555 KB of protobuf stream past it 32 KiB at a time
 * (wa_inflate_stream's sink). Nothing of the stream is held: nested message lengths are tracked as "end offset per
 * level" on a small stack, unknown fields are skipped, strings are captured into bounded buffers and cut at a UTF-8
 * code point. Freestanding C, 32-bit arithmetic, no allocation (the caller owns hs_parser and hs_result).
 *
 * Field numbers (verbatim from tulir/whatsmeow, 2026-11-28; the full list is in the side-session note histsync-proto-fields.md):
 *   waE2E.Message: 1 conversation  6 extendedTextMessage{1 text}  12 protocolMessage{2 type, 6 historySyncNotification}
 *                  3 imageMessage 9 videoMessage 8 audioMessage 7 documentMessage 26 stickerMessage 4 contactMessage
 *                  5 locationMessage 46 reactionMessage 31 deviceSentMessage{1 destinationJID, 2 message}
 *   ProtocolMessage.Type HISTORY_SYNC_NOTIFICATION = 5
 *   HistorySyncNotification: 6 syncType (INITIAL_BOOTSTRAP = 0)  11 initialHistBootstrapInlinePayload (zlib HistorySync)
 *   HistorySync: 1 syncType  2 conversations (Conversation)  7 pushnames (Pushname)  15 phoneNumberToLidMappings
 *   Conversation: 1 ID  2 messages (HistorySyncMsg)  5 lastMsgTimestamp  12 conversationTimestamp  13 name  16 archived
 *                 38 displayName  39 pnJID  42 lidJID
 *   HistorySyncMsg: 1 message (WebMessageInfo)      Pushname: 1 ID  2 pushname
 *   WebMessageInfo: 1 key (MessageKey)  2 message (Message)  3 messageTimestamp  5 participant  19 pushName  24 messageStubType
 *   MessageKey: 1 remoteJID  2 fromMe  3 ID
 */
#ifndef TACHYON_HISTSYNC_H
#define TACHYON_HISTSYNC_H
#include <stdint.h>

#define HS_MAX_CHATS     32
#define HS_MSGS_PER_CHAT 5
#define HS_TEXT_MAX      160      /* UTF-8 bytes of a text kept (ui/gui.h GUI_TEXT_MAX is 500; the list shows one line) */
#define HS_JID_MAX       48       /* "<number>@s.whatsapp.net", "<id>@g.us", "<lid>@lid", with NUL */
#define HS_USER_MAX      24       /* digits of a number or a LID, with NUL */
#define HS_NAME_MAX      40       /* UTF-8 bytes of a name (ui/gui.h GUI_NAME_MAX is 24 Latin-1 characters) */

#define HS_KIND_TEXT  0           /* text is the message (conversation / extendedTextMessage.text) */
#define HS_KIND_MEDIA 1           /* text is a placeholder: "[Bild]", "[Video]", "[Sprachnachricht]", "[Dokument]", "[Sticker]", "[Kontakt]", "[Standort]" */
#define HS_NAME_NONE 0            /* name[] is empty: the GUI shows the number */
#define HS_NAME_NAME 1            /* Conversation.name (a contact's name, a group's subject) */
#define HS_NAME_DISPLAY 2         /* Conversation.displayName */
#define HS_NAME_PUSH 3            /* the sender's pushname from HistorySync.pushnames */

typedef struct hs_msg { uint32_t ts; uint8_t from_me, kind, len; char text[HS_TEXT_MAX + 1]; } hs_msg;
typedef struct hs_chat {
    char jid[HS_JID_MAX];         /* the chat as the GUI knows it: the phone number form when the conversation named one (pnJID), else its ID */
    char alt[HS_USER_MAX];        /* the device's other address (LID user for a number, number for a LID) or "" */
    char name[HS_NAME_MAX + 1];
    uint32_t last_ts;             /* seconds since 1970: max(lastMsgTimestamp, conversationTimestamp, newest kept message) */
    uint8_t n, is_group, name_src, archived;
    hs_msg m[HS_MSGS_PER_CHAT];   /* ascending by time */
} hs_chat;
typedef struct hs_result {
    uint32_t n_chats, conversations_seen, chats_dropped, chats_empty, messages_seen, messages_kept, pushnames_seen, pushnames_used, sync_type;
    hs_chat chat[HS_MAX_CHATS];
} hs_result;

#define HS_DEPTH 8
typedef struct hs_parser {
    hs_result *r;
    uint32_t off;                 /* stream bytes consumed */
    int state, error;             /* error: HS_ERR_* once set, feeding stops */
    uint32_t acc, shift;          /* varint under construction */
    uint32_t field, wire;
    uint32_t skip_left;           /* ST_SKIP / ST_CAPTURE: bytes of the field left */
    char *cap_dst; uint32_t cap_cap, cap_got, cap_total; uint8_t *cap_len;   /* capture target: buffer, its capacity (incl. NUL), bytes stored, bytes of the field, where to store the length */
    uint32_t depth; struct { uint32_t end; uint8_t kind; } lvl[HS_DEPTH];
    /* the conversation being read */
    hs_chat cur; char cur_id[HS_JID_MAX], cur_pn[HS_JID_MAX], cur_lid[HS_JID_MAX]; uint8_t cur_name_src;
    /* the message being read */
    struct { uint32_t ts; uint8_t from_me, has_text, kind, stub, skip; char text[HS_TEXT_MAX + 1]; uint8_t len; } msg;
    uint32_t msg_depth;
    uint32_t seq[HS_MSGS_PER_CHAT], nseq;   /* stream order of the current conversation's kept messages (ties in ts) */
    /* the pushname entry being read */
    char pn_id[HS_JID_MAX], pn_name[HS_NAME_MAX + 1];
} hs_parser;

enum { HS_OK = 0, HS_ERR_VARINT, HS_ERR_WIRE, HS_ERR_LENGTH, HS_ERR_TRUNCATED, HS_ERR_SINK };

void hs_init(hs_parser *p, hs_result *r);
int  hs_feed(hs_parser *p, const uint8_t *data, uint32_t n);      /* 1 = ok, 0 = malformed (p->error); usable as a wa_inflate_sink via hs_sink */
int  hs_sink(void *ctx, const uint8_t *data, uint32_t n);        /* wa_inflate_sink over an hs_parser */
int  hs_finish(hs_parser *p);                                     /* the stream ended: 1 = complete (every message closed), 0 = truncated / error */
const char *hs_errstr(int e);

/* the outer message (the decrypted, unpadded waE2E.Message of the <enc> stanza): 1 if it is a
 * protocolMessage{type HISTORY_SYNC_NOTIFICATION} with an inline payload; *payload and *plen then point at the zlib stream
 * inside `msg`, *sync_type at HistorySyncNotification.syncType. Also looks through deviceSentMessage. *proto_type
 * receives ProtocolMessage.type (or -1 when it is not a protocol message) for the log. */
int  hs_find_payload(const uint8_t *msg, uint32_t len, const uint8_t **payload, uint32_t *plen, uint32_t *sync_type, int *proto_type);

#endif
