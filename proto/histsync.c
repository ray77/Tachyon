/* streaming HistorySync parser (see histsync.h) */
#include "histsync.h"
#include "pb.h"

enum { ST_TAG, ST_VARINT, ST_LEN, ST_SKIP, ST_CAPTURE };
enum { K_HS, K_CONV, K_HSMSG, K_WMI, K_KEY, K_MSG, K_EXT, K_DSM, K_PUSH };

static void hs_zero(void *p, uint32_t n) { uint8_t *d = (uint8_t *)p; while (n--) *d++ = 0; }
static uint32_t hs_slen(const char *s) { uint32_t n = 0; while (s[n]) n++; return n; }
static void hs_scpy(char *d, const char *s, uint32_t cap) { uint32_t i = 0; while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0; }
static int hs_seq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int ends_with(const char *s, const char *suf) { uint32_t n = hs_slen(s), m = hs_slen(suf); return n >= m && hs_seq(s + n - m, suf); }
/* the part before '@' */
static void user_of(char *d, uint32_t cap, const char *jid) { uint32_t i = 0; while (jid[i] && jid[i] != '@' && i + 1 < cap) { d[i] = jid[i]; i++; } d[i] = 0; }

const char *hs_errstr(int e)
{
    switch (e) {
    case HS_OK: return "ok";
    case HS_ERR_VARINT: return "varint too long";
    case HS_ERR_WIRE: return "unknown wire type";
    case HS_ERR_LENGTH: return "field runs past its message";
    case HS_ERR_TRUNCATED: return "stream ends inside a message";
    case HS_ERR_SINK: return "parser stopped";
    default: return "?";
    }
}

void hs_init(hs_parser *p, hs_result *r)
{
    hs_zero(p, sizeof *p); hs_zero(r, sizeof *r);
    p->r = r; p->state = ST_TAG;
    p->depth = 1; p->lvl[0].end = 0xffffffffu; p->lvl[0].kind = K_HS;      /* the HistorySync itself has no length prefix */
}

/* ---- what is kept ---------------------------------------------------------------------------------------------- */
/* a finished WebMessageInfo: into the current conversation's HS_MSGS_PER_CHAT newest, ascending by time */
static void keep_message(hs_parser *p)
{
    hs_chat *c = &p->cur; uint32_t i, slot; hs_msg *m;
    p->r->messages_seen++;
    if (!p->msg.has_text || p->msg.stub || p->msg.skip) return;
    /* the kept five sit in slots in stream order; sort_kept() orders them by time once the conversation ends
     * (shifting 170-byte structs for each of 3000 messages cost seconds on the 68000) */
    if (c->n < HS_MSGS_PER_CHAT) slot = c->n++;
    else {
        slot = 0;
        for (i = 1; i < HS_MSGS_PER_CHAT; i++) if (c->m[i].ts < c->m[slot].ts || (c->m[i].ts == c->m[slot].ts && p->seq[i] < p->seq[slot])) slot = i;
        if (p->msg.ts < c->m[slot].ts) return;                         /* older than the oldest kept */
    }
    m = &c->m[slot]; p->seq[slot] = p->nseq++; p->r->messages_kept++;
    m->ts = p->msg.ts; m->from_me = p->msg.from_me; m->kind = p->msg.kind; m->len = p->msg.len;
    for (i = 0; i <= p->msg.len; i++) m->text[i] = p->msg.text[i];
}
/* the kept messages by time, equal timestamps in stream order (insertion sort on at most five) */
static void sort_kept(hs_parser *p)
{
    hs_chat *c = &p->cur; uint32_t i, j;
    for (i = 1; i < c->n; i++) {
        hs_msg t = c->m[i]; uint32_t ts = p->seq[i];
        for (j = i; j > 0 && (c->m[j - 1].ts > t.ts || (c->m[j - 1].ts == t.ts && p->seq[j - 1] > ts)); j--) { c->m[j] = c->m[j - 1]; p->seq[j] = p->seq[j - 1]; }
        c->m[j] = t; p->seq[j] = ts;
    }
}

/* a finished Conversation: resolve its addresses and name, then into the result (the newest HS_MAX_CHATS by last_ts) */
static void keep_conversation(hs_parser *p)
{
    hs_result *r = p->r; hs_chat *c = &p->cur; uint32_t i, oldest = 0;
    r->conversations_seen++;
    sort_kept(p);
    if (ends_with(p->cur_id, "@lid") && p->cur_pn[0]) { hs_scpy(c->jid, p->cur_pn, sizeof c->jid); user_of(c->alt, sizeof c->alt, p->cur_id); }
    else { hs_scpy(c->jid, p->cur_id, sizeof c->jid); if (p->cur_lid[0]) user_of(c->alt, sizeof c->alt, p->cur_lid); }
    c->is_group = ends_with(c->jid, "@g.us");
    c->name_src = p->cur_name_src;
    if (c->n && c->m[c->n - 1].ts > c->last_ts) c->last_ts = c->m[c->n - 1].ts;
    if (!c->jid[0] || c->n == 0) { r->chats_empty++; return; }         /* nothing to show */
    if (r->n_chats < HS_MAX_CHATS) { r->chat[r->n_chats++] = *c; return; }
    for (i = 1; i < r->n_chats; i++) if (r->chat[i].last_ts < r->chat[oldest].last_ts) oldest = i;
    r->chats_dropped++;
    if (c->last_ts > r->chat[oldest].last_ts) r->chat[oldest] = *c;   /* the oldest kept one goes instead */
}

/* a finished Pushname: names a kept 1:1 conversation that has none yet */
static void apply_pushname(hs_parser *p)
{
    hs_result *r = p->r; char user[HS_USER_MAX]; uint32_t i;
    r->pushnames_seen++;
    if (!p->pn_id[0] || !p->pn_name[0]) return;
    user_of(user, sizeof user, p->pn_id);
    for (i = 0; i < r->n_chats; i++) {
        hs_chat *c = &r->chat[i]; char cu[HS_USER_MAX];
        if (c->is_group || c->name_src != HS_NAME_NONE) continue;
        user_of(cu, sizeof cu, c->jid);
        if (hs_seq(c->jid, p->pn_id) || hs_seq(cu, user) || (c->alt[0] && hs_seq(c->alt, user))) { hs_scpy(c->name, p->pn_name, sizeof c->name); c->name_src = HS_NAME_PUSH; r->pushnames_used++; }
    }
}

static void begin(hs_parser *p, int kind)
{
    switch (kind) {
    case K_CONV: hs_zero(&p->cur, sizeof p->cur); p->cur_id[0] = p->cur_pn[0] = p->cur_lid[0] = 0; p->cur_name_src = HS_NAME_NONE; p->nseq = 0; break;
    case K_WMI:  p->msg.ts = 0; p->msg.from_me = p->msg.has_text = p->msg.kind = p->msg.stub = p->msg.skip = p->msg.len = 0; p->msg.text[0] = 0; p->msg_depth = 0; break;   /* not the 170-byte text: 12 770 messages in a bootstrap */
    case K_PUSH: p->pn_id[0] = p->pn_name[0] = 0; break;
    default: break;
    }
}
static void end_level(hs_parser *p, int kind)
{
    switch (kind) {
    case K_WMI:  keep_message(p); break;
    case K_CONV: keep_conversation(p); break;
    case K_PUSH: apply_pushname(p); break;
    default: break;
    }
}

/* ---- the dispatch tables -------------------------------------------------------------------------------------- */
static void on_varint(hs_parser *p, int kind, uint32_t f, uint32_t v)
{
    switch (kind) {
    case K_HS:   if (f == 1) p->r->sync_type = v; break;
    case K_CONV: if ((f == 5 || f == 12) && v > p->cur.last_ts) p->cur.last_ts = v; else if (f == 16) p->cur.archived = v != 0; break;
    case K_WMI:  if (f == 3) p->msg.ts = v; else if (f == 24) p->msg.stub = v != 0; break;
    case K_KEY:  if (f == 2) p->msg.from_me = v != 0; break;
    default: break;
    }
}
static void placeholder(hs_parser *p, const char *s)
{
    if (p->msg.has_text) return;
    hs_scpy(p->msg.text, s, sizeof p->msg.text); p->msg.len = (uint8_t)hs_slen(s); p->msg.kind = HS_KIND_MEDIA; p->msg.has_text = 1;
}
/* a length-delimited field: -1 = skip, K_* = descend, or a capture set up in p (returns -2) */
static int capture(hs_parser *p, char *dst, uint32_t cap, uint8_t *lenout) { p->cap_dst = dst; p->cap_cap = cap; p->cap_got = 0; p->cap_len = lenout; return -2; }
static int on_bytes(hs_parser *p, int kind, uint32_t f)
{
    switch (kind) {
    case K_HS:
        if (f == 2) return K_CONV;
        if (f == 7) return K_PUSH;
        return -1;
    case K_CONV:
        if (f == 1) return capture(p, p->cur_id, sizeof p->cur_id, 0);
        if (f == 2) return K_HSMSG;
        if (f == 13) { p->cur_name_src = HS_NAME_NAME; return capture(p, p->cur.name, sizeof p->cur.name, 0); }
        if (f == 38 && p->cur_name_src != HS_NAME_NAME) { p->cur_name_src = HS_NAME_DISPLAY; return capture(p, p->cur.name, sizeof p->cur.name, 0); }
        if (f == 39) return capture(p, p->cur_pn, sizeof p->cur_pn, 0);
        if (f == 42) return capture(p, p->cur_lid, sizeof p->cur_lid, 0);
        return -1;
    case K_HSMSG: return f == 1 ? K_WMI : -1;
    case K_WMI:
        if (f == 1) return K_KEY;
        if (f == 2) return K_MSG;
        return -1;
    case K_KEY: return -1;
    case K_MSG:
        if (f == 1 && !p->msg.has_text) { p->msg.has_text = 1; p->msg.kind = HS_KIND_TEXT; return capture(p, p->msg.text, sizeof p->msg.text, &p->msg.len); }
        if (f == 6) return K_EXT;
        if (f == 31 && p->msg_depth < 2) { p->msg_depth++; return K_DSM; }
        if (f == 3) placeholder(p, "[Bild]");
        else if (f == 9) placeholder(p, "[Video]");
        else if (f == 8) placeholder(p, "[Sprachnachricht]");
        else if (f == 7) placeholder(p, "[Dokument]");
        else if (f == 26) placeholder(p, "[Sticker]");
        else if (f == 4) placeholder(p, "[Kontakt]");
        else if (f == 5) placeholder(p, "[Standort]");
        else if (f == 46 || f == 12) p->msg.skip = 1;                  /* a reaction or a protocol message: nothing to show */
        return -1;
    case K_EXT:
        if (f == 1 && !p->msg.has_text) { p->msg.has_text = 1; p->msg.kind = HS_KIND_TEXT; return capture(p, p->msg.text, sizeof p->msg.text, &p->msg.len); }
        return -1;
    case K_DSM: return f == 2 ? K_MSG : -1;
    case K_PUSH:
        if (f == 1) return capture(p, p->pn_id, sizeof p->pn_id, 0);
        if (f == 2) return capture(p, p->pn_name, sizeof p->pn_name, 0);
        return -1;
    default: return -1;
    }
}

/* a captured string is complete: NUL, and when it was cut, back to the start of the broken code point */
static void finish_capture(hs_parser *p)
{
    uint32_t n = p->cap_got;
    if (p->cap_total > n && n) {
        uint32_t j = n, need;
        while (j > 0 && ((uint8_t)p->cap_dst[j - 1] & 0xC0) == 0x80) j--;   /* back to the lead byte of the last code point */
        if (j > 0) {
            uint8_t lead = (uint8_t)p->cap_dst[j - 1];
            need = lead < 0x80 ? 1 : (lead & 0xE0) == 0xC0 ? 2 : (lead & 0xF0) == 0xE0 ? 3 : 4;
            if (j - 1 + need > n) n = j - 1;                          /* incomplete: drop it */
        }
    }
    p->cap_dst[n] = 0;
    if (p->cap_len) *p->cap_len = (uint8_t)n;
    p->cap_dst = 0;
}

/* ---- the byte machine ----------------------------------------------------------------------------------------- */
static int hs_fail(hs_parser *p, int e) { p->error = e; return 0; }

/* a complete varint (wire 0) or length (wire 2) for the field just tagged */
static int got_value(hs_parser *p, uint32_t v)
{
    if (p->wire == PB_VARINT) {
        on_varint(p, p->lvl[p->depth - 1].kind, p->field, v);
        p->state = ST_TAG;
        return 1;
    }
    {   /* a length-delimited field */
        uint32_t len = v; int d;
        if (len > p->lvl[p->depth - 1].end - p->off) return hs_fail(p, HS_ERR_LENGTH);
        d = on_bytes(p, p->lvl[p->depth - 1].kind, p->field);
        if (d >= 0 && p->depth < HS_DEPTH) {
            p->lvl[p->depth].end = p->off + len; p->lvl[p->depth].kind = (uint8_t)d; p->depth++;
            begin(p, d);
            p->state = ST_TAG;                                         /* an empty message ends at the next tag check */
        } else if (d == -2) {
            p->cap_total = len; p->skip_left = len; p->state = ST_CAPTURE;
            if (!len) { finish_capture(p); p->state = ST_TAG; }
        } else {
            p->skip_left = len; p->state = len ? ST_SKIP : ST_TAG;
        }
    }
    return 1;
}

int hs_feed(hs_parser *p, const uint8_t *data, uint32_t n)
{
    if (p->error) return 0;
    while (n) {
        uint32_t k, b;
        switch (p->state) {
        case ST_TAG:
            while (p->depth > 1 && p->off == p->lvl[p->depth - 1].end) { p->depth--; end_level(p, p->lvl[p->depth].kind); }
            if (p->off > p->lvl[p->depth - 1].end) return hs_fail(p, HS_ERR_LENGTH);
            if (n >= 16 && p->shift == 0) {
                /* the fast path: tag and value (varint or length) lie whole in this chunk - decoded in locals, no state
                 * machine round trip per byte; fixed-width fields and chunk ends take the byte-wise path below */
                const uint8_t *d = data; uint32_t acc = 0, sh = 0, v;
                do { b = *d++; if (sh < 32) acc |= (b & 0x7f) << sh; sh += 7; } while ((b & 0x80) && sh <= 35);
                if (b & 0x80) return hs_fail(p, HS_ERR_VARINT);
                if ((acc & 7) == PB_VARINT || (acc & 7) == PB_BYTES) {
                    v = 0; sh = 0;
                    do { b = *d++; if (sh < 32) v |= (b & 0x7f) << sh; sh += 7; } while ((b & 0x80) && sh <= 70);
                    if (b & 0x80) return hs_fail(p, HS_ERR_VARINT);
                    k = (uint32_t)(d - data); data = d; n -= k; p->off += k;
                    if (p->off > p->lvl[p->depth - 1].end) return hs_fail(p, HS_ERR_LENGTH);
                    p->field = acc >> 3; p->wire = acc & 7;
                    if (!got_value(p, v)) return 0;
                    break;
                }
            }
            b = *data++; n--; p->off++;
            if (p->shift < 32) p->acc |= (b & 0x7f) << p->shift;
            p->shift += 7;
            if (b & 0x80) { if (p->shift > 35) return hs_fail(p, HS_ERR_VARINT); break; }
            p->field = p->acc >> 3; p->wire = p->acc & 7; p->acc = 0; p->shift = 0;
            if (p->wire == PB_VARINT) p->state = ST_VARINT;
            else if (p->wire == PB_BYTES) p->state = ST_LEN;
            else if (p->wire == PB_FIXED64) { p->skip_left = 8; p->state = ST_SKIP; }
            else if (p->wire == PB_FIXED32) { p->skip_left = 4; p->state = ST_SKIP; }
            else return hs_fail(p, HS_ERR_WIRE);
            if (p->state == ST_SKIP && p->off + p->skip_left > p->lvl[p->depth - 1].end) return hs_fail(p, HS_ERR_LENGTH);
            break;
        case ST_VARINT:
        case ST_LEN:
            b = *data++; n--; p->off++;
            if (p->shift < 32) p->acc |= (b & 0x7f) << p->shift;
            p->shift += 7;
            if (b & 0x80) { if (p->shift > 70) return hs_fail(p, HS_ERR_VARINT); break; }
            if (p->off > p->lvl[p->depth - 1].end) return hs_fail(p, HS_ERR_LENGTH);
            b = p->acc; p->acc = 0; p->shift = 0;
            if (!got_value(p, b)) return 0;
            break;
        case ST_SKIP:
            k = n < p->skip_left ? n : p->skip_left;
            data += k; n -= k; p->off += k; p->skip_left -= k;
            if (!p->skip_left) p->state = ST_TAG;
            break;
        case ST_CAPTURE:
            k = n < p->skip_left ? n : p->skip_left;
            {   uint32_t room = p->cap_cap - 1 - p->cap_got, c = k < room ? k : room;
                char *dst = p->cap_dst + p->cap_got; const uint8_t *src = data;
                p->cap_got += c;
                while (c--) *dst++ = (char)*src++;
            }
            data += k; n -= k; p->off += k; p->skip_left -= k;
            if (!p->skip_left) { finish_capture(p); p->state = ST_TAG; }
            break;
        }
    }
    return 1;
}

int hs_sink(void *ctx, const uint8_t *data, uint32_t n) { return hs_feed((hs_parser *)ctx, data, n); }

int hs_finish(hs_parser *p)
{
    if (p->error) return 0;
    if (p->state != ST_TAG) return hs_fail(p, HS_ERR_TRUNCATED);
    while (p->depth > 1 && p->off == p->lvl[p->depth - 1].end) { p->depth--; end_level(p, p->lvl[p->depth].kind); }
    if (p->depth != 1) return hs_fail(p, HS_ERR_TRUNCATED);
    return 1;
}

/* ---- the outer message ---------------------------------------------------------------------------------------- */
static int find_in_message(const uint8_t *msg, uint32_t len, const uint8_t **payload, uint32_t *plen, uint32_t *sync_type, int *proto_type, int depth)
{
    const uint8_t *p = msg, *end = msg + len, *d; uint32_t f, wire, v, l; int found = 0;
    while (pb_next(&p, end, &f, &wire, &v, &d, &l)) {
        if (f == 12 && wire == PB_BYTES) {
            const uint8_t *q = d, *qe = d + l, *d2; uint32_t f2, w2, v2, l2;
            *proto_type = 0;
            while (pb_next(&q, qe, &f2, &w2, &v2, &d2, &l2)) {
                if (f2 == 2 && w2 == PB_VARINT) *proto_type = (int)v2;
                else if (f2 == 6 && w2 == PB_BYTES) {
                    const uint8_t *h = d2, *he = d2 + l2, *d3; uint32_t f3, w3, v3, l3;
                    while (pb_next(&h, he, &f3, &w3, &v3, &d3, &l3)) {
                        if (f3 == 6 && w3 == PB_VARINT) *sync_type = v3;
                        else if (f3 == 11 && w3 == PB_BYTES && l3) { *payload = d3; *plen = l3; found = 1; }
                    }
                }
            }
        } else if (f == 31 && wire == PB_BYTES && depth < 2) {
            const uint8_t *q = d, *qe = d + l, *d2; uint32_t f2, w2, v2, l2;
            while (pb_next(&q, qe, &f2, &w2, &v2, &d2, &l2)) if (f2 == 2 && w2 == PB_BYTES && find_in_message(d2, l2, payload, plen, sync_type, proto_type, depth + 1)) found = 1;
        }
    }
    return found && *proto_type == 5;
}
int hs_find_payload(const uint8_t *msg, uint32_t len, const uint8_t **payload, uint32_t *plen, uint32_t *sync_type, int *proto_type)
{
    *payload = 0; *plen = 0; *sync_type = 0; *proto_type = -1;
    return find_in_message(msg, len, payload, plen, sync_type, proto_type, 0);
}
