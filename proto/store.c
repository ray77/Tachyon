/* Tachyon - the local store: chats record file + append-only message log (proto/store.h, docs/STORE.md). */
#include "store.h"

static void st_zero(void *p, uint32_t n) { uint8_t *d = (uint8_t *)p; while (n--) *d++ = 0; }
static void st_copy(void *d, const void *s, uint32_t n) { uint8_t *dd = (uint8_t *)d; const uint8_t *ss = (const uint8_t *)s; while (n--) *dd++ = *ss++; }
static uint32_t st_len(const char *s) { uint32_t n = 0; while (s[n]) n++; return n; }
static int st_eq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int st_neq(const char *a, const char *b, uint32_t n) { while (n--) { if (*a++ != *b++) return 0; } return 1; }
static void st_cpy(char *d, const char *s, uint32_t cap) { uint32_t i = 0; while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0; }
/* cut a UTF-8 string to at most max bytes, at a code point */
static uint32_t st_cut(const char *s, uint32_t len, uint32_t max)
{
    if (len <= max) return len;
    len = max;
    while (len && ((uint8_t)s[len] & 0xC0) == 0x80) len--;
    return len;
}
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint32_t get16(const uint8_t *p) { return ((uint32_t)p[0] << 8) | p[1]; }
/* FNV-1a, 32 bits: an integrity check against truncation and stray bytes, not against an adversary (the file is ours) */
static uint32_t fnv1a(const uint8_t *p, uint32_t n)
{
    uint32_t h = 0x811c9dc5u;
    while (n--) { h ^= *p++; h *= 0x01000193u; }
    return h;
}

const char *store_errstr(int e)
{
    switch (e) {
    case STORE_OK: return "ok";
    case STORE_ERR_IO: return "file error";
    case STORE_ERR_FORMAT: return "not a chats file (magic, version, size or checksum)";
    case STORE_ERR_ARG: return "bad argument";
    default: return "?";
    }
}

/* ---- the chats file ---------------------------------------------------------------------------------------- */
static void rec_write(uint8_t *p, const store_chat *c)
{
    uint32_t i;
    st_zero(p, STORE_REC_SIZE);
    st_copy(p, c->user, STORE_USER_MAX); p += STORE_USER_MAX;
    st_copy(p, c->lid, STORE_USER_MAX); p += STORE_USER_MAX;
    st_copy(p, c->name, STORE_NAME_MAX + 1); p += STORE_NAME_MAX + 1;
    *p++ = c->name_src; *p++ = c->flags; put16(p, c->unread); p += 2; put32(p, c->last_ts); p += 4; *p++ = c->n_tail;
    for (i = 0; i < STORE_TAIL; i++) { put32(p, c->tail[i].off); p[4] = c->tail[i].status; p += 5; }
}
static int rec_read(const uint8_t *p, store_chat *c)
{
    uint32_t i;
    st_zero(c, sizeof *c);
    st_copy(c->user, p, STORE_USER_MAX); c->user[STORE_USER_MAX - 1] = 0; p += STORE_USER_MAX;
    st_copy(c->lid, p, STORE_USER_MAX); c->lid[STORE_USER_MAX - 1] = 0; p += STORE_USER_MAX;
    st_copy(c->name, p, STORE_NAME_MAX + 1); c->name[STORE_NAME_MAX] = 0; p += STORE_NAME_MAX + 1;
    c->name_src = *p++; c->flags = *p++; c->unread = (uint16_t)get16(p); p += 2; c->last_ts = get32(p); p += 4; c->n_tail = *p++;
    if (c->n_tail > STORE_TAIL || c->name_src > STORE_NAME_CONTACT) return 0;
    for (i = 0; i < STORE_TAIL; i++) { c->tail[i].off = get32(p); c->tail[i].status = p[4]; p += 5; }
    c->used = 1;
    return 1;
}
static uint32_t image(store *s)
{
    uint8_t *p = s->img; uint32_t i, n = 0;
    p[0] = 'T'; p[1] = 'C'; p[2] = 'H'; p[3] = 'T'; p[4] = STORE_VERSION; p[5] = STORE_TAIL;
    for (i = 0; i < STORE_CHATS_MAX; i++) if (s->chat[i].used) n++;
    put16(p + 6, n); put32(p + 8, s->log_len);
    p += STORE_HDR_SIZE;
    for (i = 0; i < STORE_CHATS_MAX; i++) if (s->chat[i].used) { rec_write(p, &s->chat[i]); p += STORE_REC_SIZE; }
    put32(p, fnv1a(s->img, (uint32_t)(p - s->img)));
    return (uint32_t)(p - s->img) + 4;
}

int store_open(store *s, const store_io *io)
{
    int32_t sz, lsz; uint32_t n, i, j, saved_log; const uint8_t *p;
    st_zero(s, sizeof *s);
    s->io = io;
    lsz = io->size(io->ctx, STORE_FILE_MSGS);
    s->log_len = lsz > 0 ? (uint32_t)lsz : 0;
    sz = io->size(io->ctx, STORE_FILE_CHATS);
    if (sz < 0) return 0;                                                       /* first start */
    if ((uint32_t)sz < STORE_HDR_SIZE + 4 || (uint32_t)sz > STORE_IMG_MAX) return STORE_ERR_FORMAT;
    if (io->read(io->ctx, STORE_FILE_CHATS, 0, s->img, (uint32_t)sz) != sz) return STORE_ERR_IO;
    p = s->img;
    if (p[0] != 'T' || p[1] != 'C' || p[2] != 'H' || p[3] != 'T' || p[4] != STORE_VERSION || p[5] != STORE_TAIL) return STORE_ERR_FORMAT;
    n = get16(p + 6); saved_log = get32(p + 8);
    if (n > STORE_CHATS_MAX || (uint32_t)sz != STORE_HDR_SIZE + n * STORE_REC_SIZE + 4) return STORE_ERR_FORMAT;
    if (fnv1a(s->img, (uint32_t)sz - 4) != get32(s->img + sz - 4)) return STORE_ERR_FORMAT;
    if (saved_log > s->log_len) s->log_truncated = 1;
    for (i = 0; i < n; i++) {
        store_chat *c = &s->chat[i];
        if (!rec_read(p + STORE_HDR_SIZE + i * STORE_REC_SIZE, c)) { st_zero(s->chat, sizeof s->chat); return STORE_ERR_FORMAT; }
        /* references into a log that no longer has them are dropped (the log was shortened or replaced) */
        for (j = 0; j < c->n_tail; ) {
            if (c->tail[j].off + STORE_MSG_HDR > s->log_len) { uint32_t k; for (k = j + 1; k < c->n_tail; k++) c->tail[k - 1] = c->tail[k]; c->n_tail--; s->refs_dropped++; s->dirty = 1; }
            else j++;
        }
    }
    s->n = (uint16_t)n;
    return (int)n;
}

/* ---- chats ------------------------------------------------------------------------------------------------- */
int store_chat_find(const store *s, const char *user, const char *lid)
{
    uint32_t i;
    for (i = 0; i < STORE_CHATS_MAX; i++) {
        const store_chat *c = &s->chat[i];
        if (!c->used) continue;
        if (user && user[0] && c->user[0] && st_eq(user, c->user)) return (int)i;
        if (lid && lid[0] && c->lid[0] && st_eq(lid, c->lid)) return (int)i;
    }
    return -1;
}
int store_chat_get(store *s, const char *user, const char *lid, int is_group)
{
    int c = store_chat_find(s, user, lid); uint32_t i, slot = STORE_CHATS_MAX, oldest = 0xffffffffu;
    if (!(user && user[0]) && !(lid && lid[0])) return STORE_ERR_ARG;
    if (c >= 0) {
        store_chat *ch = &s->chat[c];
        if (ch->flags & STORE_FLAG_NAMEONLY) { ch->flags &= (uint8_t)~STORE_FLAG_NAMEONLY; s->dirty = 1; }   /* the chat lives again, name kept */
        if (user && user[0] && !ch->user[0]) { st_cpy(ch->user, user, STORE_USER_MAX); s->dirty = 1; }
        if (lid && lid[0] && !ch->lid[0]) { st_cpy(ch->lid, lid, STORE_USER_MAX); s->dirty = 1; }
        return c;
    }
    for (i = 0; i < STORE_CHATS_MAX; i++) {
        if (!s->chat[i].used) { slot = i; break; }
        if (s->chat[i].last_ts < oldest) { oldest = s->chat[i].last_ts; slot = i; }
    }
    st_zero(&s->chat[slot], sizeof s->chat[slot]);
    if (user) st_cpy(s->chat[slot].user, user, STORE_USER_MAX);
    if (lid) st_cpy(s->chat[slot].lid, lid, STORE_USER_MAX);
    s->chat[slot].flags = is_group ? STORE_FLAG_GROUP : 0;
    s->chat[slot].used = 1;
    if (s->n < STORE_CHATS_MAX) s->n++;
    s->dirty = 1;
    return (int)slot;
}
int store_chat_name(store *s, int c, const char *name, int src)
{
    store_chat *ch; uint32_t len;
    if (c < 0 || c >= STORE_CHATS_MAX || !s->chat[c].used || !name || !name[0]) return 0;
    ch = &s->chat[c];
    if (src < ch->name_src || src > STORE_NAME_CONTACT) return 0;
    len = st_cut(name, st_len(name), STORE_NAME_MAX);
    if (src == ch->name_src && len == st_len(ch->name) && st_neq(name, ch->name, len)) return 0;
    st_copy(ch->name, name, len); ch->name[len] = 0; ch->name_src = (uint8_t)src;
    s->dirty = 1;
    return 1;
}
void store_chat_unread(store *s, int c, uint16_t unread)
{
    if (c < 0 || c >= STORE_CHATS_MAX || !s->chat[c].used || s->chat[c].unread == unread) return;
    s->chat[c].unread = unread; s->dirty = 1;
}
int store_chat_jid(const store *s, int c, char *jid, uint32_t cap)
{
    const store_chat *ch; const char *u, *dom; uint32_t n, m;
    if (c < 0 || c >= STORE_CHATS_MAX || !s->chat[c].used) return 0;
    ch = &s->chat[c];
    if (ch->user[0]) { u = ch->user; dom = (ch->flags & STORE_FLAG_GROUP) ? "@g.us" : "@s.whatsapp.net"; }
    else { u = ch->lid; dom = "@lid"; }
    n = st_len(u); m = st_len(dom);
    if (n + m + 1 > cap) return 0;
    st_copy(jid, u, n); st_copy(jid + n, dom, m + 1);
    return (int)(n + m);
}

/* ---- messages ---------------------------------------------------------------------------------------------- */
static int flush_appends(store *s)
{
    if (!s->buf_len) return STORE_OK;
    if (s->io->append(s->io->ctx, STORE_FILE_MSGS, s->buf, s->buf_len) != 0) return STORE_ERR_IO;
    s->buf_len = 0; s->flushes++;
    return STORE_OK;
}
int store_add(store *s, int c, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len, uint32_t *ref)
{
    store_chat *ch; uint8_t *p; uint32_t rec;
    if (c < 0 || c >= STORE_CHATS_MAX || !s->chat[c].used || !text) return STORE_ERR_ARG;
    ch = &s->chat[c];
    len = st_cut(text, len, STORE_TEXT_MAX);
    rec = STORE_MSG_HDR + len;
    if (s->buf_len + rec > STORE_BUF) { int e = flush_appends(s); if (e) return e; }
    p = s->buf + s->buf_len;
    p[0] = STORE_MSG_MAGIC;
    p[1] = (uint8_t)((from_me ? 1 : 0) | ((source & 3) << 1) | ((kind & 1) << 3) | ((status & 7) << 4));
    put32(p + 2, ts); put16(p + 6, len);
    st_copy(p + STORE_MSG_HDR, text, len);
    if (ref) *ref = s->log_len;
    if (ch->n_tail == STORE_TAIL) { uint32_t k; for (k = 1; k < STORE_TAIL; k++) ch->tail[k - 1] = ch->tail[k]; ch->n_tail--; }
    ch->tail[ch->n_tail].off = s->log_len; ch->tail[ch->n_tail].status = (uint8_t)status; ch->n_tail++;
    if (ts > ch->last_ts) ch->last_ts = ts;
    s->buf_len = (uint16_t)(s->buf_len + rec); s->log_len += rec; s->appended++; s->dirty = 1;
    return STORE_OK;
}
int store_set_status(store *s, int c, uint32_t ref, int status)
{
    store_chat *ch; uint32_t k;
    if (c < 0 || c >= STORE_CHATS_MAX || !s->chat[c].used) return 0;
    ch = &s->chat[c];
    for (k = 0; k < ch->n_tail; k++) if (ch->tail[k].off == ref) {
        if (ch->tail[k].status != (uint8_t)status) { ch->tail[k].status = (uint8_t)status; s->dirty = 1; }
        return 1;
    }
    return 0;
}
int store_dirty(const store *s) { return s->dirty || s->buf_len; }
int store_flush(store *s)
{
    int e = flush_appends(s); uint32_t n;
    if (e) return e;
    if (!s->dirty) return STORE_OK;
    n = image(s);
    if (s->io->replace(s->io->ctx, STORE_FILE_CHATS, s->img, n) != 0) return STORE_ERR_IO;
    s->dirty = 0; s->chats_written++;
    return STORE_OK;
}

int store_wipe(store *s)
{
    const store_io *io = s->io; int r1, r2; uint32_t n, i;
    /* the log first: a crash after it leaves chat records whose references point past the (empty) log - store_open drops
     * those; the other order could leave a fresh chats file beside an old log, which would be harmless too but wastes it */
    r1 = io->replace(io->ctx, STORE_FILE_MSGS, s->img, 0);
    s->n = 0;
    for (i = 0; i < STORE_CHATS_MAX; i++) {
        store_chat *c = &s->chat[i];
        if (!c->used) continue;
        if (!c->name[0]) { st_zero(c, sizeof *c); continue; }           /* nothing worth keeping without a name */
        c->n_tail = 0; c->last_ts = 0; c->unread = 0;
        st_zero(c->tail, sizeof c->tail);
        c->flags = (uint8_t)((c->flags & STORE_FLAG_GROUP) | STORE_FLAG_NAMEONLY);
        s->n++;
    }
    s->buf_len = 0; s->log_len = 0; s->dirty = 0; s->log_truncated = 0;
    n = image(s);                                                               /* the name-only records, log length 0, checksum */
    r2 = io->replace(io->ctx, STORE_FILE_CHATS, s->img, n);
    return (r1 == 0 && r2 == 0) ? STORE_OK : STORE_ERR_IO;
}
int store_chat_nameonly(const store *s, int c)
{
    return c >= 0 && c < STORE_CHATS_MAX && s->chat[c].used && (s->chat[c].flags & STORE_FLAG_NAMEONLY) != 0;
}

/* ---- loading the tails ------------------------------------------------------------------------------------- */
/* a record is whole inside `avail` bytes: its length, else 0 */
static uint32_t rec_whole(const uint8_t *rec, uint32_t avail)
{
    uint32_t len;
    if (avail < STORE_MSG_HDR || rec[0] != STORE_MSG_MAGIC) return 0;
    len = get16(rec + 6);
    if (len > STORE_TEXT_MAX || STORE_MSG_HDR + len > avail) return 0;
    return STORE_MSG_HDR + len;
}
static int deliver(store *s, int c, const store_ref *r, const uint8_t *rec, uint32_t avail, store_msg_cb cb, void *ctx)
{
    uint32_t n = rec_whole(rec, avail);
    if (!n) return -1;
    s->loaded++;
    return cb(ctx, c, r->off, rec[1] & 1, get32(rec + 2), r->status, (rec[1] >> 1) & 3, (rec[1] >> 3) & 1, (const char *)rec + STORE_MSG_HDR, n - STORE_MSG_HDR);
}
int store_load_tail(store *s, uint8_t *scratch, uint32_t scratch_len, store_msg_cb cb, void *ctx)
{
    uint32_t ws, wn = 0, i, k, file_len = s->log_len - s->buf_len, count = 0; int32_t got; uint8_t one[STORE_MSG_HDR + STORE_TEXT_MAX];
    if (scratch && scratch_len && file_len) {
        ws = file_len > scratch_len ? file_len - scratch_len : 0;
        got = s->io->read(s->io->ctx, STORE_FILE_MSGS, ws, scratch, file_len - ws);
        wn = got > 0 ? (uint32_t)got : 0;
    } else ws = file_len;
    for (i = 0; i < STORE_CHATS_MAX; i++) {
        store_chat *c = &s->chat[i];
        if (!c->used || (c->flags & STORE_FLAG_NAMEONLY)) continue;
        for (k = 0; k < c->n_tail; k++) {
            const store_ref *r = &c->tail[k]; int d;
            if (r->off >= file_len) { s->bad_refs++; continue; }
            /* from the window when the whole record lies in it (the oldest one may straddle its start), else one read */
            if (r->off >= ws && r->off - ws < wn && rec_whole(scratch + (r->off - ws), wn - (r->off - ws))) d = deliver(s, (int)i, r, scratch + (r->off - ws), wn - (r->off - ws), cb, ctx);
            else {
                uint32_t want = file_len - r->off < sizeof one ? file_len - r->off : (uint32_t)sizeof one;
                s->seeks++;
                got = s->io->read(s->io->ctx, STORE_FILE_MSGS, r->off, one, want);
                d = got > 0 ? deliver(s, (int)i, r, one, (uint32_t)got, cb, ctx) : -1;
            }
            if (d < 0) s->bad_refs++;
            else if (d == 0) return (int)count + 1;                       /* the callback stopped it */
            else count++;
        }
    }
    return (int)count;
}
