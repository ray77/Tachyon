/* the history file (see histfile.h) */
#include "histfile.h"

static uint32_t hf_slen(const char *s, uint32_t max) { uint32_t n = 0; while (n < max && s[n]) n++; return n; }
static void put_str(uint8_t *out, uint32_t *o, const char *s, uint32_t max) { uint32_t n = hf_slen(s, max), i; out[(*o)++] = (uint8_t)n; for (i = 0; i < n; i++) out[(*o)++] = (uint8_t)s[i]; }
static void put32(uint8_t *out, uint32_t *o, uint32_t v) { out[(*o)++] = (uint8_t)(v >> 24); out[(*o)++] = (uint8_t)(v >> 16); out[(*o)++] = (uint8_t)(v >> 8); out[(*o)++] = (uint8_t)v; }

uint32_t hf_header(uint8_t *out, uint32_t cap) { if (cap < 1) return 0; out[0] = HF_VERSION; return 1; }

uint32_t hf_chat_record(uint8_t *out, uint32_t cap, const hs_chat *c)
{
    uint32_t o = 3, len;
    if (cap < HF_CHAT_MAX) return 0;
    put32(out, &o, c->last_ts);
    out[o++] = (uint8_t)((c->is_group ? 1 : 0) | (c->archived ? 2 : 0) | ((c->name_src & 3) << 2));
    put_str(out, &o, c->jid, HS_JID_MAX - 1); put_str(out, &o, c->alt, HS_USER_MAX - 1); put_str(out, &o, c->name, HS_NAME_MAX);
    len = o - 3;
    out[0] = HF_REC_CHAT; out[1] = (uint8_t)(len >> 8); out[2] = (uint8_t)len;
    return o;
}

uint32_t hf_msg_record(uint8_t *out, uint32_t cap, uint32_t chat_idx, const hs_msg *m)
{
    uint32_t o = 3, len, i, n = m->len <= HS_TEXT_MAX ? m->len : HS_TEXT_MAX;
    if (cap < HF_MSG_MAX) return 0;
    out[o++] = (uint8_t)(chat_idx >> 8); out[o++] = (uint8_t)chat_idx;
    put32(out, &o, m->ts);
    out[o++] = (uint8_t)((m->from_me ? 1 : 0) | ((m->kind & 3) << 1));
    out[o++] = (uint8_t)n;
    for (i = 0; i < n; i++) out[o++] = (uint8_t)m->text[i];
    len = o - 3;
    out[0] = HF_REC_MSG; out[1] = (uint8_t)(len >> 8); out[2] = (uint8_t)len;
    return o;
}

uint32_t hf_write_all(uint8_t *out, uint32_t cap, const hs_result *r)
{
    uint32_t o = 0, i, k, n;
    if (!(n = hf_header(out, cap))) return 0;
    o += n;
    for (i = 0; i < r->n_chats && i < HS_MAX_CHATS; i++) {
        const hs_chat *c = &r->chat[i];
        if (!(n = hf_chat_record(out + o, cap - o, c))) return 0;
        o += n;
        for (k = 0; k < c->n && k < HS_MSGS_PER_CHAT; k++) { if (!(n = hf_msg_record(out + o, cap - o, i, &c->m[k]))) return 0; o += n; }
    }
    return o;
}

static uint32_t get32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
/* a counted string out of the record into a NUL-terminated buffer; 0 = runs past the record */
static int get_str(const uint8_t *p, uint32_t len, uint32_t *o, char *dst, uint32_t cap)
{
    uint32_t n, i;
    if (*o >= len) return 0;
    n = p[(*o)++];
    if (n > len - *o || n >= cap) return 0;
    for (i = 0; i < n; i++) dst[i] = (char)p[*o + i];
    dst[n] = 0; *o += n;
    return 1;
}

int hf_read(const uint8_t *in, uint32_t len, const hf_reader *rd)
{
    uint32_t o = 1, chats = 0; int records = 0;
    if (len < 1 || in[0] != HF_VERSION) return -1;
    while (o + 3 <= len) {
        uint32_t type = in[o], rlen = ((uint32_t)in[o + 1] << 8) | in[o + 2]; const uint8_t *p = in + o + 3;
        if (rlen > len - o - 3) break;                                   /* cut short: the file ends here */
        o += 3 + rlen;
        if (type == HF_REC_CHAT) {
            char jid[HS_JID_MAX], alt[HS_USER_MAX], name[HS_NAME_MAX + 1]; uint32_t q = 5, ts, flags, idx = chats++;
            if (rlen < 5) continue;
            ts = get32(p); flags = p[4];
            if (!get_str(p, rlen, &q, jid, sizeof jid) || !get_str(p, rlen, &q, alt, sizeof alt) || !get_str(p, rlen, &q, name, sizeof name)) continue;
            records++;
            if (rd->chat && !rd->chat(rd->ctx, idx, jid, alt, name, ts, flags & 1, (flags >> 1) & 1, (int)((flags >> 2) & 3))) return records;
        } else if (type == HF_REC_MSG) {
            char text[HS_TEXT_MAX + 1]; uint32_t q = 7, idx, ts, flags;   /* q: the length byte of the text */
            if (rlen < 8) continue;
            idx = ((uint32_t)p[0] << 8) | p[1]; ts = get32(p + 2); flags = p[6];
            if (!get_str(p, rlen, &q, text, sizeof text) || idx >= chats) continue;
            records++;
            if (rd->msg && !rd->msg(rd->ctx, idx, ts, flags & 1, (int)((flags >> 1) & 3), text, (uint32_t)p[7])) return records;
        }                                                               /* other types: skipped by their length */
    }
    return records;
}
