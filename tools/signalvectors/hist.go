// hist: the phone's history bootstrap as a freshly paired companion receives it (docs/SIGNAL.md 7): one PreKeySignalMessage
// from the phone (fresh libsignal session on Alice's bundle) whose plaintext is a real waE2E.Message protobuf -
// ProtocolMessage{Type HISTORY_SYNC_NOTIFICATION, HistorySyncNotification{SyncType INITIAL_BOOTSTRAP,
// InitialHistBootstrapInlinePayload = zlib(waHistorySync.HistorySync)}} - with WhatsApp's padding. The HistorySync is built
// with whatsmeow's own proto packages (reference encoding), deterministic, ~150 KB compressed: 48 conversations (1:1, LID
// with pnJID, groups; with name / displayName / pushname / nothing), 3..300 messages each in both orders, texts with
// umlauts and emoji, media placeholders, stub messages, a 40 KB text and a 300-message conversation (both longer than the
// 32 KiB inflate window), unread counts, tokens and other fields the parser skips.
//
//	go run ./tools/signalvectors -mode hist      > tests/vectors/histsync_vectors.txt   (name=hex: the pkmsg + what the parser must keep)
//	go run ./tools/signalvectors -mode hist-zlib > tests/vectors/histsync_bootstrap.bin (the bare zlib payload for inflate_test / the A500 demo)
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"os"
	"unicode/utf8"

	"go.mau.fi/whatsmeow/proto/waCommon"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/proto/waHistorySync"
	"go.mau.fi/whatsmeow/proto/waWeb"
	"google.golang.org/protobuf/proto"
)

const histTextMax = 160 // proto/histsync.h HS_TEXT_MAX: the parser keeps this many UTF-8 bytes of a text, cut at a code point
const histKeep = 5      // HS_MSGS_PER_CHAT
const histChats = 32    // HS_MAX_CHATS: the newest by last message
const histBase = uint64(1764300000)

// a small deterministic generator (xorshift) for the texts
type rng struct{ s uint32 }

func (r *rng) next() uint32 { r.s ^= r.s << 13; r.s ^= r.s >> 17; r.s ^= r.s << 5; return r.s }
func (r *rng) n(k int) int  { return int(r.next() % uint32(k)) }

var words = []string{"Hallo", "Amiga", "heute", "morgen", "schön", "Grüße", "Kuchen", "Stammtisch", "Netzwerk", "Schlüssel", "Überraschung",
	"ja", "nein", "vielleicht", "später", "Straße", "Fräsmaschine", "😀", "👍", "❤️", "danke", "bis", "dann", "wann", "kommst", "du", "Treffen",
	"Werkstatt", "Zug", "fährt", "um", "zwölf", "Uhr", "Ölwechsel", "Bäckerei", "Ängste", "Übung", "ß", "Donaudampfschifffahrt", "ok"}

var syllables = []string{"ba", "ke", "mi", "lo", "tu", "schra", "pfl", "ör", "ün", "ät", "ck", "st", "en", "er", "ung", "ier", "qu", "zw", "ei", "au"}

// every other word is made of random syllables: real chats compress to about a third, a 40-word vocabulary to a fifth,
// and the live bootstrap was 166 KB compressed - the mix lands near that for ~500 KB of text
func sentence(r *rng, maxBytes int) string {
	var b bytes.Buffer
	n := 1 + r.n(30)
	for i := 0; i < n && b.Len() < maxBytes; i++ {
		if i > 0 {
			b.WriteByte(' ')
		}
		if i%2 == 0 {
			b.WriteString(words[r.n(len(words))])
		} else {
			for k := 1 + r.n(4); k > 0; k-- {
				b.WriteString(syllables[r.n(len(syllables))])
			}
		}
	}
	return b.String()
}

// the parser's cut: at most histTextMax bytes, at a code point boundary
func cut(s string) string {
	if len(s) <= histTextMax {
		return s
	}
	n := histTextMax
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

type expMsg struct {
	ts     uint64
	fromMe bool
	text   string
}
type expChat struct {
	jid, alt, name string
	ts             uint64
	msgs           []expMsg // what the parser keeps: the histKeep newest, ascending by time
	group          bool
}

func str(s string) *string { return &s }
func u64(v uint64) *uint64 { return &v }
func u32(v uint32) *uint32 { return &v }
func bl(v bool) *bool      { return &v }

// buildHistorySync returns the HistorySync and the expectations (all 48 conversations, newest first)
func buildHistorySync() (*waHistorySync.HistorySync, []expChat) {
	r := &rng{s: 0x2545F491}
	hs := &waHistorySync.HistorySync{SyncType: waHistorySync.HistorySync_INITIAL_BOOTSTRAP.Enum(), ChunkOrder: u32(1), Progress: u32(100),
		ThreadIDUserSecret: bytes.Repeat([]byte{0xa5}, 32), ThreadDsTimeframeOffset: u32(3)}
	var exps []expChat
	for i := 0; i < 48; i++ {
		var c waHistorySync.Conversation
		var e expChat
		num := fmt.Sprintf("49176%08d", 10000000+i*7919)
		lid := fmt.Sprintf("1234567890%05d", i)
		switch {
		case i%5 == 4: // a group
			c.ID = str(fmt.Sprintf("1203630123456%05d@g.us", i))
			e.jid = *c.ID
			e.group = true
		case i%7 == 3: // a LID conversation that names its phone number
			c.ID = str(lid + "@lid")
			c.PnJID = str(num + "@s.whatsapp.net")
			c.LidJID = str(lid + "@lid")
			e.jid = *c.PnJID
			e.alt = lid
		default:
			c.ID = str(num + "@s.whatsapp.net")
			e.jid = *c.ID
			if i%2 == 0 {
				c.LidJID = str(lid + "@lid")
				e.alt = lid
			}
		}
		switch {
		case i%11 == 5:
			c.DisplayName = str(fmt.Sprintf("Anzeige %d Ü", i))
			e.name = *c.DisplayName
		case i%3 != 2:
			c.Name = str(fmt.Sprintf("Kontakt %d ä", i))
			e.name = *c.Name
		}
		// 1:1 chats without a name: an even i gets a pushname (list at the end of the sync), an odd one nothing
		if e.name == "" && !e.group && i%2 == 0 {
			hs.Pushnames = append(hs.Pushnames, &waHistorySync.Pushname{ID: c.ID, Pushname: str(fmt.Sprintf("Push %d ö", i))})
			e.name = fmt.Sprintf("Push %d ö", i)
		}
		if e.name != "" && e.group { // groups carry their subject in name; a pushname for a group must not be used
			hs.Pushnames = append(hs.Pushnames, &waHistorySync.Pushname{ID: c.ID, Pushname: str("falsch")})
		}
		n := 3 + (i*19)%120
		if i == 20 {
			n = 300
		}
		base := histBase - uint64(i)*3600
		var msgs []*waHistorySync.HistorySyncMsg
		var keep []expMsg
		var last uint64
		for k := 0; k < n; k++ {
			ts := base + uint64(k)*60
			if ts > last {
				last = ts
			}
			fromMe := (i+k)%3 == 1
			key := &waCommon.MessageKey{RemoteJID: c.ID, FromMe: bl(fromMe), ID: str(fmt.Sprintf("3EB0%04X%04X", i, k))}
			wmi := &waWeb.WebMessageInfo{Key: key, MessageTimestamp: u64(ts), Status: waWeb.WebMessageInfo_READ.Enum()}
			if e.group && !fromMe {
				wmi.Participant = str(fmt.Sprintf("49177%08d@s.whatsapp.net", k))
				wmi.PushName = str("Teilnehmer")
			}
			var text string
			kind := (i + k) % 9
			if i == 10 && k == n-3 {
				kind = 100 // the 40 KB text
			}
			switch kind {
			case 0, 1, 2, 3, 4:
				text = sentence(r, 200)
				wmi.Message = &waE2E.Message{Conversation: str(text)}
			case 5:
				text = sentence(r, 400)
				wmi.Message = &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{Text: str(text)}}
			case 6:
				wmi.Message = &waE2E.Message{ImageMessage: &waE2E.ImageMessage{URL: str("https://mmg.whatsapp.net/x"), Mimetype: str("image/jpeg"), FileLength: u64(12345), MediaKey: bytes.Repeat([]byte{1}, 32)}}
				text = "[Bild]"
			case 7:
				switch k % 4 {
				case 0:
					wmi.Message = &waE2E.Message{AudioMessage: &waE2E.AudioMessage{URL: str("https://mmg.whatsapp.net/a"), Seconds: u32(7)}}
					text = "[Sprachnachricht]"
				case 1:
					wmi.Message = &waE2E.Message{VideoMessage: &waE2E.VideoMessage{URL: str("https://mmg.whatsapp.net/v")}}
					text = "[Video]"
				case 2:
					wmi.Message = &waE2E.Message{DocumentMessage: &waE2E.DocumentMessage{URL: str("https://mmg.whatsapp.net/d"), FileName: str("plan.pdf")}}
					text = "[Dokument]"
				case 3:
					wmi.Message = &waE2E.Message{StickerMessage: &waE2E.StickerMessage{URL: str("https://mmg.whatsapp.net/s")}}
					text = "[Sticker]"
				}
			case 8: // a system message (stub) without content, or a reaction: nothing to show
				if k%2 == 0 {
					wmi.MessageStubType = waWeb.WebMessageInfo_E2E_ENCRYPTED.Enum()
				} else {
					wmi.Message = &waE2E.Message{ReactionMessage: &waE2E.ReactionMessage{Key: key, Text: str("👍")}}
				}
			case 100:
				var b bytes.Buffer
				for b.Len() < 40000 {
					b.WriteString(sentence(r, 500))
					b.WriteByte(' ')
				}
				text = b.String()
				wmi.Message = &waE2E.Message{ExtendedTextMessage: &waE2E.ExtendedTextMessage{Text: str(text)}}
			}
			msgs = append(msgs, &waHistorySync.HistorySyncMsg{Message: wmi, MsgOrderID: u64(uint64(k) + 1)})
			if text != "" {
				keep = append(keep, expMsg{ts: ts, fromMe: fromMe, text: cut(text)})
			}
		}
		if i%2 == 1 { // newest first, as the phone may send them
			for a, b := 0, len(msgs)-1; a < b; a, b = a+1, b-1 {
				msgs[a], msgs[b] = msgs[b], msgs[a]
			}
		}
		c.Messages = msgs
		c.LastMsgTimestamp = u64(last)
		c.ConversationTimestamp = u64(last)
		c.UnreadCount = u32(uint32(i % 4))
		c.TcToken = bytes.Repeat([]byte{byte(i)}, 20)
		c.TcTokenTimestamp = u64(last)
		c.NotSpam = bl(true)
		c.EndOfHistoryTransfer = bl(false)
		c.EndOfHistoryTransferType = waHistorySync.Conversation_COMPLETE_BUT_MORE_MESSAGES_REMAIN_ON_PRIMARY.Enum()
		if i%6 == 0 {
			c.Archived = bl(true)
		}
		hs.Conversations = append(hs.Conversations, &c)
		if len(keep) > histKeep {
			keep = keep[len(keep)-histKeep:] // ascending: the newest histKeep
		}
		e.ts = last
		e.msgs = keep
		exps = append(exps, e)
		hs.PhoneNumberToLidMappings = append(hs.PhoneNumberToLidMappings, &waHistorySync.PhoneNumberToLIDMapping{PnJID: str(num + "@s.whatsapp.net"), LidJID: str(lid + "@lid")})
	}
	hs.Pushnames = append(hs.Pushnames, &waHistorySync.Pushname{ID: str("4917612345678@s.whatsapp.net"), Pushname: str("Domy")})
	return hs, exps
}

func histZlib() []byte {
	hs, _ := buildHistorySync()
	raw, err := proto.Marshal(hs)
	must(err)
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, err = zw.Write(raw)
	must(err)
	must(zw.Close())
	fmt.Fprintf(os.Stderr, "HistorySync: %d bytes raw, %d bytes zlib, %d conversations\n", len(raw), zb.Len(), len(hs.Conversations))
	return zb.Bytes()
}

func histVectors() {
	alice3, bob3, addrAlice3, _, aliceSig3, _ := setup()
	bundle := bundleOf(alice3, aliceSPKID, aliceSPK, aliceSig3, aliceOPKID, aliceOPK)
	processBundleFixed("hist", bob3, addrAlice3, bundle, fixedPair(79, 67), fixedPair(83, 71))
	hs, exps := buildHistorySync()
	raw, err := proto.Marshal(hs)
	must(err)
	z := histZlib()
	m := &waE2E.Message{ProtocolMessage: &waE2E.ProtocolMessage{
		Type: waE2E.ProtocolMessage_HISTORY_SYNC_NOTIFICATION.Enum(),
		HistorySyncNotification: &waE2E.HistorySyncNotification{SyncType: waE2E.HistorySyncType_INITIAL_BOOTSTRAP.Enum(),
			ChunkOrder: u32(1), Progress: u32(100), InitialHistBootstrapInlinePayload: z}}}
	mb, err := proto.Marshal(m)
	must(err)
	padded := append(mb, bytes.Repeat([]byte{7}, 7)...)
	comment("Tachyon history bootstrap vectors (tools/signalvectors -mode hist): the phone's PreKeySignalMessage with the HistorySyncNotification, libsignal + whatsmeow protos")
	comment("hist_pkmsg: pkmsg from the phone (fresh session on Alice's bundle, one-time prekey 5); hist_pt_sha256: SHA-256 of the padded plaintext")
	msg, err := bob3.cipher(addrAlice3).Encrypt(ctx, padded)
	must(err)
	check(msg.Type() == 3, "prekey message")
	emit("hist_pkmsg", msg.Serialize())
	sum := sha256.Sum256(padded)
	emit("hist_pt_sha256", sum[:])
	emitU("hist_pt_len", uint32(len(padded)))
	emitU("hist_zlib_len", uint32(len(z)))
	emitU("hist_raw_len", uint32(len(raw)))
	emitU("hist_nconv", uint32(len(exps)))
	comment("per conversation i (newest first; the parser keeps the 32 newest): jid (number form), alt (LID user or empty), name (may be empty), ts, n kept messages, m<k>: ts/from/text ascending")
	for i, e := range exps {
		p := fmt.Sprintf("hist_c%d", i)
		emit(p+"_jid", []byte(e.jid))
		emit(p+"_alt", []byte(e.alt))
		emit(p+"_name", []byte(e.name))
		emitU(p+"_ts", uint32(e.ts))
		emitU(p+"_group", map[bool]uint32{false: 0, true: 1}[e.group])
		emitU(p+"_n", uint32(len(e.msgs)))
		for k, mm := range e.msgs {
			q := fmt.Sprintf("%s_m%d", p, k)
			emitU(q+"_ts", uint32(mm.ts))
			emitU(q+"_from", map[bool]uint32{false: 0, true: 1}[mm.fromMe])
			emit(q+"_text", []byte(mm.text))
		}
	}
	for _, l := range out {
		fmt.Println(l)
	}
	fmt.Fprintf(os.Stderr, "%d lines, pkmsg %d bytes\n", len(out), len(msg.Serialize()))
}
