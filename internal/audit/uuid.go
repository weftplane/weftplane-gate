package audit

import (
	"crypto/rand"
	"sync"
	"time"
)

// UUIDv7 layout (RFC 9562): 48-bit unix-millisecond timestamp, version 7,
// 12 bits of random clock sequence, variant 10, 62 random bits.
var randMu sync.Mutex

// NewUUIDv7 returns an RFC 9562 UUIDv7 with a RANDOM tail: only the
// timestamp is ordered — same-millisecond ids share no monotonic
// relationship (no §6.2 counter; counter parity is ledgered for the
// next audit touch). The chain never orders by id: Postgres reads
// order by the ordinal column, the memory chain is slice-linked, and
// Verify walks prev_hash linkage directly.
func NewUUIDv7() string {
	var b [16]byte
	randMu.Lock()
	if _, err := rand.Read(b[6:16]); err != nil {
		randMu.Unlock()
		panic("audit: crypto/rand unavailable: " + err.Error())
	}
	randMu.Unlock()

	ts := uint64(time.Now().UnixMilli())
	b[0] = byte(ts >> 40)
	b[1] = byte(ts >> 32)
	b[2] = byte(ts >> 24)
	b[3] = byte(ts >> 16)
	b[4] = byte(ts >> 8)
	b[5] = byte(ts)
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10

	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, 36)
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}
		out = append(out, hexDigits[v>>4], hexDigits[v&0xf])
	}
	return string(out)
}
