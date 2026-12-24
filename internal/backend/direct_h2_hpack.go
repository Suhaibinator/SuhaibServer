package backend

import (
	"errors"

	"golang.org/x/net/http2/hpack"
)

// HPACK (RFC 7541) support for the direct HTTP/2 connection loop.
//
// The decoder keeps a dynamic table in reusable byte buffers and hands each
// decoded field to a sink as byte slices, so steady-state request decoding
// does not allocate. The encoder is stateless: it never inserts into the
// peer's dynamic table, which keeps header blocks independent of write order
// across concurrently running streams. It emits a dynamic table size update to
// zero at the start of the first header block on each connection.

var errHpack = errors.New("hpack: invalid header block")

type hpackStaticEntry struct {
	name, value string
}

var hpackStaticTable = [...]hpackStaticEntry{
	{":authority", ""},
	{":method", "GET"},
	{":method", "POST"},
	{":path", "/"},
	{":path", "/index.html"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "200"},
	{":status", "204"},
	{":status", "206"},
	{":status", "304"},
	{":status", "400"},
	{":status", "404"},
	{":status", "500"},
	{"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"},
	{"accept-language", ""},
	{"accept-ranges", ""},
	{"accept", ""},
	{"access-control-allow-origin", ""},
	{"age", ""},
	{"allow", ""},
	{"authorization", ""},
	{"cache-control", ""},
	{"content-disposition", ""},
	{"content-encoding", ""},
	{"content-language", ""},
	{"content-length", ""},
	{"content-location", ""},
	{"content-range", ""},
	{"content-type", ""},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"expect", ""},
	{"expires", ""},
	{"from", ""},
	{"host", ""},
	{"if-match", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"if-range", ""},
	{"if-unmodified-since", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"max-forwards", ""},
	{"proxy-authenticate", ""},
	{"proxy-authorization", ""},
	{"range", ""},
	{"referer", ""},
	{"refresh", ""},
	{"retry-after", ""},
	{"server", ""},
	{"set-cookie", ""},
	{"strict-transport-security", ""},
	{"transfer-encoding", ""},
	{"user-agent", ""},
	{"vary", ""},
	{"via", ""},
	{"www-authenticate", ""},
}

// hpackStaticNameIndex maps a lowercase field name to its first static index.
var hpackStaticNameIndex = func() map[string]uint8 {
	m := make(map[string]uint8, len(hpackStaticTable))
	for i := len(hpackStaticTable) - 1; i >= 0; i-- {
		m[hpackStaticTable[i].name] = uint8(i + 1)
	}
	return m
}()

const (
	hpackEntryOverhead    = 32
	hpackDefaultTableSize = 4096
	hpackMaxIntegerOctets = 5
	hpackMaxStringLength  = 1 << 20
)

// hpackStaticBytes holds the static table as byte slices so lookups never
// convert strings on the decode path.
var hpackStaticBytes = func() [len(hpackStaticTable)][2][]byte {
	var t [len(hpackStaticTable)][2][]byte
	for i, e := range hpackStaticTable {
		t[i][0] = []byte(e.name)
		t[i][1] = []byte(e.value)
	}
	return t
}()

type hpackEntry struct {
	buf     []byte // name followed by value
	nameLen int
}

func (e *hpackEntry) name() []byte  { return e.buf[:e.nameLen] }
func (e *hpackEntry) value() []byte { return e.buf[e.nameLen:] }
func (e *hpackEntry) size() uint32  { return uint32(len(e.buf)) + hpackEntryOverhead }

// hpackSink receives each decoded field. The slices are only valid for the
// duration of the call.
type hpackSink interface {
	hpackField(name, value []byte) error
}

type hpackAppendWriter struct{ b []byte }

func (w *hpackAppendWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	return len(p), nil
}

// shrink drops a buffer that one unusually large field grew.
func (w *hpackAppendWriter) shrink() {
	if cap(w.b) > 16<<10 {
		w.b = nil
	}
}

type hpackDecoder struct {
	ring  []hpackEntry // circular buffer, ring[first] is the oldest entry
	first int
	n     int
	size  uint32
	max   uint32 // current table size limit chosen by the peer's encoder
	limit uint32 // SETTINGS_HEADER_TABLE_SIZE we advertised

	free    [][]byte
	nameBuf hpackAppendWriter
	valBuf  hpackAppendWriter
}

func (d *hpackDecoder) init(limit uint32) {
	d.max = limit
	d.limit = limit
}

func (d *hpackDecoder) at(i int) *hpackEntry {
	return &d.ring[(d.first+d.n-i)%len(d.ring)]
}

func (d *hpackDecoder) lookup(idx uint64) (name, value []byte, ok bool) {
	if idx == 0 {
		return nil, nil, false
	}
	if idx <= uint64(len(hpackStaticTable)) {
		e := &hpackStaticBytes[idx-1]
		return e[0], e[1], true
	}
	di := idx - uint64(len(hpackStaticTable))
	if di > uint64(d.n) {
		return nil, nil, false
	}
	e := d.at(int(di))
	return e.name(), e.value(), true
}

func (d *hpackDecoder) evictOldest() {
	e := &d.ring[d.first]
	d.size -= e.size()
	if cap(e.buf) <= 512 && len(d.free) < 64 {
		d.free = append(d.free, e.buf[:0])
	}
	*e = hpackEntry{}
	d.first = (d.first + 1) % len(d.ring)
	d.n--
	if d.n == 0 {
		d.first = 0
	}
}

func (d *hpackDecoder) evictTo(limit uint32) {
	for d.size > limit && d.n > 0 {
		d.evictOldest()
	}
}

func (d *hpackDecoder) add(name, value []byte) {
	sz := uint32(len(name)+len(value)) + hpackEntryOverhead
	if sz > d.max {
		d.evictTo(0)
		return
	}
	d.evictTo(d.max - sz)
	if d.n == len(d.ring) {
		grown := make([]hpackEntry, max(8, 2*len(d.ring)))
		for i := 0; i < d.n; i++ {
			grown[i] = d.ring[(d.first+i)%len(d.ring)]
		}
		d.ring = grown
		d.first = 0
	}
	var buf []byte
	need := len(name) + len(value)
	for i := len(d.free) - 1; i >= 0; i-- {
		if cap(d.free[i]) >= need {
			buf = d.free[i]
			d.free[i] = d.free[len(d.free)-1]
			d.free[len(d.free)-1] = nil
			d.free = d.free[:len(d.free)-1]
			break
		}
	}
	if buf == nil {
		buf = make([]byte, 0, max(need, 64))
	}
	buf = append(buf[:0], name...)
	buf = append(buf, value...)
	d.ring[(d.first+d.n)%len(d.ring)] = hpackEntry{buf: buf, nameLen: len(name)}
	d.n++
	d.size += sz
}

// readHpackInt decodes an integer with an n-bit prefix (RFC 7541 section 5.1).
func readHpackInt(p []byte, n uint8) (uint64, []byte, bool) {
	if len(p) == 0 {
		return 0, p, false
	}
	mask := uint64(1)<<n - 1
	v := uint64(p[0]) & mask
	p = p[1:]
	if v < mask {
		return v, p, true
	}
	var m uint
	for i := 0; i < hpackMaxIntegerOctets; i++ {
		if len(p) == 0 {
			return 0, p, false
		}
		b := p[0]
		p = p[1:]
		v += uint64(b&0x7f) << m
		if b&0x80 == 0 {
			return v, p, true
		}
		m += 7
	}
	return 0, p, false
}

func (d *hpackDecoder) readString(p []byte, w *hpackAppendWriter) ([]byte, []byte, bool) {
	if len(p) == 0 {
		return nil, p, false
	}
	huff := p[0]&0x80 != 0
	n, rest, ok := readHpackInt(p, 7)
	if !ok || n > uint64(len(rest)) || n > hpackMaxStringLength {
		return nil, p, false
	}
	s := rest[:n]
	rest = rest[n:]
	if !huff {
		return s, rest, true
	}
	w.b = w.b[:0]
	if _, err := hpack.HuffmanDecode(w, s); err != nil {
		return nil, rest, false
	}
	return w.b, rest, true
}

// decode decodes one complete header block, sending fields to sink in order.
func (d *hpackDecoder) decode(p []byte, sink hpackSink) error {
	sawField := false
	for len(p) > 0 {
		b := p[0]
		switch {
		case b&0x80 != 0: // Indexed header field.
			idx, rest, ok := readHpackInt(p, 7)
			if !ok {
				return errHpack
			}
			name, value, ok := d.lookup(idx)
			if !ok {
				return errHpack
			}
			p = rest
			sawField = true
			if err := sink.hpackField(name, value); err != nil {
				return err
			}
		case b&0xe0 == 0x20: // Dynamic table size update.
			if sawField {
				return errHpack
			}
			sz, rest, ok := readHpackInt(p, 5)
			if !ok || sz > uint64(d.limit) {
				return errHpack
			}
			p = rest
			d.max = uint32(sz)
			d.evictTo(d.max)
		default:
			indexing := b&0xc0 == 0x40
			prefix := uint8(4)
			if indexing {
				prefix = 6
			}
			idx, rest, ok := readHpackInt(p, prefix)
			if !ok {
				return errHpack
			}
			p = rest
			var name []byte
			if idx == 0 {
				name, p, ok = d.readString(p, &d.nameBuf)
			} else {
				name, _, ok = d.lookup(idx)
			}
			if !ok {
				return errHpack
			}
			var value []byte
			value, p, ok = d.readString(p, &d.valBuf)
			if !ok {
				return errHpack
			}
			sawField = true
			if err := sink.hpackField(name, value); err != nil {
				return err
			}
			if indexing {
				d.add(name, value)
			}
		}
	}
	// One huge field must not pin its decoded size for the connection's life.
	d.nameBuf.shrink()
	d.valBuf.shrink()
	return nil
}

func appendHpackInt(dst []byte, first byte, n uint8, v uint64) []byte {
	mask := uint64(1)<<n - 1
	if v < mask {
		return append(dst, first|byte(v))
	}
	dst = append(dst, first|byte(mask))
	v -= mask
	for v >= 0x80 {
		dst = append(dst, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendHpackRawString(dst, s []byte) []byte {
	dst = appendHpackInt(dst, 0, 7, uint64(len(s)))
	return append(dst, s...)
}

func appendHpackRawStringS(dst []byte, s string) []byte {
	dst = appendHpackInt(dst, 0, 7, uint64(len(s)))
	return append(dst, s...)
}

// appendHpackStatus encodes :status using a static index when one exists.
func appendHpackStatus(dst []byte, code int) []byte {
	switch code {
	case 200:
		return append(dst, 0x80|8)
	case 204:
		return append(dst, 0x80|9)
	case 206:
		return append(dst, 0x80|10)
	case 304:
		return append(dst, 0x80|11)
	case 400:
		return append(dst, 0x80|12)
	case 404:
		return append(dst, 0x80|13)
	case 500:
		return append(dst, 0x80|14)
	}
	dst = append(dst, 0x08) // literal without indexing, name index 8 (:status)
	return append(dst, 3, byte('0'+code/100%10), byte('0'+code/10%10), byte('0'+code%10))
}

// appendHpackField encodes a literal field without indexing. lowerName must
// already be lowercase.
func appendHpackField(dst, lowerName, value []byte) []byte {
	if idx, ok := hpackStaticNameIndex[string(lowerName)]; ok {
		dst = appendHpackInt(dst, 0, 4, uint64(idx))
	} else {
		dst = append(dst, 0)
		dst = appendHpackRawString(dst, lowerName)
	}
	return appendHpackRawString(dst, value)
}

func appendHpackFieldS(dst []byte, lowerName, value string) []byte {
	if idx, ok := hpackStaticNameIndex[lowerName]; ok {
		dst = appendHpackInt(dst, 0, 4, uint64(idx))
	} else {
		dst = append(dst, 0)
		dst = appendHpackRawStringS(dst, lowerName)
	}
	return appendHpackRawStringS(dst, value)
}

// appendLowerASCII appends b lowercased.
func appendLowerASCII(dst, b []byte) []byte {
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}
