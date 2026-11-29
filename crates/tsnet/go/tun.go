package main

/*
#include <stdlib.h>
#include "cts.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/tailscale-wireguard-go/tun"
)

const (
	tunMTU   = 1280
	tunBatch = C.CTS_BATCH
	// txRingSlots * tunBatch = 1024 segments, matching wireguard-go QueueOutboundSize.
	txRingSlots       = 8
	minIPv4HeaderSize = 20
	ipv6HeaderSize    = 40
	minTCPHeaderSize  = 20
	tcpCsumOffset     = 16
)

// packetTun is the tun.Device wireguard-go reads Concord's packets from and writes the
// tailnet's packets to. Concord's own userspace stack sits on the other side of the C ABI.
//
// Outbound packets are copied (or GSO-split) straight into a waiting Read when the ring is
// empty, or buffered in the lazily allocated txRingSlots outbound ring while wireguard-go is
// busy; only when the ring is full does cts_send return 0 and owe Concord a `writable` wake.
type packetTun struct {
	cb             *C.cts_callbacks
	gate           *gate
	writable       func()
	onLog          func(string)
	oversizedDrops atomic.Uint64
	gsoErrors      atomic.Uint64
	events         chan tun.Event
	closed         chan struct{}
	once           sync.Once

	mu      sync.Mutex
	reader  *pendingRead
	starved bool
	read    pendingRead
	ring    [txRingSlots]txBatch
	qHead   int
	qTail   int
	qLen    int
	// views and gsoSizes are cts_send's, which Concord calls from one task at a time.
	views    [tunBatch][]byte
	gsoSizes [tunBatch]uint16

	writeMu sync.Mutex
	// ptrs and lens are C memory for deliver; free clears them.
	ptrs   *C.uintptr_t
	lens   *C.size_t
	pinner runtime.Pinner
}

// pendingRead is wireguard-go's Read while it waits; only one goroutine reads the device.
type pendingRead struct {
	bufs   [][]byte
	sizes  []int
	offset int
	n      int
	done   chan struct{}
}

// txBatch is one lazily allocated batch slot in packetTun's outbound ring.
type txBatch struct {
	bufs  [][]byte
	sizes []int
	n     int
}

func (b *txBatch) ensure() {
	if b.bufs != nil {
		return
	}
	b.bufs = make([][]byte, tunBatch)
	backing := make([]byte, tunBatch*(tunMTU+64))
	for i := range b.bufs {
		start := i * (tunMTU + 64)
		b.bufs[i] = backing[start : start+tunMTU+64]
	}
	b.sizes = make([]int, tunBatch)
}

func newPacketTun(cb *C.cts_callbacks, g *gate, onLog func(string)) *packetTun {
	t := newTun(func() {
		if g.enter() {
			C.cts_call_writable(cb)
			g.leave()
		}
	})
	t.cb, t.gate, t.onLog = cb, g, onLog
	t.ptrs = (*C.uintptr_t)(C.malloc(C.size_t(tunBatch) * C.size_t(unsafe.Sizeof(C.uintptr_t(0)))))
	t.lens = (*C.size_t)(C.malloc(C.size_t(tunBatch) * C.size_t(unsafe.Sizeof(C.size_t(0)))))
	return t
}

func newTun(writable func()) *packetTun {
	t := &packetTun{
		writable: writable,
		events:   make(chan tun.Event, 1),
		closed:   make(chan struct{}),
		read:     pendingRead{done: make(chan struct{}, 1)},
	}
	t.events <- tun.EventUp
	return t
}

// send views Concord's packets in place, valid for the call, and pushes them.
func (t *packetTun) send(packets []unsafe.Pointer, lens []C.size_t, gsoSizes []C.uint16_t) int {
	n := min(len(packets), tunBatch)
	for i := range n {
		t.views[i] = unsafe.Slice((*byte)(packets[i]), int(lens[i]))
		if i < len(gsoSizes) {
			t.gsoSizes[i] = uint16(gsoSizes[i])
		} else {
			t.gsoSizes[i] = 0
		}
	}
	took := t.push(t.views[:n], t.gsoSizes[:n])
	clear(t.views[:n])
	clear(t.gsoSizes[:n])
	return took
}

// tcpGSOOptions extracts tun.GSOOptions for a TCPv4/TCPv6 super-packet, matching tailscale's
// net/tstun/wrap.go:stackGSOToTunGSO.
func tcpGSOOptions(pkt []byte, gsoSize uint16) (tun.GSOOptions, error) {
	if len(pkt) < minIPv4HeaderSize {
		return tun.GSOOptions{}, errors.New("short IP packet")
	}
	var l3 int
	var gsoType tun.GSOType
	switch pkt[0] >> 4 {
	case 4:
		l3 = int(pkt[0]&0x0f) * 4
		if l3 < minIPv4HeaderSize {
			return tun.GSOOptions{}, errors.New("short IPv4 header")
		}
		gsoType = tun.GSOTCPv4
	case 6:
		l3 = ipv6HeaderSize
		gsoType = tun.GSOTCPv6
	default:
		return tun.GSOOptions{}, errors.New("unsupported IP version")
	}
	if len(pkt) < l3+minTCPHeaderSize {
		return tun.GSOOptions{}, errors.New("short TCP packet")
	}
	l4 := int(pkt[l3+12]>>4) * 4
	if l4 < minTCPHeaderSize || len(pkt) < l3+l4 {
		return tun.GSOOptions{}, errors.New("short TCP header")
	}
	return tun.GSOOptions{
		GSOType:    gsoType,
		HdrLen:     uint16(l3 + l4),
		CsumStart:  uint16(l3),
		CsumOffset: tcpCsumOffset,
		GSOSize:    gsoSize,
	}, nil
}

func (t *packetTun) reportLog(counter *atomic.Uint64, msg func(uint64) string) {
	n := counter.Add(1)
	if t.onLog != nil && (n == 1 || n&(n-1) == 0) {
		t.onLog(msg(n))
	}
}

func (t *packetTun) fillBatch(packets [][]byte, gsoSizes []uint16, bufs [][]byte, sizes []int, offset int) (taken, out int) {
	for taken < len(packets) && out < len(bufs) {
		pkt := packets[taken]
		var gso uint16
		if taken < len(gsoSizes) {
			gso = gsoSizes[taken]
		}
		if gso == 0 {
			if offset+len(pkt) > len(bufs[out]) {
				bufs[out] = make([]byte, offset+len(pkt))
			}
			sizes[out] = copy(bufs[out][offset:], pkt)
			out++
			taken++
			continue
		}
		opts, err := tcpGSOOptions(pkt, gso)
		if err != nil {
			t.reportLog(&t.gsoErrors, func(n uint64) string {
				return fmt.Sprintf("invalid TCP GSO frame (total=%d): %v", n, err)
			})
			taken++
			continue
		}
		payloadLen := len(pkt) - int(opts.HdrLen)
		if payloadLen <= int(gso) {
			// Single-segment GSO frame: copy into bufs[out] and finalize the TCP checksum
			// there rather than passing NeedsCsum to tun.GSOSplit, which mutates its input
			// slice in place (pkt views read-only Rust memory across CGo).
			if offset+len(pkt) > len(bufs[out]) {
				bufs[out] = make([]byte, offset+len(pkt))
			}
			dst := bufs[out][offset : offset+len(pkt)]
			copy(dst, pkt)
			cSumAt := int(opts.CsumStart) + int(opts.CsumOffset)
			if cSumAt+1 < len(dst) {
				initial := binary.BigEndian.Uint16(dst[cSumAt:])
				dst[cSumAt], dst[cSumAt+1] = 0, 0
				binary.BigEndian.PutUint16(dst[cSumAt:], ^tun.Checksum(dst[opts.CsumStart:], initial))
			}
			sizes[out] = len(pkt)
			out++
			taken++
			continue
		}
		need := (payloadLen + int(gso) - 1) / int(gso)
		if out+need > len(bufs) {
			if out > 0 {
				break
			}
			t.reportLog(&t.oversizedDrops, func(n uint64) string {
				return fmt.Sprintf("dropping oversized TCP GSO frame (%d segments exceed batch %d; total=%d)", need, len(bufs), n)
			})
			taken++
			continue
		}
		n, err := tun.GSOSplit(pkt, opts, bufs[out:], sizes[out:], offset)
		if err != nil {
			t.reportLog(&t.gsoErrors, func(total uint64) string {
				return fmt.Sprintf("splitting TCP GSO frame (total=%d): %v", total, err)
			})
		} else {
			out += n
		}
		taken++
	}
	return taken, out
}

// push copies or GSO-splits packets handed over by Concord straight into the waiting Read, or
// into the outbound ring while Read is busy, returning how many input packets it took.
func (t *packetTun) push(packets [][]byte, gsoSizes []uint16) int {
	t.mu.Lock()
	if t.isClosed() {
		t.mu.Unlock()
		return 0
	}
	if t.qLen == 0 && t.reader != nil {
		r := t.reader
		t.reader = nil
		t.mu.Unlock()
		return t.pushDirect(r, packets, gsoSizes)
	}
	if t.qLen == txRingSlots {
		t.starved = true
		t.mu.Unlock()
		return 0
	}
	slot := &t.ring[t.qTail]
	t.mu.Unlock()
	return t.pushRing(slot, packets, gsoSizes)
}

func (t *packetTun) pushDirect(r *pendingRead, packets [][]byte, gsoSizes []uint16) int {
	taken, out := t.fillBatch(packets, gsoSizes, r.bufs, r.sizes, r.offset)
	if out == 0 {
		t.mu.Lock()
		if t.isClosed() {
			// Read either already saw taken==true after <-t.closed and is waiting on
			// <-r.done, or has not checked t.reader yet; signaling r.n = 0 wakes it with
			// os.ErrClosed in both orders.
			t.mu.Unlock()
			r.n = 0
			r.done <- struct{}{}
			return taken
		}
		t.reader = r
		t.mu.Unlock()
		return taken
	}
	r.n = out
	r.done <- struct{}{}
	return taken
}

func (t *packetTun) pushRing(slot *txBatch, packets [][]byte, gsoSizes []uint16) int {
	slot.ensure()
	taken, out := t.fillBatch(packets, gsoSizes, slot.bufs, slot.sizes, 0)
	if out == 0 {
		return taken
	}
	t.mu.Lock()
	if t.isClosed() {
		t.mu.Unlock()
		return taken
	}
	if t.qLen == 0 && t.reader != nil && out <= len(t.reader.bufs) {
		r := t.reader
		t.reader = nil
		t.mu.Unlock()
		for i := range out {
			r.sizes[i] = copy(r.bufs[i][r.offset:], slot.bufs[i][:slot.sizes[i]])
		}
		r.n = out
		r.done <- struct{}{}
		return taken
	}
	slot.n = out
	t.qTail = (t.qTail + 1) % txRingSlots
	t.qLen++
	t.mu.Unlock()
	return taken
}

func (t *packetTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	t.mu.Lock()
	if t.qLen > 0 {
		slot := &t.ring[t.qHead]
		t.mu.Unlock()
		n := min(slot.n, len(bufs))
		for i := range n {
			sizes[i] = copy(bufs[i][offset:], slot.bufs[i][:slot.sizes[i]])
		}
		t.mu.Lock()
		t.qHead = (t.qHead + 1) % txRingSlots
		t.qLen--
		starved := t.starved
		t.starved = false
		closed := t.isClosed()
		t.mu.Unlock()
		if starved && !closed {
			t.writable()
		}
		return n, nil
	}
	r := &t.read
	r.bufs, r.sizes, r.offset = bufs, sizes, offset
	t.reader = r
	starved := t.starved
	t.starved = false
	t.mu.Unlock()
	if starved && !t.isClosed() {
		t.writable()
	}
	select {
	case <-r.done:
		if r.n == 0 {
			return 0, os.ErrClosed
		}
		return r.n, nil
	case <-t.closed:
	}
	t.mu.Lock()
	taken := t.reader != r
	t.reader = nil
	t.mu.Unlock()
	if taken {
		<-r.done
		if r.n == 0 {
			return 0, os.ErrClosed
		}
		return r.n, nil
	}
	return 0, os.ErrClosed
}

// Write hands wireguard-go's decrypted packets to Concord in one call; the buffers are pinned
// for the call only, and Concord copies them before it returns.
func (t *packetTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if t.ptrs == nil || !t.gate.enter() {
		return 0, os.ErrClosed
	}
	defer t.gate.leave()
	ptrs := unsafe.Slice(t.ptrs, tunBatch)
	lens := unsafe.Slice(t.lens, tunBatch)
	done := 0
	for done < len(bufs) {
		n := 0
		for n < tunBatch && done+n < len(bufs) {
			p := bufs[done+n][offset:]
			if len(p) == 0 {
				done++
				continue
			}
			t.pinner.Pin(&p[0])
			ptrs[n] = C.uintptr_t(uintptr(unsafe.Pointer(&p[0])))
			lens[n] = C.size_t(len(p))
			n++
		}
		if n > 0 {
			C.cts_call_deliver(t.cb, (**C.uint8_t)(unsafe.Pointer(t.ptrs)), t.lens, C.size_t(n))
			t.pinner.Unpin()
		}
		done += n
	}
	return len(bufs), nil
}

func (t *packetTun) MTU() (int, error)        { return tunMTU, nil }
func (t *packetTun) Name() (string, error)    { return "concord", nil }
func (t *packetTun) Events() <-chan tun.Event { return t.events }
func (t *packetTun) BatchSize() int           { return tunBatch }
func (t *packetTun) File() *os.File           { return nil }

func (t *packetTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *packetTun) isClosed() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

func (t *packetTun) free() {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	C.free(unsafe.Pointer(t.ptrs))
	C.free(unsafe.Pointer(t.lens))
	t.ptrs, t.lens = nil, nil
}
