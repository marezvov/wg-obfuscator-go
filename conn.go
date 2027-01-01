package wgobf

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultIdleTimeout = 300 * time.Second
	maxWirePacketSize  = MaxPacketSize + stunWrapOverhead
)

// Config configures a wg-obfuscator PacketConn wrapper.
type Config struct {
	Key         string
	Masking     string // "auto", "stun", "none"
	MaxDummy    int    // max dummy padding bytes for data/cookie packets
	Version     uint8  // defaults to ObfuscationVersion (1) when zero and AllowV0 is false
	AllowV0     bool   // send unpadded v0 obfuscation when true and Version == 0
	IdleTimeout time.Duration
	Masker      Masker // optional custom Masker overriding Masking
}

type peerState struct {
	addr     net.Addr
	lastSeen time.Time
}

// PacketConn wraps a net.PacketConn with wg-obfuscator encoding/decoding and masking.
type PacketConn struct {
	inner    net.PacketConn
	cipher   *Cipher
	masker   Masker
	version  uint8
	maxDummy int
	idle     time.Duration

	encPool sync.Pool
	rawPool sync.Pool

	peerMu sync.RWMutex
	peer   peerState

	closed atomic.Bool
	done   chan struct{}
	wg     sync.WaitGroup
}

// WrapPacketConn wraps an existing UDP net.PacketConn using cfg.
func WrapPacketConn(inner net.PacketConn, cfg Config) (*PacketConn, error) {
	cipher, err := NewCipher(cfg.Key)
	if err != nil {
		return nil, err
	}
	masker := cfg.Masker
	if masker == nil {
		mode, err := ParseMaskMode(cfg.Masking)
		if err != nil {
			return nil, err
		}
		masker, err = NewMasker(mode, cipher.rng)
		if err != nil {
			return nil, err
		}
	}
	version := cfg.Version
	if version == 0 && !cfg.AllowV0 {
		version = ObfuscationVersion
	}
	maxDummy := cfg.MaxDummy
	if maxDummy < 0 {
		maxDummy = 0
	}
	if maxDummy > MaxDummyLengthTotal {
		maxDummy = MaxDummyLengthTotal
	}
	idle := cfg.IdleTimeout
	if idle <= 0 {
		idle = defaultIdleTimeout
	}

	pc := &PacketConn{
		inner:    inner,
		cipher:   cipher,
		masker:   masker,
		version:  version,
		maxDummy: maxDummy,
		idle:     idle,
		done:     make(chan struct{}),
		encPool: sync.Pool{
			New: func() any {
				b := make([]byte, 2048)
				return &b
			},
		},
		rawPool: sync.Pool{
			New: func() any {
				b := make([]byte, maxWirePacketSize)
				return &b
			},
		},
	}

	if interval := masker.TimerInterval(); interval > 0 {
		pc.wg.Add(1)
		go pc.timerLoop(interval)
	}

	return pc, nil
}

func (c *PacketConn) timerLoop(interval time.Duration) {
	defer c.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			c.peerMu.RLock()
			addr := c.peer.addr
			lastSeen := c.peer.lastSeen
			c.peerMu.RUnlock()
			if addr == nil || time.Since(lastSeen) > c.idle {
				continue
			}
			c.masker.OnTimer(func(pkt []byte) {
				if !c.closed.Load() {
					_, _ = c.inner.WriteTo(pkt, addr)
				}
			})
		}
	}
}

func (c *PacketConn) touchPeer(addr net.Addr) {
	if addr == nil {
		return
	}
	c.peerMu.Lock()
	c.peer.addr = addr
	c.peer.lastSeen = time.Now()
	c.peerMu.Unlock()
}

// ReadFrom reads, unmasks, and decodes a WireGuard packet from the underlying socket.
// Control packets (e.g. STUN Binding Request/Response) and malformed packets are
// handled internally and skipped transparently.
func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	rawPtr := c.rawPool.Get().(*[]byte)
	defer c.rawPool.Put(rawPtr)
	raw := (*rawPtr)[:cap(*rawPtr)]

	sendBack := func(pkt []byte, dst net.Addr) {
		if !c.closed.Load() && dst != nil {
			_, _ = c.inner.WriteTo(pkt, dst)
		}
	}

	for {
		n, addr, err := c.inner.ReadFrom(raw)
		if err != nil {
			return 0, nil, err
		}
		if n == 0 {
			continue
		}
		data := raw[:n]
		if !IsObfuscated(data) {
			// Pass through raw WireGuard if server allows clean packets or responds unmasked.
			c.touchPeer(addr)
			copied := copy(p, data)
			return copied, addr, nil
		}

		unwrapped, consumed, unwrapErr := c.masker.Unwrap(data, addr, sendBack)
		if unwrapErr != nil {
			continue
		}
		if consumed && len(unwrapped) == 0 {
			continue
		}
		if len(unwrapped) == 0 {
			continue
		}

		decoded, _, decErr := c.cipher.Decode(unwrapped)
		if decErr != nil {
			continue
		}
		if len(decoded) > len(p) {
			return 0, addr, ErrPacketTooLarge
		}
		c.touchPeer(addr)
		copied := copy(p, decoded)
		return copied, addr, nil
	}
}

// WriteTo encodes, masks, and sends a WireGuard packet to addr.
// It returns len(p) on success (the caller's plaintext length), not the wire length.
func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) < 4 {
		return 0, ErrPacketTooShort
	}
	c.touchPeer(addr)

	if binary.LittleEndian.Uint32(p[0:4]) == WGTypeHandshake {
		c.masker.OnHandshakeReq(func(pkt []byte) {
			if !c.closed.Load() {
				_, _ = c.inner.WriteTo(pkt, addr)
			}
		})
	}

	encPtr := c.encPool.Get().(*[]byte)
	defer c.encPool.Put(encPtr)
	encBuf := (*encPtr)[:0]

	encoded, err := c.cipher.Encode(encBuf, p, c.version, c.maxDummy)
	if err != nil {
		return 0, err
	}

	wrapPtr := c.rawPool.Get().(*[]byte)
	defer c.rawPool.Put(wrapPtr)
	wrapBuf := (*wrapPtr)[:0]

	wrapped, err := c.masker.Wrap(wrapBuf, encoded)
	if err != nil {
		return 0, err
	}

	if _, err := c.inner.WriteTo(wrapped, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close closes the underlying PacketConn and waits for any masking timer goroutine to exit.
func (c *PacketConn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	close(c.done)
	err := c.inner.Close()
	c.wg.Wait()
	return err
}

func (c *PacketConn) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *PacketConn) SetDeadline(t time.Time) error      { return c.inner.SetDeadline(t) }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { return c.inner.SetReadDeadline(t) }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return c.inner.SetWriteDeadline(t) }
