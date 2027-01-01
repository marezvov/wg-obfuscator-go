package wgobf

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// MaskMode identifies how obfuscated UDP packets are masked on the wire.
type MaskMode string

const (
	MaskNone MaskMode = "none"
	MaskSTUN MaskMode = "stun"
	MaskAuto MaskMode = "auto"
)

// ErrMaskMismatch indicates an incoming packet does not belong to a specific masker.
var ErrMaskMismatch = errors.New("wgobf: packet does not match masking format")

// Masker transforms already-obfuscated UDP payloads into a cover protocol and back.
// Custom masking implementations (e.g. DTLS, QUIC Initial, SIP) implement this interface.
type Masker interface {
	Name() string
	Wrap(dst, payload []byte) ([]byte, error)
	Unwrap(packet []byte, src net.Addr, sendBack func([]byte, net.Addr)) (payload []byte, consumed bool, err error)
	OnHandshakeReq(sendForward func([]byte))
	OnTimer(sendForward func([]byte))
	TimerInterval() time.Duration
}

// ParseMaskMode parses a masking mode name (case-insensitive). Empty string defaults to "auto".
func ParseMaskMode(s string) (MaskMode, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "AUTO":
		return MaskAuto, nil
	case "NONE":
		return MaskNone, nil
	case "STUN":
		return MaskSTUN, nil
	default:
		return "", fmt.Errorf("wgobf: unknown masking mode %q", s)
	}
}

// NewMasker returns a Masker for the given mode.
func NewMasker(mode MaskMode, rng RandomSource) (Masker, error) {
	if rng == nil {
		rng = cryptoRandSource{}
	}
	switch mode {
	case MaskNone:
		return NoneMasker{}, nil
	case MaskSTUN:
		return NewSTUNMasker(rng), nil
	case MaskAuto:
		// Outbound packets use no extra framing unless a peer-specific masker is selected;
		// inbound packets auto-detect registered maskers.
		return NewAutoMasker(NewSTUNMasker(rng)), nil
	default:
		return nil, fmt.Errorf("wgobf: unknown masking mode %q", mode)
	}
}

// NoneMasker performs no outer protocol framing.
type NoneMasker struct{}

func (NoneMasker) Name() string { return "NONE" }

func (NoneMasker) Wrap(dst, payload []byte) ([]byte, error) {
	if len(payload) > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}
	if cap(dst) < len(payload) {
		out := make([]byte, len(payload))
		copy(out, payload)
		return out, nil
	}
	dst = dst[:len(payload)]
	copy(dst, payload)
	return dst, nil
}

func (NoneMasker) Unwrap(packet []byte, _ net.Addr, _ func([]byte, net.Addr)) ([]byte, bool, error) {
	return packet, false, nil
}

func (NoneMasker) OnHandshakeReq(func([]byte)) {}
func (NoneMasker) OnTimer(func([]byte))        {}
func (NoneMasker) TimerInterval() time.Duration {
	return 0
}

// AutoMasker tries candidate maskers on inbound packets and passes unmatched data through.
// For outbound packets it matches ClusterM/wg-obfuscator default behavior (no wrapping
// when no masking handler was explicitly configured).
type AutoMasker struct {
	candidates []Masker
}

func NewAutoMasker(candidates ...Masker) *AutoMasker {
	return &AutoMasker{candidates: candidates}
}

func (a *AutoMasker) Name() string { return "AUTO" }

func (a *AutoMasker) Wrap(dst, payload []byte) ([]byte, error) {
	return NoneMasker{}.Wrap(dst, payload)
}

func (a *AutoMasker) Unwrap(packet []byte, src net.Addr, sendBack func([]byte, net.Addr)) ([]byte, bool, error) {
	for _, m := range a.candidates {
		payload, consumed, err := m.Unwrap(packet, src, sendBack)
		if errors.Is(err, ErrMaskMismatch) {
			continue
		}
		return payload, consumed, err
	}
	return packet, false, nil
}

func (a *AutoMasker) OnHandshakeReq(func([]byte))  {}
func (a *AutoMasker) OnTimer(func([]byte))         {}
func (a *AutoMasker) TimerInterval() time.Duration { return 0 }
