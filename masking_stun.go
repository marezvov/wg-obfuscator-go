package wgobf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"time"
)

const (
	stunTypeBindingReq  uint16 = 0x0001
	stunTypeBindingResp uint16 = 0x0101
	stunTypeDataInd     uint16 = 0x0115

	stunAttrXorMapped   uint16 = 0x0020
	stunAttrFingerprint uint16 = 0x8028
	stunAttrData        uint16 = 0x0013

	stunHeaderSize    = 20
	stunAttrHdrSize   = 4
	stunWrapOverhead  = stunHeaderSize + stunAttrHdrSize
	stunFingerprintXOR = 0x5354554e
	stunTimerInterval = 10 * time.Second
)

var stunMagicCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}

var ErrInvalidSTUN = errors.New("wgobf: malformed STUN packet")

// STUNMasker wraps obfuscated WireGuard packets into STUN Data Indications (0x0115)
// and emits periodic STUN Binding Requests (0x0001), matching ClusterM/wg-obfuscator.
type STUNMasker struct {
	rng RandomSource
}

func NewSTUNMasker(rng RandomSource) *STUNMasker {
	if rng == nil {
		rng = cryptoRandSource{}
	}
	return &STUNMasker{rng: rng}
}

func (s *STUNMasker) Name() string { return "STUN" }

func (s *STUNMasker) TimerInterval() time.Duration { return stunTimerInterval }

func stunCheckMagic(buf []byte) bool {
	return len(buf) >= 8 && bytes.Equal(buf[4:8], stunMagicCookie[:])
}

func stunWriteHeader(dst []byte, msgType, msgLen uint16, txid [12]byte) {
	binary.BigEndian.PutUint16(dst[0:2], msgType)
	binary.BigEndian.PutUint16(dst[2:4], msgLen)
	copy(dst[4:8], stunMagicCookie[:])
	copy(dst[8:20], txid[:])
}

func stunAppendFingerprint(pkt []byte, curLen int) int {
	b := pkt[curLen : curLen+8]
	binary.BigEndian.PutUint16(b[0:2], stunAttrFingerprint)
	binary.BigEndian.PutUint16(b[2:4], 4)
	fp := crc32.ChecksumIEEE(pkt[:curLen]) ^ stunFingerprintXOR
	binary.BigEndian.PutUint32(b[4:8], fp)
	return 8
}

func (s *STUNMasker) buildBindingRequest() []byte {
	var txid [12]byte
	_, _ = s.rng.Read(txid[:])
	out := make([]byte, stunHeaderSize+8)
	// Set final STUN message length before computing RFC 5389 FINGERPRINT.
	stunWriteHeader(out, stunTypeBindingReq, 8, txid)
	mlen := stunAppendFingerprint(out, stunHeaderSize)
	return out[:stunHeaderSize+mlen]
}

func buildBindingResponse(txid [12]byte, src net.Addr) []byte {
	udpAddr, ok := src.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return nil
	}
	ip4 := udpAddr.IP.To4()
	if ip4 != nil {
		out := make([]byte, stunHeaderSize+12+8)
		stunWriteHeader(out, stunTypeBindingResp, 12+8, txid)
		attr := out[stunHeaderSize : stunHeaderSize+12]
		binary.BigEndian.PutUint16(attr[0:2], stunAttrXorMapped)
		binary.BigEndian.PutUint16(attr[2:4], 8)
		attr[4] = 0
		attr[5] = 0x01 // IPv4
		port := uint16(udpAddr.Port)
		attr[6] = byte(port>>8) ^ stunMagicCookie[0]
		attr[7] = byte(port) ^ stunMagicCookie[1]
		for i := range 4 {
			attr[8+i] = ip4[i] ^ stunMagicCookie[i]
		}
		mlen := 12
		mlen += stunAppendFingerprint(out, stunHeaderSize+mlen)
		return out[:stunHeaderSize+mlen]
	}

	ip16 := udpAddr.IP.To16()
	if ip16 == nil {
		return nil
	}
	out := make([]byte, stunHeaderSize+24+8)
	stunWriteHeader(out, stunTypeBindingResp, 24+8, txid)
	attr := out[stunHeaderSize : stunHeaderSize+24]
	binary.BigEndian.PutUint16(attr[0:2], stunAttrXorMapped)
	binary.BigEndian.PutUint16(attr[2:4], 20)
	attr[4] = 0
	attr[5] = 0x02 // IPv6
	port := uint16(udpAddr.Port)
	attr[6] = byte(port>>8) ^ stunMagicCookie[0]
	attr[7] = byte(port) ^ stunMagicCookie[1]
	for i := range 4 {
		attr[8+i] = ip16[i] ^ stunMagicCookie[i]
	}
	for i := range 12 {
		attr[12+i] = ip16[4+i] ^ txid[i]
	}
	mlen := 24
	mlen += stunAppendFingerprint(out, stunHeaderSize+mlen)
	return out[:stunHeaderSize+mlen]
}

// Wrap prepends the 20-byte STUN Data Indication header (mlen=0, matching
// ClusterM/wg-obfuscator v1.6) and the 4-byte DATA attribute header.
func (s *STUNMasker) Wrap(dst, payload []byte) ([]byte, error) {
	if len(payload) > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}
	total := stunWrapOverhead + len(payload)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	var txid [12]byte
	_, _ = s.rng.Read(txid[:])
	stunWriteHeader(dst, stunTypeDataInd, 0, txid)
	binary.BigEndian.PutUint16(dst[20:22], stunAttrData)
	binary.BigEndian.PutUint16(dst[22:24], uint16(len(payload)))
	copy(dst[stunWrapOverhead:], payload)
	return dst, nil
}

// Unwrap strips STUN framing from Data Indications or handles Binding Requests/Responses.
func (s *STUNMasker) Unwrap(packet []byte, src net.Addr, sendBack func([]byte, net.Addr)) ([]byte, bool, error) {
	if !stunCheckMagic(packet) {
		return nil, false, ErrMaskMismatch
	}
	msgType := binary.BigEndian.Uint16(packet[0:2])
	switch msgType {
	case stunTypeBindingReq:
		if len(packet) >= stunHeaderSize && sendBack != nil {
			var txid [12]byte
			copy(txid[:], packet[8:20])
			if resp := buildBindingResponse(txid, src); len(resp) > 0 {
				sendBack(resp, src)
			}
		}
		return nil, true, nil
	case stunTypeBindingResp:
		return nil, true, nil
	case stunTypeDataInd:
		if len(packet) < stunWrapOverhead {
			return nil, true, ErrInvalidSTUN
		}
		msgLen := int(binary.BigEndian.Uint16(packet[2:4]))
		if msgLen+stunHeaderSize > len(packet) {
			return nil, true, ErrInvalidSTUN
		}
		attrType := binary.BigEndian.Uint16(packet[20:22])
		if attrType != stunAttrData {
			return nil, true, ErrInvalidSTUN
		}
		dataLen := int(binary.BigEndian.Uint16(packet[22:24]))
		if dataLen+stunWrapOverhead > len(packet) {
			return nil, true, ErrInvalidSTUN
		}
		return packet[stunWrapOverhead : stunWrapOverhead+dataLen], true, nil
	default:
		// Unknown STUN message type — ignore like ClusterM/wg-obfuscator.
		return nil, true, nil
	}
}

func (s *STUNMasker) OnHandshakeReq(sendForward func([]byte)) {
	if sendForward != nil {
		sendForward(s.buildBindingRequest())
	}
}

func (s *STUNMasker) OnTimer(sendForward func([]byte)) {
	if sendForward != nil {
		sendForward(s.buildBindingRequest())
	}
}
