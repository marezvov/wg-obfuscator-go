package wgobf

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"sync"
)

const (
	// ObfuscationVersion matches ClusterM/wg-obfuscator v1.6 OBFUSCATION_VERSION.
	ObfuscationVersion uint8 = 1

	// KeystreamRowMax caps the cached keystream length per (length mod 256) row.
	// Packets longer than this are still processed; the tail is computed on the fly.
	KeystreamRowMax = 2048

	// MaxDummyLengthTotal is the maximum packet length after dummy padding is added.
	MaxDummyLengthTotal = 1024

	// MaxDummyLengthHandshake is the upper bound (exclusive) for handshake dummy padding.
	MaxDummyLengthHandshake = 512

	// MaxDummyLengthDataDefault matches MAX_DUMMY_LENGTH_DATA_DEFAULT in wg-obfuscator.h.
	MaxDummyLengthDataDefault = 4

	// WireGuard packet types (little-endian uint32 at offset 0).
	WGTypeHandshake     uint32 = 0x01
	WGTypeHandshakeResp uint32 = 0x02
	WGTypeCookie        uint32 = 0x03
	WGTypeData          uint32 = 0x04

	// MaxPacketSize matches BUFFER_SIZE in wg-obfuscator.h.
	MaxPacketSize = 65535
)

var (
	ErrEmptyKey      = errors.New("wgobf: obfuscation key must not be empty")
	ErrPacketTooShort = errors.New("wgobf: packet shorter than 4 bytes")
	ErrPacketTooLarge = errors.New("wgobf: packet exceeds maximum size")
	ErrInvalidDummy  = errors.New("wgobf: invalid dummy padding length")
)

var (
	crcTablesOnce sync.Once
	crcA          [256]byte
	crcB          [256]byte
)

func crc8Step(crc, inbyte byte) byte {
	for range 8 {
		mix := (crc ^ inbyte) & 0x01
		crc >>= 1
		if mix != 0 {
			crc ^= 0x8C
		}
		inbyte >>= 1
	}
	return crc
}

func initCRCTables() {
	crcTablesOnce.Do(func() {
		for i := range 256 {
			crcA[i] = crc8Step(byte(i), 0)
			crcB[i] = crc8Step(0, byte(i))
		}
	})
}

type keystreamRow struct {
	data  []byte
	valid int
	crc   byte
}

// RandomSource provides randomness for header obfuscation, dummy lengths, and STUN txids.
// Implementations must be safe for concurrent use if shared across goroutines.
type RandomSource interface {
	Intn(n int) int
	Read(p []byte) (int, error)
}

type cryptoRandSource struct{}

func (cryptoRandSource) Intn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return int(binary.LittleEndian.Uint64(b[:]) % uint64(n))
	}
	return int(v.Int64())
}

func (cryptoRandSource) Read(p []byte) (int, error) {
	return rand.Read(p)
}

// Cipher implements the ClusterM/wg-obfuscator CRC8-based XOR cipher with a
// per-instance, thread-safe lazily-grown keystream cache.
type Cipher struct {
	key []byte
	rng RandomSource

	mu   sync.RWMutex
	rows [256]keystreamRow
}

// NewCipher creates a new Cipher for the given shared obfuscation key.
func NewCipher(key string) (*Cipher, error) {
	if len(key) == 0 {
		return nil, ErrEmptyKey
	}
	initCRCTables()
	return &Cipher{
		key: []byte(key),
		rng: cryptoRandSource{},
	}, nil
}

// SetRandomSource overrides the random source (primarily for deterministic tests).
func (c *Cipher) SetRandomSource(rng RandomSource) {
	if rng != nil {
		c.rng = rng
	}
}

// IsObfuscated reports whether data appears obfuscated (i.e. not a raw WireGuard
// packet type 1..4 in little-endian uint32 at offset 0).
func IsObfuscated(data []byte) bool {
	if len(data) < 4 {
		return true
	}
	t := binary.LittleEndian.Uint32(data[0:4])
	return t < WGTypeHandshake || t > WGTypeData
}

func (c *Cipher) growRowLocked(row *keystreamRow, cls, need int) {
	if need > KeystreamRowMax {
		need = KeystreamRowMax
	}
	if row.valid >= need {
		return
	}
	if cap(row.data) < need {
		newCap := (need + 255) &^ 255
		if newCap > KeystreamRowMax {
			newCap = KeystreamRowMax
		}
		grown := make([]byte, need, newCap)
		copy(grown, row.data[:row.valid])
		row.data = grown
	} else {
		row.data = row.data[:need]
	}

	crc := row.crc
	keyLen := len(c.key)
	ki := row.valid % keyLen
	clsByte := byte(cls)
	lenByte := byte(keyLen)
	for i := row.valid; i < need; i++ {
		inbyte := c.key[ki] + clsByte + lenByte
		crc = crcA[crc] ^ crcB[inbyte]
		row.data[i] = crc
		ki++
		if ki == keyLen {
			ki = 0
		}
	}
	row.valid = need
	row.crc = crc
}

func xorSlice(dst, ks []byte) {
	n := len(ks)
	i := 0
	for ; i+8 <= n; i += 8 {
		a := binary.LittleEndian.Uint64(dst[i : i+8])
		b := binary.LittleEndian.Uint64(ks[i : i+8])
		binary.LittleEndian.PutUint64(dst[i:i+8], a^b)
	}
	for ; i < n; i++ {
		dst[i] ^= ks[i]
	}
}

// XORData XORs buf in place with the key-derived CRC8 keystream.
func (c *Cipher) XORData(buf []byte) {
	length := len(buf)
	if length == 0 {
		return
	}
	cls := length & 0xFF
	cachedTarget := length
	if cachedTarget > KeystreamRowMax {
		cachedTarget = KeystreamRowMax
	}

	c.mu.RLock()
	if c.rows[cls].valid < cachedTarget {
		c.mu.RUnlock()
		c.mu.Lock()
		c.growRowLocked(&c.rows[cls], cls, cachedTarget)
		c.mu.Unlock()
		c.mu.RLock()
	}

	row := &c.rows[cls]
	n := length
	if row.valid < n {
		n = row.valid
	}
	var tailCRC byte
	if n > 0 {
		xorSlice(buf[:n], row.data[:n])
		tailCRC = row.crc
	}
	c.mu.RUnlock()

	if n < length {
		keyLen := len(c.key)
		ki := n % keyLen
		clsByte := byte(cls)
		lenByte := byte(keyLen)
		crc := tailCRC
		for i := n; i < length; i++ {
			inbyte := c.key[ki] + clsByte + lenByte
			crc = crcA[crc] ^ crcB[inbyte]
			buf[i] ^= crc
			ki++
			if ki == keyLen {
				ki = 0
			}
		}
	}
}

// Encode obfuscates src into dst and returns the encoded subslice of dst.
// dst must have capacity >= len(src) (and up to MaxDummyLengthTotal when padding applies).
// If dst is nil or too small, a new buffer is allocated.
func (c *Cipher) Encode(dst, src []byte, version uint8, maxDummyData int) ([]byte, error) {
	if len(src) < 4 {
		return nil, ErrPacketTooShort
	}
	if len(src) > MaxPacketSize {
		return nil, ErrPacketTooLarge
	}

	length := len(src)
	maxOut := length
	if version >= 1 && length < MaxDummyLengthTotal {
		maxOut = MaxDummyLengthTotal
	}
	if cap(dst) < maxOut {
		dst = make([]byte, maxOut)
	} else {
		dst = dst[:maxOut]
	}
	copy(dst[:length], src)

	if version >= 1 {
		packetType := binary.LittleEndian.Uint32(dst[0:4])
		rnd := byte(1 + c.rng.Intn(255))
		dst[0] ^= rnd
		dst[1] = rnd

		if length < MaxDummyLengthTotal {
			dummyLen := 0
			maxDummy := MaxDummyLengthTotal - length
			switch packetType {
			case WGTypeHandshake, WGTypeHandshakeResp:
				limit := maxDummy
				if limit > MaxDummyLengthHandshake {
					limit = MaxDummyLengthHandshake
				}
				if limit > 0 {
					dummyLen = c.rng.Intn(limit)
				}
			case WGTypeCookie, WGTypeData:
				if maxDummyData > 0 {
					limit := maxDummy
					if limit > maxDummyData {
						limit = maxDummyData
					}
					if limit > 0 {
						dummyLen = c.rng.Intn(limit)
					}
				}
			}
			dst[2] = byte(dummyLen & 0xFF)
			dst[3] = byte(dummyLen >> 8)
			if dummyLen > 0 {
				end := length + dummyLen
				for i := length; i < end; i++ {
					dst[i] = 0xFF
				}
				length = end
			}
		}
	}

	out := dst[:length]
	c.XORData(out)
	return out, nil
}

// Decode deobfuscates buf in place and returns the decoded subslice and detected version.
func (c *Cipher) Decode(buf []byte) ([]byte, uint8, error) {
	if len(buf) < 4 {
		return nil, 0, ErrPacketTooShort
	}

	c.XORData(buf)

	if !IsObfuscated(buf) {
		return buf, 0, nil
	}

	buf[0] ^= buf[1]
	dummyLen := int(binary.LittleEndian.Uint16(buf[2:4]))
	if dummyLen > len(buf)-4 {
		return nil, 0, ErrInvalidDummy
	}
	length := len(buf) - dummyLen
	buf[1] = 0
	buf[2] = 0
	buf[3] = 0
	return buf[:length], 1, nil
}
