package wgobf

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"net"
	"sync"
	"testing"
	"time"
)

type fixedRNG struct {
	val  int
	fill byte
}

func (f fixedRNG) Intn(n int) int {
	if n <= 0 {
		return 0
	}
	return f.val % n
}

func (f fixedRNG) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = f.fill
	}
	return len(p), nil
}

// referenceXOR mirrors the original bit-by-bit CRC8 algorithm from ClusterM/wg-obfuscator.
func referenceXOR(buf []byte, key string) {
	length := len(buf)
	keyLen := len(key)
	cls := byte(length & 0xFF)
	var crc byte
	for i := range length {
		inbyte := byte(key[i%keyLen]) + cls + byte(keyLen)
		for range 8 {
			mix := (crc ^ inbyte) & 0x01
			crc >>= 1
			if mix != 0 {
				crc ^= 0x8C
			}
			inbyte >>= 1
		}
		buf[i] ^= crc
	}
}

func TestXORMatchesReference(t *testing.T) {
	key := "super-secret-key-123"
	lengths := []int{1, 4, 32, 148, 255, 256, 512, 1024, 2048, 2049, 3000}
	cipher, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	for _, n := range lengths {
		got := make([]byte, n)
		want := make([]byte, n)
		for i := range n {
			got[i] = byte(i*37 + 13)
			want[i] = got[i]
		}
		cipher.XORData(got)
		referenceXOR(want, key)
		if !bytes.Equal(got, want) {
			t.Fatalf("XOR mismatch for length=%d", n)
		}
		// Symmetric roundtrip
		cipher.XORData(got)
		for i := range n {
			if got[i] != byte(i*37+13) {
				t.Fatalf("XOR roundtrip mismatch at length=%d index=%d", n, i)
			}
		}
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	cipher, err := NewCipher("test-key")
	if err != nil {
		t.Fatal(err)
	}
	cipher.SetRandomSource(fixedRNG{val: 7, fill: 0xAB})

	cases := []struct {
		name     string
		wgType   uint32
		size     int
		version  uint8
		maxDummy int
	}{
		{"handshake-v1", WGTypeHandshake, 148, 1, 16},
		{"handshake-resp-v1", WGTypeHandshakeResp, 92, 1, 16},
		{"cookie-v1", WGTypeCookie, 64, 1, 16},
		{"data-small-v1", WGTypeData, 128, 1, 16},
		{"data-1024-v1", WGTypeData, 1024, 1, 16},
		{"data-large-v1", WGTypeData, 1420, 1, 16},
		{"data-huge-v1", WGTypeData, 2500, 1, 16},
		{"data-v0", WGTypeData, 128, 0, 16},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := make([]byte, tc.size)
			binary.LittleEndian.PutUint32(src[0:4], tc.wgType)
			for i := 4; i < tc.size; i++ {
				src[i] = byte(i)
			}

			enc, err := cipher.Encode(nil, src, tc.version, tc.maxDummy)
			if err != nil {
				t.Fatal(err)
			}
			if !IsObfuscated(enc) {
				t.Fatal("encoded packet looks unobfuscated")
			}

			dec, ver, err := cipher.Decode(enc)
			if err != nil {
				t.Fatal(err)
			}
			if ver != tc.version {
				t.Fatalf("version got %d want %d", ver, tc.version)
			}
			if !bytes.Equal(dec, src) {
				t.Fatalf("decoded payload mismatch: got len=%d want len=%d", len(dec), len(src))
			}
		})
	}
}

func TestSTUNWrapUnwrapAndBinding(t *testing.T) {
	masker := NewSTUNMasker(fixedRNG{val: 3, fill: 0x42})
	payload := []byte("obfuscated-wg-payload-bytes")

	wrapped, err := masker.Wrap(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != stunWrapOverhead+len(payload) {
		t.Fatalf("unexpected wrapped length %d", len(wrapped))
	}
	if !stunCheckMagic(wrapped) {
		t.Fatal("missing STUN magic cookie")
	}

	out, consumed, err := masker.Unwrap(wrapped, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !consumed || !bytes.Equal(out, payload) {
		t.Fatalf("unwrap mismatch: consumed=%v out=%x", consumed, out)
	}

	// Verify Binding Request -> Binding Success Response with valid FINGERPRINT.
	var req []byte
	masker.OnHandshakeReq(func(pkt []byte) { req = append([]byte(nil), pkt...) })
	if len(req) != 28 {
		t.Fatalf("expected 28-byte binding request, got %d", len(req))
	}
	src := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51820}
	var resp []byte
	_, consumed, err = masker.Unwrap(req, src, func(pkt []byte, _ net.Addr) {
		resp = append([]byte(nil), pkt...)
	})
	if err != nil || !consumed {
		t.Fatalf("binding req unwrap failed: consumed=%v err=%v", consumed, err)
	}
	if len(resp) != 40 || binary.BigEndian.Uint16(resp[0:2]) != stunTypeBindingResp {
		t.Fatalf("unexpected binding response len=%d type=%x", len(resp), binary.BigEndian.Uint16(resp[0:2]))
	}
	wantFP := crc32.ChecksumIEEE(resp[:32]) ^ stunFingerprintXOR
	gotFP := binary.BigEndian.Uint32(resp[36:40])
	if gotFP != wantFP {
		t.Fatalf("bad fingerprint got=%x want=%x", gotFP, wantFP)
	}
}

func TestAutoMaskerFallback(t *testing.T) {
	m, err := NewMasker(MaskAuto, fixedRNG{fill: 0x11})
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03}
	out, consumed, err := m.Unwrap(plain, nil, nil)
	if err != nil || consumed || !bytes.Equal(out, plain) {
		t.Fatalf("auto fallback failed: consumed=%v err=%v out=%x", consumed, err, out)
	}
}

func TestPacketConnConcurrentLoopback(t *testing.T) {
	aRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Key:      "loopback-key",
		Masking:  "stun",
		MaxDummy: 16,
	}
	a, err := WrapPacketConn(aRaw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	b, err := WrapPacketConn(bRaw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))

	var wg sync.WaitGroup
	const count = 32
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range count {
			pkt := make([]byte, 148)
			if i == 0 {
				binary.LittleEndian.PutUint32(pkt[0:4], WGTypeHandshake)
			} else {
				binary.LittleEndian.PutUint32(pkt[0:4], WGTypeData)
			}
			pkt[4] = byte(i)
			n, writeErr := a.WriteTo(pkt, b.LocalAddr())
			if writeErr != nil {
				t.Errorf("WriteTo failed: %v", writeErr)
				return
			}
			if n != len(pkt) {
				t.Errorf("WriteTo returned %d want %d", n, len(pkt))
				return
			}
		}
	}()

	buf := make([]byte, 2048)
	for i := range count {
		n, _, readErr := b.ReadFrom(buf)
		if readErr != nil {
			t.Fatalf("ReadFrom %d failed: %v", i, readErr)
		}
		if n != 148 {
			t.Fatalf("packet %d len=%d want 148", i, n)
		}
		if buf[4] != byte(i) {
			t.Fatalf("packet %d marker=%d want %d", i, buf[4], i)
		}
	}
	wg.Wait()
}

// Regression test: WriteTo must never shrink pooled raw buffers to length 0,
// which would starve subsequent ReadFrom calls on the same PacketConn.
func TestPacketConnWriteThenReadDoesNotShrinkPool(t *testing.T) {
	aRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bRaw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Key: "pool-key", Masking: "stun", MaxDummy: 16}
	a, err := WrapPacketConn(aRaw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := WrapPacketConn(bRaw, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
	_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))

	txBuf := make([]byte, 1392)
	binary.LittleEndian.PutUint32(txBuf[0:4], WGTypeData)
	for i := 4; i < len(txBuf); i++ {
		txBuf[i] = byte(i * 3)
	}
	rxBuf := make([]byte, 2048)

	for i := range 20 {
		if _, err := a.WriteTo(txBuf, b.LocalAddr()); err != nil {
			t.Fatalf("a.WriteTo %d: %v", i, err)
		}
		n, _, err := b.ReadFrom(rxBuf)
		if err != nil {
			t.Fatalf("b.ReadFrom %d: %v", i, err)
		}
		if n != len(txBuf) || !bytes.Equal(rxBuf[:n], txBuf) {
			t.Fatalf("b payload mismatch at %d: len=%d", i, n)
		}
		if _, err := b.WriteTo(txBuf, a.LocalAddr()); err != nil {
			t.Fatalf("b.WriteTo %d: %v", i, err)
		}
		n, _, err = a.ReadFrom(rxBuf)
		if err != nil {
			t.Fatalf("a.ReadFrom %d: %v", i, err)
		}
		if n != len(txBuf) || !bytes.Equal(rxBuf[:n], txBuf) {
			t.Fatalf("a payload mismatch at %d: len=%d", i, n)
		}
	}
}
