// ==============================================================================
// CottenDNS
// Author: tajirax
// Github: https://github.com/TaJirax/CottenDns
// Year: 2026
// ==============================================================================

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20"

	baseCodec "cottendns-go/internal/basecodec"
	"cottendns-go/internal/config"
)

var (
	ErrInvalidCodecMethod = errors.New("invalid encryption method")
	ErrInvalidCiphertext  = errors.New("invalid ciphertext")
)

const (
	chachaNonceSize = 16
	aesNonceSize    = 12
)

var cryptoBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func getCryptoBuffer(size int) *[]byte {
	bufPtr := cryptoBufferPool.Get().(*[]byte)
	if cap(*bufPtr) < size {
		b := make([]byte, size*2)
		bufPtr = &b
	}
	return bufPtr
}

func putCryptoBuffer(bufPtr *[]byte) {
	if bufPtr != nil {
		cryptoBufferPool.Put(bufPtr)
	}
}

type Codec struct {
	aead           cipher.AEAD
	method         int
	key            []byte
	encrypt        func(dst, src []byte) ([]byte, error)
	decrypt        func(dst, src []byte) ([]byte, error)
	downstreamOnce sync.Once
	downstream     *Codec
	downstreamErr  error
}

// DownstreamEncryptedFlag uses a spare bit in the existing response-mode byte.
// Old clients keep their original response format; upgraded encrypted clients
// require encrypted replies during probing, setup, and established traffic.
const DownstreamEncryptedFlag uint8 = 0x80

const downstreamHMACTagSize = 16

func (c *Codec) CiphertextOverhead() int {
	if c == nil {
		return 0
	}
	switch c.method {
	case 1:
		return downstreamHMACTagSize
	case 2:
		return chachaNonceSize + downstreamHMACTagSize
	case 3, 4, 5:
		return aesNonceSize + 16
	default:
		return 0
	}
}

func (c *Codec) downstreamCodec() (*Codec, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	c.downstreamOnce.Do(func() {
		// Direction-specific keys prevent reflecting a valid upstream query
		// as a server reply, without adding a handshake or wire bytes.
		h := hmac.New(sha256.New, c.key)
		h.Write([]byte("CottenDNS downstream v1\x00"))
		key := h.Sum(nil)[:requiredDerivedKeyLength(c.method)]
		c.downstream, c.downstreamErr = newCodecWithKey(c.method, key)
	})
	return c.downstream, c.downstreamErr
}

func (c *Codec) EncryptDownstream(data []byte, context ...[]byte) ([]byte, error) {
	codec, err := c.downstreamCodec()
	if err != nil {
		return nil, err
	}
	var aad []byte
	if len(context) > 0 {
		aad = context[0]
	}
	if codec.aead == nil {
		// Legacy methods 1/2 (XOR / raw ChaCha20) have no authentication of
		// their own, so append a truncated HMAC-SHA256 over context+ciphertext
		// (same construction as MasterDnsVPN/StormDNS). This changes the
		// downstream wire format for methods 1/2 only: an old peer configured
		// for a legacy method cannot read new replies and vice versa. There is
		// no compatible way to authenticate the old format, and the default
		// AEAD methods (3/4/5) are unchanged. Note method 1 remains weak
		// against a known-plaintext attacker, who can recover the repeating
		// XOR key (and with it the MAC key); methods 3/4/5 are recommended.
		ciphertext, err := codec.Encrypt(data)
		if err != nil {
			return nil, err
		}
		h := hmac.New(sha256.New, codec.key)
		h.Write([]byte("CottenDNS downstream hmac v1\x00"))
		h.Write(aad)
		h.Write([]byte{0})
		h.Write(ciphertext)
		return append(ciphertext, h.Sum(nil)[:downstreamHMACTagSize]...), nil
	}
	out := make([]byte, aesNonceSize, aesNonceSize+len(data)+codec.aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return codec.aead.Seal(out, out[:aesNonceSize], data, aad), nil
}

func (c *Codec) DecryptDownstream(data []byte, context ...[]byte) ([]byte, error) {
	codec, err := c.downstreamCodec()
	if err != nil {
		return nil, err
	}
	var aad []byte
	if len(context) > 0 {
		aad = context[0]
	}
	if codec.aead == nil {
		if len(data) < downstreamHMACTagSize {
			return nil, ErrInvalidCiphertext
		}
		ciphertext, tag := data[:len(data)-downstreamHMACTagSize], data[len(data)-downstreamHMACTagSize:]
		h := hmac.New(sha256.New, codec.key)
		h.Write([]byte("CottenDNS downstream hmac v1\x00"))
		h.Write(aad)
		h.Write([]byte{0})
		h.Write(ciphertext)
		if subtle.ConstantTimeCompare(tag, h.Sum(nil)[:downstreamHMACTagSize]) != 1 {
			return nil, ErrInvalidCiphertext
		}
		return codec.Decrypt(ciphertext)
	}
	if len(data) < aesNonceSize+codec.aead.Overhead() {
		return nil, ErrInvalidCiphertext
	}
	plain, err := codec.aead.Open(nil, data[:aesNonceSize], data[aesNonceSize:], aad)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plain, nil
}

func NewCodecFromConfig(cfg config.ServerConfig, rawKey string) (*Codec, error) {
	return NewCodec(cfg.DataEncryptionMethod, rawKey)
}

// AllMethods lists every supported encryption method id, in ascending order.
var AllMethods = []int{0, 1, 2, 3, 4, 5}

// AutoDetectMethods returns the compatibility set for a server. It never
// accepts a method weaker than the configured one: an AEAD-configured server
// (3/4/5) accepts only AEAD methods, so a client cannot downgrade it to
// XOR/ChaCha20/none. A server explicitly configured for a legacy keyed method
// (1/2) also accepts AEAD so its clients can upgrade without a server edit,
// but never the other legacy method or none. Method 0 (no keying) is accepted
// only when explicitly configured.
func AutoDetectMethods(configured int) []int {
	switch {
	case configured >= 3:
		return []int{3, 4, 5}
	case configured == 1 || configured == 2:
		return []int{configured, 3, 4, 5}
	default:
		return []int{0, 1, 2, 3, 4, 5}
	}
}

// IsAuthenticatedMethod reports whether the method provides authenticated
// encryption (AEAD). Only AES-GCM (methods 3, 4, 5) authenticate: a wrong key or
// method makes Open fail cleanly. None/XOR/ChaCha20 (0, 1, 2) are unauthenticated,
// so a wrong-method "decrypt" silently yields garbage. This distinction drives
// the server's auto-detect trial order — AEAD methods are tried first so an
// authenticated frame can never be mis-claimed by an unauthenticated codec.
func IsAuthenticatedMethod(method int) bool {
	return method >= 3 && method <= 5
}

// NewCodecSet builds one Codec per method id, all derived from the same raw key.
// It is used for server-side encryption-method auto-detection: because the whole
// upstream frame is encrypted, the server cannot know which method the client
// used without trying to decrypt, so it keeps a codec for each candidate method.
// The shared secret is the raw key string; deriveKey adapts it per method.
func NewCodecSet(methods []int, rawKey string) ([]*Codec, error) {
	set := make([]*Codec, 0, len(methods))
	for _, m := range methods {
		codec, err := NewCodec(m, rawKey)
		if err != nil {
			return nil, err
		}
		set = append(set, codec)
	}
	return set, nil
}

func NewCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > 5 {
		return nil, ErrInvalidCodecMethod
	}

	return newCodecWithKey(method, deriveKey(method, rawKey))
}

func newCodecWithKey(method int, derivedKey []byte) (*Codec, error) {
	codec := &Codec{
		method: method,
		key:    derivedKey,
	}

	switch method {
	case 0:
		codec.encrypt = codec.noCrypto
		codec.decrypt = codec.noCrypto
	case 1:
		codec.encrypt = codec.xorCrypto
		codec.decrypt = codec.xorCrypto
	case 2:
		codec.encrypt = codec.chachaEncrypt
		codec.decrypt = codec.chachaDecrypt
	case 3, 4, 5:
		aead, err := newAESGCM(derivedKey)
		if err != nil {
			return nil, err
		}
		codec.aead = aead
		codec.encrypt = codec.makeAESEncryptor(aead)
		codec.decrypt = codec.makeAESDecryptor(aead)
	default:
		return nil, ErrInvalidCodecMethod
	}

	return codec, nil
}

func (c *Codec) Encrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.encrypt(nil, data)
}

func (c *Codec) Decrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.decrypt(nil, data)
}

func (c *Codec) Method() int {
	if c == nil {
		return 0
	}
	return c.method
}

func (c *Codec) EncryptAndEncode(data []byte) (string, error) {
	if c == nil {
		return "", ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.Encode(data), nil
	}

	bufPtr := getCryptoBuffer(len(data) + 64)
	defer putCryptoBuffer(bufPtr)

	encrypted, err := c.encrypt((*bufPtr)[:0], data)
	if err != nil {
		return "", err
	}
	return baseCodec.Encode(encrypted), nil
}

func (c *Codec) EncryptAndEncodeBytes(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.EncodeToBytes(data), nil
	}

	bufPtr := getCryptoBuffer(len(data) + 64)
	defer putCryptoBuffer(bufPtr)

	encrypted, err := c.encrypt((*bufPtr)[:0], data)
	if err != nil {
		return nil, err
	}
	return baseCodec.EncodeToBytes(encrypted), nil
}

func (c *Codec) DecodeAndDecrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}

	decoded, err := baseCodec.Decode(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(nil, decoded)
}

func (c *Codec) DecodeStringAndDecrypt(data string) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}

	decoded, err := baseCodec.DecodeString(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(nil, decoded)
}

func (c *Codec) noCrypto(dst, data []byte) ([]byte, error) {
	if cap(dst) < len(data) {
		dst = make([]byte, len(data))
	} else {
		dst = dst[:len(data)]
	}
	copy(dst, data)
	return dst, nil
}

func (c *Codec) xorCrypto(dst, data []byte) ([]byte, error) {
	key := c.key
	keyLen := len(key)
	if len(data) == 0 || keyLen == 0 {
		if cap(dst) < len(data) {
			dst = make([]byte, len(data))
		} else {
			dst = dst[:len(data)]
		}
		copy(dst, data)
		return dst, nil
	}

	if cap(dst) < len(data) {
		dst = make([]byte, len(data))
	} else {
		dst = dst[:len(data)]
	}

	if keyLen == 1 {
		mask := key[0]
		for i := 0; i < len(data); i++ {
			dst[i] = data[i] ^ mask
		}
		return dst, nil
	}

	fullBlocks := len(data) / keyLen
	offset := 0
	for block := 0; block < fullBlocks; block++ {
		for i := 0; i < keyLen; i++ {
			dst[offset+i] = data[offset+i] ^ key[i]
		}
		offset += keyLen
	}
	for i := offset; i < len(data); i++ {
		dst[i] = data[i] ^ key[i-offset]
	}
	return dst, nil
}

func (c *Codec) chachaEncrypt(dst, data []byte) ([]byte, error) {
	if len(data) == 0 {
		if cap(dst) == 0 {
			dst = make([]byte, 0)
		} else {
			dst = dst[:0]
		}
		return dst, nil
	}

	reqSize := chachaNonceSize + len(data)
	if cap(dst) < reqSize {
		dst = make([]byte, reqSize)
	} else {
		dst = dst[:reqSize]
	}

	nonce := dst[:chachaNonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate chacha20 nonce: %w", err)
	}

	stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
	if err != nil {
		return nil, err
	}
	stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))
	stream.XORKeyStream(dst[chachaNonceSize:], data)
	return dst, nil
}

func (c *Codec) chachaDecrypt(dst, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil // Return nil per original intention
	}
	if len(data) <= chachaNonceSize {
		return nil, ErrInvalidCiphertext
	}

	nonce := data[:chachaNonceSize]
	ciphertext := data[chachaNonceSize:]

	if cap(dst) < len(ciphertext) {
		dst = make([]byte, len(ciphertext))
	} else {
		dst = dst[:len(ciphertext)]
	}

	stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
	if err != nil {
		return nil, err
	}
	stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))

	stream.XORKeyStream(dst, ciphertext)
	return dst, nil
}

func (c *Codec) makeAESEncryptor(aead cipher.AEAD) func(dst, src []byte) ([]byte, error) {
	return func(dst, src []byte) ([]byte, error) {
		if len(src) == 0 {
			if cap(dst) == 0 {
				dst = make([]byte, 0)
			} else {
				dst = dst[:0]
			}
			return dst, nil
		}

		reqSize := aesNonceSize + len(src) + aead.Overhead()
		if cap(dst) < reqSize {
			dst = make([]byte, aesNonceSize, reqSize)
		} else {
			dst = dst[:aesNonceSize]
		}

		nonce := dst[:aesNonceSize]
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("generate aes-gcm nonce: %w", err)
		}

		dst = aead.Seal(dst, nonce, src, nil)
		return dst, nil
	}
}

func (c *Codec) makeAESDecryptor(aead cipher.AEAD) func(dst, src []byte) ([]byte, error) {
	return func(dst, src []byte) ([]byte, error) {
		if len(src) == 0 {
			return nil, nil
		}
		if len(src) <= aesNonceSize {
			return nil, ErrInvalidCiphertext
		}

		nonce := src[:aesNonceSize]
		ciphertext := src[aesNonceSize:]

		if cap(dst) == 0 {
			dst = make([]byte, 0, len(ciphertext))
		} else {
			dst = dst[:0]
		}

		plaintext, err := aead.Open(dst, nonce, ciphertext, nil)
		if err != nil {
			return nil, ErrInvalidCiphertext
		}
		return plaintext, nil
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create aes-gcm: %w", err)
	}
	return aead, nil
}

// newKeyHexLength is the hex-text length of a freshly generated key for a
// method: twice the derived-key byte length, so the text carries the full
// entropy of the target key size (the old generator emitted one hex char per
// target byte, i.e. half the entropy).
func newKeyHexLength(method int) int {
	return requiredDerivedKeyLength(method) * 2
}

// deriveKey maps the shared raw key text to cipher key bytes.
//
// Fresh keys (hex text of exactly newKeyHexLength) are hex-decoded and run
// through HKDF-SHA256 with a per-method domain-separation info string, so the
// same text used under two methods yields unrelated keys and the full entropy
// reaches the cipher. Legacy keys (any other length, or non-hex text) keep the
// exact historical derivation so existing client/server pairs keep working.
func deriveKey(method int, rawKey string) []byte {
	targetLen := requiredDerivedKeyLength(method)
	if len(rawKey) == newKeyHexLength(method) {
		if secret, err := hex.DecodeString(rawKey); err == nil && len(secret) == targetLen {
			key, err := hkdf.Key(sha256.New, secret, nil, fmt.Sprintf("WhiteDNS key derivation v2 method %d", method), targetLen)
			if err == nil {
				return key
			}
		}
	}
	bKey := []byte(rawKey)
	switch method {
	case 2, 5:
		sum := sha256.Sum256(bKey)
		return sum[:]
	case 3:
		sum := md5.Sum(bKey)
		return sum[:]
	default:
		key := make([]byte, targetLen)
		copy(key, bKey)
		return key
	}
}

func requiredDerivedKeyLength(method int) int {
	switch method {
	case 2, 5:
		return 32
	case 3:
		return 16
	case 4:
		return 24
	default:
		return 32
	}
}
