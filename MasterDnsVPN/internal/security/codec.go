// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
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

	baseCodec "masterdnsvpn-go/internal/basecodec"
	"masterdnsvpn-go/internal/config"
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

// DownstreamEncryptedFlag uses a spare bit in the existing response-mode
// byte. Old clients never set it and keep the plaintext reply format;
// upgraded clients with a non-zero method require encrypted replies during
// probing, setup and established traffic, and never fall back to plaintext.
const DownstreamEncryptedFlag uint8 = 0x80

const downstreamHMACTagSize = 16

func NewCodecFromConfig(cfg config.ServerConfig, rawKey string) (*Codec, error) {
	return NewCodec(cfg.DataEncryptionMethod, rawKey)
}

func NewCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > 5 {
		return nil, ErrInvalidCodecMethod
	}
	return newCodecWithKey(method, deriveKey(method, rawKey))
}

// NewLegacyCodec uses the pre-1.4.23 key derivation for talking to a server
// that has not been updated to the encrypted-downstream protocol. It is
// only selected by the explicit LEGACY_DOWNSTREAM opt-in.
func NewLegacyCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > 5 {
		return nil, ErrInvalidCodecMethod
	}
	return newCodecWithKey(method, deriveKeyLegacy(method, rawKey))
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

func (c *Codec) downstreamCodec() (*Codec, error) {
	if c == nil || c.method == 0 {
		return nil, ErrInvalidCodecMethod
	}
	c.downstreamOnce.Do(func() {
		// Direction-specific key: a captured upstream query cannot be
		// reflected as a server reply.
		h := hmac.New(sha256.New, c.key)
		h.Write([]byte("WhiteDNS downstream v1\x00"))
		key := h.Sum(nil)[:requiredDerivedKeyLength(c.method)]
		c.downstream, c.downstreamErr = newCodecWithKey(c.method, key)
	})
	return c.downstream, c.downstreamErr
}

// EncryptDownstream encrypts a server reply frame. AEAD methods (3/4/5)
// authenticate with the question context as AAD. Legacy methods 1/2 encrypt
// and append a truncated HMAC-SHA256 over context+ciphertext, so replies are
// authenticated even though the upstream cipher itself is not.
func (c *Codec) EncryptDownstream(data []byte, context ...[]byte) ([]byte, error) {
	codec, err := c.downstreamCodec()
	if err != nil {
		return nil, err
	}
	var aad []byte
	if len(context) > 0 {
		aad = context[0]
	}
	if codec.aead != nil {
		out := make([]byte, aesNonceSize, aesNonceSize+len(data)+codec.aead.Overhead())
		if _, err := rand.Read(out); err != nil {
			return nil, err
		}
		return codec.aead.Seal(out, out[:aesNonceSize], data, aad), nil
	}
	ciphertext, err := codec.Encrypt(data)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, codec.key)
	h.Write([]byte("WhiteDNS downstream hmac v1\x00"))
	h.Write(aad)
	h.Write([]byte{0})
	h.Write(ciphertext)
	return append(ciphertext, h.Sum(nil)[:downstreamHMACTagSize]...), nil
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
	if codec.aead != nil {
		if len(data) < aesNonceSize+codec.aead.Overhead() {
			return nil, ErrInvalidCiphertext
		}
		plain, err := codec.aead.Open(nil, data[:aesNonceSize], data[aesNonceSize:], aad)
		if err != nil {
			return nil, ErrInvalidCiphertext
		}
		return plain, nil
	}
	if len(data) <= downstreamHMACTagSize {
		return nil, ErrInvalidCiphertext
	}
	ciphertext, tag := data[:len(data)-downstreamHMACTagSize], data[len(data)-downstreamHMACTagSize:]
	h := hmac.New(sha256.New, codec.key)
	h.Write([]byte("WhiteDNS downstream hmac v1\x00"))
	h.Write(aad)
	h.Write([]byte{0})
	h.Write(ciphertext)
	if subtle.ConstantTimeCompare(tag, h.Sum(nil)[:downstreamHMACTagSize]) != 1 {
		return nil, ErrInvalidCiphertext
	}
	return codec.Decrypt(ciphertext)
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

// deriveKeyLegacy is the historical derivation (no HKDF), kept only for the
// explicit legacy-server opt-in.
func deriveKeyLegacy(method int, rawKey string) []byte {
	targetLen := requiredDerivedKeyLength(method)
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
