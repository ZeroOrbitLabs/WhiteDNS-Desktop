package security

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestLegacyCodecUsesHistoricalDerivation(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	legacy, err := NewLegacyCodec(5, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(key))
	if !bytes.Equal(legacy.key, sum[:]) {
		t.Fatal("legacy derivation must be the historical raw hash")
	}
	modern, err := NewCodec(5, key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(legacy.key, modern.key) {
		t.Fatal("legacy and modern derivations must differ for fresh-length keys")
	}
}
