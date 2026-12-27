package security

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

func TestDownstreamDirectionAndOverhead(t *testing.T) {
	for method := 1; method <= 5; method++ {
		t.Run(fmt.Sprint(method), func(t *testing.T) {
			sender, _ := NewCodec(method, "shared downstream test key")
			receiver, _ := NewCodec(method, "shared downstream test key")
			plain := []byte("private frame header and payload")
			ciphertext, err := sender.EncryptDownstream(plain)
			if err != nil {
				t.Fatal(err)
			}
			if len(ciphertext) != len(plain)+sender.CiphertextOverhead() {
				t.Fatal("wrong overhead")
			}
			got, err := receiver.DecryptDownstream(ciphertext)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("round trip: %x %v", got, err)
			}
			upstream, err := sender.Encrypt(plain)
			if err != nil {
				t.Fatal(err)
			}
			reflected, err := receiver.DecryptDownstream(upstream)
			if IsAuthenticatedMethod(method) && err == nil {
				t.Fatal("upstream reflection authenticated")
			}
			if bytes.Equal(reflected, plain) {
				t.Fatal("directions share key")
			}
			for _, idx := range []int{0, len(ciphertext) - 1} {
				tampered := append([]byte(nil), ciphertext...)
				tampered[idx] ^= 1
				if _, err := receiver.DecryptDownstream(tampered); err == nil {
					t.Fatalf("tamper at byte %d authenticated", idx)
				}
			}
			if method == 1 || method == 2 {
				if _, err := receiver.DecryptDownstream(ciphertext[:8]); err == nil {
					t.Fatal("short downstream frame authenticated")
				}
			}
		})
	}
}

func TestDownstreamCodecConcurrentFirstUse(t *testing.T) {
	codec, _ := NewCodec(5, "concurrent downstream key")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := []byte("message")
			ct, e := codec.EncryptDownstream(p)
			if e != nil {
				t.Error(e)
				return
			}
			got, e := codec.DecryptDownstream(ct)
			if e != nil || !bytes.Equal(got, p) {
				t.Errorf("round trip: %v", e)
			}
		}()
	}
	wg.Wait()
}

func TestDownstreamLegacyBindsContext(t *testing.T) {
	for _, method := range []int{1, 2} {
		sender, _ := NewCodec(method, "legacy context key")
		receiver, _ := NewCodec(method, "legacy context key")
		ct, err := sender.EncryptDownstream([]byte("frame"), []byte("question-a"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := receiver.DecryptDownstream(ct, []byte("question-b")); err == nil {
			t.Fatalf("method %d accepted a reply under a different context", method)
		}
		if _, err := receiver.DecryptDownstream(ct, []byte("question-a")); err != nil {
			t.Fatalf("method %d rejected its own context: %v", method, err)
		}
	}
}
