package pow

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestLeadingZeroBits(t *testing.T) {
	var zero [sha256.Size]byte
	if got := LeadingZeroBits(zero); got != 256 {
		t.Fatalf("all-zero digest = %d, want 256", got)
	}

	var b [sha256.Size]byte
	b[0] = 0x80
	if got := LeadingZeroBits(b); got != 0 {
		t.Fatalf("0x80... = %d, want 0", got)
	}

	b[0] = 0x00
	b[1] = 0x00
	b[2] = 0x7f // 0111_1111 -> 1 leading zero bit -> total 17
	if got := LeadingZeroBits(b); got != 17 {
		t.Fatalf("0x00007f... = %d, want 17", got)
	}
}

func TestSolveAndVerify(t *testing.T) {
	bodyHash := BodyHashHex([]byte(`{"site":"ai","post":"/p/","body":"hello"}`))
	sol := Solve("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, 10, 4)

	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, sol, 10, 4); err != nil {
		t.Fatalf("Verify valid solution failed: %v", err)
	}

	// Disabled PoW always passes.
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, "", 0, 4); err != nil {
		t.Fatalf("Verify with bits=0 failed: %v", err)
	}

	// Missing header fails when enabled.
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, "", 10, 4); !errors.Is(err, ErrMissingProof) {
		t.Fatalf("Verify empty header = %v, want ErrMissingProof", err)
	}

	// Tampering any bound field invalidates proof.
	if err := Verify("kcna", "/p/", "1700000000", "abcdef0123456789", bodyHash, sol, 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify wrong site = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/other/", "1700000000", "abcdef0123456789", bodyHash, sol, 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify wrong post = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/p/", "1700000001", "abcdef0123456789", bodyHash, sol, 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify wrong ts = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/p/", "1700000000", "ffffffffffffffff", bodyHash, sol, 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify wrong nonce = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", BodyHashHex([]byte("other")), sol, 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify wrong body = %v, want ErrInvalidProof", err)
	}

	// Wrong round count or malformed counters fail.
	parts := strings.Split(sol, ",")
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, strings.Join(parts[:3], ","), 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify short solution = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, "0"+parts[0]+","+strings.Join(parts[1:], ","), 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify leading-zero counter = %v, want ErrInvalidProof", err)
	}
	if err := Verify("ai", "/p/", "1700000000", "abcdef0123456789", bodyHash, "-1,2,3,4", 10, 4); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("Verify negative counter = %v, want ErrInvalidProof", err)
	}
}
