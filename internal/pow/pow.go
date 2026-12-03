// Package pow implements stateless multi-round SHA-256 Hashcash proof-of-work
// verification and solving for comment submissions.
package pow

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/bits"
	"strconv"
	"strings"
)

const (
	// DefaultRounds is the default number of independent sub-puzzles per submission.
	// Splitting work across 4 sub-puzzles cuts 95th-percentile solve variance from
	// ~3.0x to ~1.9x while keeping server verification to 4 SHA-256 hashes (<1 us).
	DefaultRounds = 4

	// MaxBits caps configurable leading-zero-bit difficulty to prevent misconfiguration.
	MaxBits = 32

	// MaxRounds caps configurable sub-puzzle rounds to bound server verification work.
	MaxRounds = 16
)

var (
	ErrMissingProof = errors.New("missing pow")
	ErrInvalidProof = errors.New("invalid pow")
)

// Prefix returns the canonical request-bound prefix hashed with "<round>\n<counter>".
// Binding to site, post, timestamp, nonce, and SHA-256(rawBody) prevents replay and
// cross-request reuse without requiring server-side challenge state.
func Prefix(site, post, ts, nonce, bodyHashHex string) string {
	return "pow\n" + site + "\n" + post + "\n" + ts + "\n" + nonce + "\n" + bodyHashHex + "\n"
}

// BodyHashHex returns the lowercase hex SHA-256 digest of body.
func BodyHashHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// LeadingZeroBits counts the number of leading zero bits in a 32-byte SHA-256 digest.
func LeadingZeroBits(sum [sha256.Size]byte) int {
	total := 0
	for _, b := range sum {
		if b == 0 {
			total += 8
			continue
		}
		total += bits.LeadingZeros8(b)
		break
	}
	return total
}

// Verify validates a comma-separated list of base-10 non-negative integer counters
// (one per round) against the canonical prefix, difficulty (leading zero bits), and
// round count. When difficultyBits <= 0, verification succeeds unconditionally.
func Verify(site, post, ts, nonce, bodyHashHex, headerValue string, difficultyBits, rounds int) error {
	if difficultyBits <= 0 {
		return nil
	}
	if rounds <= 0 {
		rounds = DefaultRounds
	}
	if difficultyBits > MaxBits || rounds > MaxRounds {
		return ErrInvalidProof
	}
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return ErrMissingProof
	}
	parts := strings.Split(headerValue, ",")
	if len(parts) != rounds {
		return ErrInvalidProof
	}

	prefix := Prefix(site, post, ts, nonce, bodyHashHex)
	var buf strings.Builder
	buf.Grow(len(prefix) + 24)

	for r, part := range parts {
		if !isCleanUint(part) {
			return ErrInvalidProof
		}
		if _, err := strconv.ParseUint(part, 10, 64); err != nil {
			return ErrInvalidProof
		}
		buf.Reset()
		buf.WriteString(prefix)
		buf.WriteString(strconv.Itoa(r))
		buf.WriteByte('\n')
		buf.WriteString(part)
		sum := sha256.Sum256([]byte(buf.String()))
		if LeadingZeroBits(sum) < difficultyBits {
			return ErrInvalidProof
		}
	}
	return nil
}

// Solve finds valid counters for each round (primarily used by tests and tooling).
func Solve(site, post, ts, nonce, bodyHashHex string, difficultyBits, rounds int) string {
	if difficultyBits <= 0 {
		return ""
	}
	if rounds <= 0 {
		rounds = DefaultRounds
	}
	prefix := Prefix(site, post, ts, nonce, bodyHashHex)
	solutions := make([]string, rounds)
	var buf strings.Builder
	buf.Grow(len(prefix) + 24)

	for r := 0; r < rounds; r++ {
		roundPrefix := prefix + strconv.Itoa(r) + "\n"
		for counter := uint64(0); ; counter++ {
			buf.Reset()
			buf.WriteString(roundPrefix)
			buf.WriteString(strconv.FormatUint(counter, 10))
			sum := sha256.Sum256([]byte(buf.String()))
			if LeadingZeroBits(sum) >= difficultyBits {
				solutions[r] = strconv.FormatUint(counter, 10)
				break
			}
		}
	}
	return strings.Join(solutions, ",")
}

func isCleanUint(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
