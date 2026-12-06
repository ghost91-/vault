package main

// decodeAgeKey and encodeAgeKey are checked against filippo.io/age as the
// oracle. A symmetric decode+encode bug cancels out end to end, but an
// asymmetric one breaks the round trip or age's parser.

import (
	"math/rand"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestAgeKeyRoundTripAgainstAgeOracle(t *testing.T) {
	for i := 0; i < 25; i++ {
		ident, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		canonical := ident.String()

		seed, err := decodeAgeKey(canonical)
		if err != nil {
			t.Fatalf("decode of a real age key failed: %v", err)
		}
		// Our encode must produce exactly age's canonical form.
		re, err := encodeAgeKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		if re != canonical {
			t.Fatalf("re-encoded key differs from the canonical form")
		}
		// age itself must parse our output and agree on the recipient.
		parsed, err := age.ParseHybridIdentity(re)
		if err != nil {
			t.Fatalf("age rejects our encoding: %v", err)
		}
		if parsed.Recipient().String() != ident.Recipient().String() {
			t.Fatal("parsed identity has a different recipient")
		}
		// Lowercase input must decode to the same seed.
		seed2, err := decodeAgeKey(strings.ToLower(canonical))
		if err != nil {
			t.Fatalf("lowercase decode failed: %v", err)
		}
		if string(seed) != string(seed2) {
			t.Fatalf("uppercase and lowercase decode differ")
		}
	}
}

func TestDecodeRejectsCorruption(t *testing.T) {
	ident, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	canonical := ident.String()

	if _, err := decodeAgeKey(""); err == nil {
		t.Fatal("empty input accepted")
	}
	if _, err := decodeAgeKey("not a key at all"); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := decodeAgeKey(ident.Recipient().String()); err == nil {
		t.Fatal("public key accepted as a secret key")
	}
	mixed := canonical[:20] + "a" + canonical[21:]
	if _, err := decodeAgeKey(mixed); err == nil {
		t.Fatal("mixed-case input accepted")
	}
	// Flip one character in the data part: the checksum must fail.
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		b := []byte(canonical)
		pos := 19 + rng.Intn(len(b)-19)
		b[pos] = bech32Charset[(strings.IndexByte(bech32Charset, b[pos])+7)%32]
		if _, err := decodeAgeKey(string(b)); err == nil {
			t.Fatalf("corrupted key accepted (position %d)", pos)
		}
	}
	// A single dropped character must also fail.
	if _, err := decodeAgeKey(canonical[:30] + canonical[31:]); err == nil {
		t.Fatal("truncated key accepted")
	}
	// A bech32 string with the wrong HRP must fail.
	if _, err := decodeAgeKey("AGE1" + canonical[16:]); err == nil {
		t.Fatal("wrong HRP accepted")
	}
	// A rune like U+0170 ("Ű") truncates to its charset character's low
	// byte; without the guard the decoder would accept a look-alike line.
	for i := 0; i < 100; i++ {
		ident, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		canonical := ident.String()
		off := len("AGE-SECRET-KEY-PQ-1")
		rel := strings.IndexByte(canonical[off:], 'Q')
		if rel < 0 {
			continue
		}
		tampered := canonical[:off+rel] + "Ű" + canonical[off+rel+1:]
		if _, err := decodeAgeKey(tampered); err == nil {
			t.Fatal("a non-ASCII rune was accepted where its truncated low byte decodes as a valid character")
		}
		return
	}
	// A classic X25519-only key line is not this format.
	if _, err := decodeAgeKey("AGE-SECRET-KEY-1D6K0G6YVZ9VQC0Z3N2N4N2N0Z9V8Q3VZ9Q3WQN2N0Z9V8Q3VZ"); err == nil {
		t.Fatal("classic key line accepted")
	}
}
