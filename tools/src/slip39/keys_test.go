package main

import (
	"strings"
	"testing"

	"filippo.io/age"
	slip39 "github.com/shurlinet/go-slip39"
)

func randomKey(t *testing.T) (string, []string) {
	t.Helper()
	ident, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	shares, err := splitAgeKey(ident.String())
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 4 {
		t.Fatalf("expected 4 shares, got %d", len(shares))
	}
	return ident.String(), shares
}

func pairs(n int) [][2]int {
	var p [][2]int
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			p = append(p, [2]int{i, j})
		}
	}
	return p
}

func TestRoundTripAllPairs(t *testing.T) {
	for round := 0; round < 5; round++ {
		key, shares := randomKey(t)
		for _, pr := range pairs(4) {
			got, err := combineAgeKey([]string{shares[pr[0]], shares[pr[1]]})
			if err != nil {
				t.Fatalf("pair %v failed: %v", pr, err)
			}
			if got != key {
				t.Fatalf("pair %v rebuilt a different key", pr)
			}
		}
	}
}

func TestShareShape(t *testing.T) {
	_, shares := randomKey(t)
	for i, s := range shares {
		words := strings.Fields(s)
		if len(words) != 33 {
			t.Fatalf("share %d has %d words, expected 33", i, len(words))
		}
		for _, w := range words {
			if !wordIndex[strings.ToLower(w)] {
				t.Fatalf("share %d contains a word outside the list", i)
			}
		}
	}
	// All shares of one set share the first two words (the set identifier).
	for i := 1; i < 4; i++ {
		a := strings.Fields(shares[0])
		b := strings.Fields(shares[i])
		if a[0] != b[0] || a[1] != b[1] {
			t.Fatalf("share %d has a different set identifier", i)
		}
	}
}

func TestBadCombinations(t *testing.T) {
	_, shares := randomKey(t)

	if _, err := combineAgeKey([]string{shares[0]}); err == nil {
		t.Fatal("a single share combined")
	}
	if _, err := combineAgeKey([]string{shares[0], shares[0]}); err == nil {
		t.Fatal("the same share twice combined")
	}
	if _, err := combineAgeKey(shares[:3]); err == nil {
		t.Fatal("three shares combined")
	}
	_, other := randomKey(t)
	if _, err := combineAgeKey([]string{shares[0], other[0]}); err == nil {
		t.Fatal("shares from different sets combined")
	}
	if _, err := combineAgeKey([]string{shares[0], ""}); err == nil {
		t.Fatal("an empty line combined")
	}
}

func TestCorruptShareIsRejectedSilently(t *testing.T) {
	key, shares := randomKey(t)
	w := strings.Fields(shares[1])
	w[7], w[20] = w[8], "academic" // in-list words in wrong places; the checksum must break
	corrupt := strings.Join(w, " ")
	_, err := combineAgeKey([]string{shares[0], corrupt})
	if err == nil {
		t.Fatal("a corrupted share combined")
	}
	// No share word may appear in the error message except as fixed wording.
	// See fixedWording in leak_test.go.
	msg := err.Error()
	for _, word := range strings.Fields(shares[0] + " " + shares[1]) {
		if echoesWord(msg, word) {
			t.Fatal("error message leaks share text")
		}
	}
	if echoesWord(msg, "academic") {
		t.Fatal("error message leaks the corrupted word")
	}
	if strings.Contains(msg, key) {
		t.Fatal("error message leaks the key")
	}
}

// This test reads the settings stored in the first words of each share
// (which set it belongs to, whether it is extendable, the iteration count,
// the group and member numbers) and checks them against the frozen format.
// Without it, a quiet change there would still round-trip and pass.
func TestShareHeaderPinsFrozenParameters(t *testing.T) {
	_, shares := randomKey(t)
	for i, s := range shares {
		w := strings.Fields(s)
		v := func(k int) int { return wordOrder[w[k]] }
		idExp := v(0)<<10 | v(1)
		extendable := (idExp >> 4) & 1
		exponent := idExp & 15
		params := v(2)<<10 | v(3)
		groupIndex := params >> 16
		groupThreshold := (params>>12)&15 + 1
		groupCount := (params>>8)&15 + 1
		memberIndex := (params >> 4) & 15
		memberThreshold := params&15 + 1
		if extendable != 1 {
			t.Fatalf("share %d is not extendable", i)
		}
		if exponent != 0 {
			t.Fatalf("share %d has iteration exponent %d, expected 0", i, exponent)
		}
		if groupThreshold != 1 || groupCount != 1 {
			t.Fatalf("share %d is in %d of %d groups, expected 1 of 1", i, groupThreshold, groupCount)
		}
		if groupIndex != 0 {
			t.Fatalf("share %d has group index %d, expected 0", i, groupIndex)
		}
		if memberIndex != i {
			t.Fatalf("share %d has member index %d", i, memberIndex)
		}
		if memberThreshold != 2 {
			t.Fatalf("share %d has member threshold %d, expected 2", i, memberThreshold)
		}
	}
}

var wordOrder = func() map[string]int {
	m := make(map[string]int, 1024)
	for i, w := range strings.Fields(wordlistData) {
		m[w] = i
	}
	return m
}()

func TestInputTolerance(t *testing.T) {
	key, shares := randomKey(t)
	upper := strings.ToUpper(strings.Join(strings.Fields(shares[0]), "  \t"))
	padded := "  " + strings.Join(strings.Fields(shares[1]), "\n") + "  "
	got, err := combineAgeKey([]string{upper, padded})
	if err != nil {
		t.Fatalf("cased and oddly spaced input rejected: %v", err)
	}
	if got != key {
		t.Fatal("tolerant parsing changed the key")
	}
}

func TestFindAgeKeyLine(t *testing.T) {
	ident, _ := age.GenerateHybridIdentity()
	key := ident.String()
	junk := "# created: 2026-12-06\n" + key + "\n# public key: age1...\n"
	line, err := findAgeKeyLine(strings.NewReader(junk))
	if err != nil || line != key {
		t.Fatalf("key line not found in context: %v %q", err, line)
	}
	if _, err := findAgeKeyLine(strings.NewReader("no key here")); err == nil {
		t.Fatal("missing key not detected")
	}
	if _, err := findAgeKeyLine(strings.NewReader(key + "\n" + key + "\n")); err == nil {
		t.Fatal("duplicate key not detected")
	}
	lower, err := findAgeKeyLine(strings.NewReader(strings.ToLower(key)))
	if err != nil || lower != strings.ToLower(key) {
		t.Fatal("lowercase key line not found")
	}
}

func TestLibraryPassesOfficialVectors(t *testing.T) {
	// Direct check that the pinned library snapshot combines the official
	// SLIP-0039 test vectors (passphrase TREZOR) exactly.
	for _, v := range officialVectors {
		mnemonics := v.mnemonics
		if v.secret == "" {
			if _, err := slip39.Combine(mnemonics, []byte("TREZOR")); err == nil {
				t.Errorf("vector %q should fail: %v", v.description, err)
			}
			continue
		}
		got, err := slip39.Combine(mnemonics, []byte("TREZOR"))
		if err != nil {
			t.Errorf("vector %q failed: %v", v.description, err)
			continue
		}
		if hexEncode(got) != v.secret {
			t.Errorf("vector %q rebuilt the wrong secret", v.description)
		}
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&15])
	}
	return string(out)
}
