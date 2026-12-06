package main

// The SLIP-0039 word list. The vault uses it to catch a mistyped word the
// moment it is entered. At startup the embedded copy is compared with the
// published list's SHA-256.

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strings"
)

//go:embed wordlist.txt
var wordlistData string

const wordlistSHA256 = "bcc4555340332d169718aed8bf31dd9d5248cb7da6e5d355140ef4f1e601eec3"

var wordIndex = func() map[string]bool {
	words := strings.Fields(wordlistData)
	sum := sha256.Sum256([]byte(wordlistData))
	if len(words) != 1024 {
		panic("slip39: embedded wordlist is corrupted")
	}
	for i, w := range words {
		if w == "" || w != strings.ToLower(w) || (i > 0 && words[i-1] >= w) {
			panic("slip39: embedded wordlist is corrupted")
		}
	}
	if hex.EncodeToString(sum[:]) != wordlistSHA256 {
		panic("slip39: embedded wordlist is corrupted")
	}
	m := make(map[string]bool, 1024)
	for _, w := range words {
		m[w] = true
	}
	return m
}()
