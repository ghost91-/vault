package main

// The official SLIP-0039 test vectors from the Trezor reference
// implementation (vectors.json, MIT licensed), loaded at test time and
// combined in keys_test.go.

import (
	"encoding/hex"
	"encoding/json"
	"os"
)

type slip39Vector struct {
	description string
	mnemonics   []string
	secret      string // empty means the combination must fail
}

var officialVectors = loadVectors()

func loadVectors() []slip39Vector {
	data, err := os.ReadFile("vectors.json")
	if err != nil {
		panic(err)
	}
	var raw [][]any
	if err := json.Unmarshal(data, &raw); err != nil {
		panic(err)
	}
	out := make([]slip39Vector, 0, len(raw))
	for _, v := range raw {
		mnems := make([]string, len(v[1].([]any)))
		for i, m := range v[1].([]any) {
			mnems[i] = m.(string)
		}
		out = append(out, slip39Vector{
			description: v[0].(string),
			mnemonics:   mnems,
			secret:      v[2].(string),
		})
	}
	if len(out) == 0 {
		panic("no vectors loaded")
	}
	// The hex round trip through DecodeString/EncodeString keeps the format
	// exactly as the file has it and catches odd-length strings.
	for i := range out {
		b, err := hex.DecodeString(out[i].secret)
		if err != nil {
			panic(err)
		}
		out[i].secret = hex.EncodeToString(b)
	}
	return out
}
