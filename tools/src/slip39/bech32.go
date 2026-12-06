package main

// This file turns the 32-byte key into the text line age uses for it, and
// back. The format is bech32, the same family as Bitcoin addresses: a prefix
// naming the key type, then the bytes and a checksum, written in capitals,
// as in AGE-SECRET-KEY-PQ-1... The tests compare our output with age's own
// parser, so a mistake here shows up instead of producing a line age cannot
// read.

import (
	"errors"
	"strings"
)

const ageHRP = "age-secret-key-pq-"
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func hrpValues(hrp string) []byte {
	v := make([]byte, 0, 2*len(hrp)+1)
	for i := 0; i < len(hrp); i++ {
		v = append(v, hrp[i]>>5)
	}
	v = append(v, 0)
	for i := 0; i < len(hrp); i++ {
		v = append(v, hrp[i]&31)
	}
	return v
}

// convertBits regroups the bit stream; MSB first. pad=true appends zero bits
// up to a whole group, pad=false rejects a non-zero or too-long remainder.
func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bits uint
	ret := make([]byte, 0, len(data)+8)
	maxv := byte(1<<toBits - 1)
	maxAcc := uint32(1<<(fromBits+toBits-1) - 1)
	for _, b := range data {
		if b>>fromBits != 0 {
			return nil, errors.New("value out of range")
		}
		acc = ((acc << fromBits) | uint32(b)) & maxAcc
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte(acc>>bits)&maxv)
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte(acc<<(toBits-bits))&maxv)
		}
	} else if bits >= fromBits || byte(acc<<(toBits-bits))&maxv != 0 {
		return nil, errors.New("invalid padding")
	}
	return ret, nil
}

// decodeBech32 validates a bech32 string with the given HRP and returns its
// data part as 5-bit groups (checksum stripped). Accepts all-upper or
// all-lower casing.
func decodeBech32(hrp, s string) ([]byte, error) {
	fail := errors.New("bech32: invalid string")
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	if s != lower && s != strings.ToUpper(s) {
		return nil, fail
	}
	if !strings.HasPrefix(lower, hrp+"1") {
		return nil, fail
	}
	data := make([]byte, 0, 64)
	for _, c := range lower[len(hrp)+1:] {
		if c >= 128 {
			return nil, fail // non-ASCII can never be a charset character
		}
		idx := strings.IndexByte(bech32Charset, byte(c))
		if idx < 0 {
			return nil, fail
		}
		data = append(data, byte(idx))
	}
	if len(data) < 7 || bech32Polymod(append(hrpValues(hrp), data...)) != 1 {
		return nil, fail
	}
	return data[:len(data)-6], nil
}

// encodeBech32 returns the all-lowercase encoding of the 5-bit groups.
func encodeBech32(hrp string, data []byte) (string, error) {
	values := append(hrpValues(hrp), data...)
	mod := bech32Polymod(append(values, 0, 0, 0, 0, 0, 0)) ^ 1
	var b strings.Builder
	b.WriteString(hrp)
	b.WriteByte('1')
	for _, d := range data {
		if d>>5 != 0 {
			return "", errors.New("bech32: invalid data value")
		}
		b.WriteByte(bech32Charset[d])
	}
	for i := 0; i < 6; i++ {
		b.WriteByte(bech32Charset[(mod>>uint(5*(5-i)))&31])
	}
	return b.String(), nil
}

// decodeAgeKey extracts the raw 32-byte seed from an age hybrid key line.
func decodeAgeKey(s string) ([]byte, error) {
	data, err := decodeBech32(ageHRP, s)
	if err != nil {
		return nil, errors.New("not a valid age secret key")
	}
	scalar, err := convertBits(data, 5, 8, false)
	if err != nil || len(scalar) != 32 {
		return nil, errors.New("not a valid age secret key")
	}
	return scalar, nil
}

// encodeAgeKey returns the canonical uppercase key line for a raw scalar.
func encodeAgeKey(scalar []byte) (string, error) {
	if len(scalar) != 32 {
		return "", errors.New("key material is not 32 bytes")
	}
	data, err := convertBits(scalar, 8, 5, true)
	if err != nil {
		return "", err
	}
	s, err := encodeBech32(ageHRP, data)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(s), nil
}
