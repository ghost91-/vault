package main

// Splits an age key into SLIP-0039 shares and joins shares back into the
// key. The library sometimes quotes the words it was given in an error
// message; those messages are replaced with fixed ones, so share text never
// reaches the screen.

import (
	"bufio"
	"errors"
	"io"
	"strings"

	"filippo.io/age"
	slip39 "github.com/shurlinet/go-slip39"
)

// findAgeKeyLine returns the single AGE-SECRET-KEY-PQ line in r.
func findAgeKeyLine(r io.Reader) (string, error) {
	sc := bufio.NewScanner(r)
	found := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(strings.ToLower(line), "age-secret-key-pq-1") {
			if found != "" {
				return "", errors.New("input contains more than one age secret key line")
			}
			found = line
		}
	}
	if err := sc.Err(); err != nil {
		return "", errors.New("the input could not be read")
	}
	if found == "" {
		return "", errors.New("input contains no age secret key line")
	}
	return found, nil
}

// splitAgeKey splits into four shares, any two of which rebuild the key,
// with no passphrase: the format printed on the papers.
func splitAgeKey(keyLine string) ([]string, error) {
	if _, err := age.ParseHybridIdentity(keyLine); err != nil {
		return nil, errors.New("not a valid age secret key")
	}
	scalar, err := decodeAgeKey(keyLine)
	if err != nil {
		return nil, err
	}
	defer slip39.ZeroBytes(scalar)
	shares, err := slip39.Split(scalar, nil,
		slip39.WithGroups([]slip39.Group{{Threshold: 2, Count: 4}}),
		slip39.WithIterationExponent(0),
		slip39.WithExtendable(true))
	if err != nil {
		return nil, errors.New("the key could not be split")
	}
	return shares[0], nil
}

func combineAgeKey(lines []string) (string, error) {
	if len(lines) < 2 {
		return "", errors.New("at least two share lines are needed")
	}
	mnemonics := make([]string, len(lines))
	for i, l := range lines {
		mnemonics[i] = strings.Join(strings.Fields(strings.ToLower(l)), " ")
		if mnemonics[i] == "" {
			return "", errors.New("a share line is empty")
		}
	}
	secret, err := slip39.Combine(mnemonics, nil)
	if err != nil {
		return "", shareErr(err)
	}
	defer slip39.ZeroBytes(secret)
	if len(secret) != 32 {
		return "", errNotAnAgeKey
	}
	line, err := encodeAgeKey(secret)
	if err != nil {
		return "", errNotAnAgeKey
	}
	ident, err := age.ParseHybridIdentity(line)
	if err != nil {
		return "", errNotAnAgeKey
	}
	return ident.String(), nil
}

var errNotAnAgeKey = errors.New("the shares rebuilt something that is not a valid age key")

func shareErr(err error) error {
	switch {
	case errors.Is(err, slip39.ErrInvalidMnemonic):
		return errors.New("a share line has the wrong word count or contains a word that is not in the SLIP-39 word list")
	case errors.Is(err, slip39.ErrInvalidChecksum):
		return errors.New("a share line failed its checksum; a word is mistyped or in the wrong position")
	case errors.Is(err, slip39.ErrInvalidShares):
		return errors.New("the shares do not combine: they belong to different sets, or the same sheet was entered twice")
	case errors.Is(err, slip39.ErrDigestMismatch):
		return errors.New("the shares combined but failed the digest check; at least one share is wrong")
	default:
		return errors.New("the shares did not combine")
	}
}
