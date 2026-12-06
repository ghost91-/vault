package main

// fixedWording holds every fixed message the tools can print. If a share
// word also appears in those messages as normal English, that is wording and
// not a leak, so the probes skip it. Comparisons look for whole words, so
// "finger" inside "fingerprint" does not count. If a message changes, update
// this list, or a share containing the affected word will fail the probes.

import (
	"regexp"
	"strings"
)

var fixedWording = strings.Join([]string{
	"bech32: invalid string",
	"bech32: invalid data value",
	"value out of range",
	"invalid padding",
	"key material is not 32 bytes",
	"not a valid age secret key",
	"input contains more than one age secret key line",
	"the input could not be read",
	"input contains no age secret key line",
	"the key could not be split",
	"at least two share lines are needed",
	"a share line is empty",
	"the shares rebuilt something that is not a valid age key",
	"a share line has the wrong word count or contains a word that is not in the SLIP-39 word list",
	"a share line failed its checksum; a word is mistyped or in the wrong position",
	"the shares do not combine: they belong to different sets, or the same sheet was entered twice",
	"the shares combined but failed the digest check; at least one share is wrong",
	"the shares did not combine",
	"the input does not divide into 33-word share lines",
	"usage:",
	"slip39 splitkey     age key line on stdin, four 2-of-4 share lines on stdout",
	"slip39 combinekey   share lines on stdin, age key line on stdout",
	"slip39 wordok       one word on stdin, exit 0 if in the word list",
}, "\n")

// echoesWord reports whether haystack contains word as a whole word that
// is not part of the fixed wording above.
func echoesWord(haystack, word string) bool {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(word) + `\b`)
	return re.MatchString(haystack) && !re.MatchString(fixedWording)
}
