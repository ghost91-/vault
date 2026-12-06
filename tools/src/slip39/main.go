package main

// slip39 - split an age secret key into SLIP-0039 mnemonic shares and back.
//
//	slip39 splitkey     age key line on stdin, four 2-of-4 share lines on stdout
//	slip39 combinekey   share lines on stdin, age key line on stdout
//	slip39 wordok       one word on stdin, exit 0 when it is in the word list
//
// The format is fixed to what the papers say: one group, four shares of
// which any two rebuild the key, and no passphrase. The key and the share
// words never appear in the command line or in an error message.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd, args := args[0], args[1:]
	if len(args) != 0 {
		usage(stderr)
		return 2
	}
	switch cmd {
	case "splitkey":
		keyLine, err := findAgeKeyLine(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "slip39: %v\n", err)
			return 1
		}
		shares, err := splitAgeKey(keyLine)
		if err != nil {
			fmt.Fprintf(stderr, "slip39: %v\n", err)
			return 1
		}
		for _, s := range shares {
			fmt.Fprintln(stdout, s)
		}
		return 0
	case "combinekey":
		lines, err := shareLines(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "slip39: %v\n", err)
			return 1
		}
		key, err := combineAgeKey(lines)
		if err != nil {
			fmt.Fprintf(stderr, "slip39: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, key)
		return 0
	case "wordok":
		sc := bufio.NewScanner(stdin)
		if !sc.Scan() || strings.TrimSpace(sc.Text()) == "" {
			return 1
		}
		if wordIndex[strings.ToLower(strings.TrimSpace(sc.Text()))] {
			return 0
		}
		return 1
	default:
		usage(stderr)
		return 2
	}
}

// shareLines groups the incoming words into lines of 33. The key is 32 bytes,
// so each share is always 33 words; any other count means the input is
// damaged or mistyped.
func shareLines(r io.Reader) ([]string, error) {
	sc := bufio.NewScanner(r)
	var words []string
	for sc.Scan() {
		words = append(words, strings.Fields(sc.Text())...)
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("the input could not be read")
	}
	if len(words) == 0 || len(words)%33 != 0 {
		return nil, errors.New("the input does not divide into 33-word share lines")
	}
	lines := make([]string, 0, len(words)/33)
	for i := 0; i < len(words); i += 33 {
		lines = append(lines, strings.Join(words[i:i+33], " "))
	}
	return lines, nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  slip39 splitkey     age key line on stdin, four 2-of-4 share lines on stdout
  slip39 combinekey   share lines on stdin, age key line on stdout
  slip39 wordok       one word on stdin, exit 0 if in the word list
`)
}
