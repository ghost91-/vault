package main

// Black-box tests through run(), the same entry point the binary uses.

import (
	"bytes"
	"strings"
	"testing"

	"filippo.io/age"
)

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLISplitAndCombine(t *testing.T) {
	ident, _ := age.GenerateHybridIdentity()
	in := "# created: today\n" + ident.String() + "\n"

	code, out, errOut := runCLI(t, in, "splitkey")
	if code != 0 || errOut != "" {
		t.Fatalf("splitkey failed: code=%d err=%q", code, errOut)
	}
	shares := strings.Split(strings.TrimSpace(out), "\n")
	if len(shares) != 4 {
		t.Fatalf("expected 4 share lines, got %d", len(shares))
	}

	code, out, errOut = runCLI(t, shares[2]+"\n"+shares[0]+"\n", "combinekey")
	if code != 0 {
		t.Fatalf("combinekey failed: code=%d err=%q", code, errOut)
	}
	if strings.TrimSpace(out) != ident.String() {
		t.Fatal("combinekey rebuilt a different key")
	}

	// The same shares in mixed case and odd spacing must still work.
	mangled := strings.ToUpper(shares[1]) + "\n\n" + strings.Join(strings.Fields(shares[3]), "\n") + "\n"
	code, out, _ = runCLI(t, mangled, "combinekey")
	if code != 0 || strings.TrimSpace(out) != ident.String() {
		t.Fatal("tolerant combinekey failed")
	}
}

func TestCLIAndErrors(t *testing.T) {
	ident, _ := age.GenerateHybridIdentity()
	keyIn := ident.String() + "\n"

	if code, _, _ := runCLI(t, keyIn, "splitkey", "-t", "3", "-n", "5"); code != 2 {
		t.Fatal("splitkey accepted a flag")
	}
	if code, _, _ := runCLI(t, keyIn, "splitkey", "extra"); code != 2 {
		t.Fatal("splitkey accepted an extra argument")
	}
	if code, _, _ := runCLI(t, "", "combinekey", "-p", "x"); code != 2 {
		t.Fatal("combinekey accepted a flag")
	}
	if code, _, _ := runCLI(t, "garbage\n", "splitkey"); code != 1 {
		t.Fatal("garbage split accepted")
	}
	if code, _, _ := runCLI(t, "", "splitkey"); code != 1 {
		t.Fatal("empty split accepted")
	}
	if code, _, _ := runCLI(t, "", "combinekey"); code != 1 {
		t.Fatal("empty combine accepted")
	}
	if code, _, _ := runCLI(t, "", "nonsense"); code != 2 {
		t.Fatal("unknown command accepted")
	}
	if code, _, _ := runCLI(t, ""); code != 2 {
		t.Fatal("missing command accepted")
	}
}

func TestCLIErrorHygiene(t *testing.T) {
	ident, _ := age.GenerateHybridIdentity()
	keyIn := ident.String() + "\n"
	_, out, _ := runCLI(t, keyIn, "splitkey")
	shares := strings.Split(strings.TrimSpace(out), "\n")

	// Every failure mode must keep share text out of stdout and stderr.
	badInputs := []string{
		shares[0] + "\n",                    // one share
		shares[0] + "\n" + shares[0] + "\n", // same share twice
		shares[0] + "\nnot words at all\n",  // garbage share
		strings.ToUpper(shares[0]) + "\n" + strings.ToUpper(shares[1]) + "\n" + strings.ToUpper(shares[2]) + "\n", // too many
	}
	for i, in := range badInputs {
		code, out, errOut := runCLI(t, in, "combinekey")
		if code == 0 {
			t.Fatalf("bad input %d combined", i)
		}
		if out != "" {
			t.Fatalf("bad input %d wrote to stdout", i)
		}
		for _, w := range strings.Fields(in) {
			if echoesWord(errOut, w) {
				t.Fatalf("bad input %d leaked input text to stderr", i)
			}
		}
	}

	// A corrupt word list line must name the problem without quoting words.
	w := strings.Fields(shares[1])
	w[5] = w[5] + "x"
	code, _, errOut := runCLI(t, shares[0]+"\n"+strings.Join(w, " ")+"\n", "combinekey")
	if code == 0 {
		t.Fatal("corrupted share combined")
	}
	if echoesWord(errOut, w[5]) {
		t.Fatal("error message quotes the bad word")
	}
}

func TestCLIWordok(t *testing.T) {
	if code, _, _ := runCLI(t, "academic", "wordok"); code != 0 {
		t.Fatal("valid word rejected")
	}
	if code, _, _ := runCLI(t, "ACADEMIC\n", "wordok"); code != 0 {
		t.Fatal("uppercase word rejected")
	}
	if code, _, _ := runCLI(t, "acedemic", "wordok"); code != 1 {
		t.Fatal("misspelled word accepted")
	}
	if code, _, _ := runCLI(t, "", "wordok"); code != 1 {
		t.Fatal("empty input accepted")
	}
	if code, out, _ := runCLI(t, "academic", "wordok"); code != 0 || out != "" {
		t.Fatal("wordok wrote output")
	}
}
