# Building slip39

`slip39` is the word-share tool shipped as `tools/slip39`: it splits an
age secret key into SLIP-0039 mnemonic shares and combines them back.
The parameters are fixed to the escrow vault's format printed on the
recovery papers: one group, 2-of-4, empty passphrase, extendable,
iteration exponent 0, English wordlist.

What this source is: a thin command-line wrapper (written for this
vault) around the SLIP-0039 implementation github.com/shurlinet/go-slip39
v0.1.0 (MIT; its constant-time GF(256) arithmetic is translated from
the Trezor firmware C code), vendored here in full. The age key format
handling uses filippo.io/age v1.4.0's own parser as the validator.
The official SLIP-0039 test vectors (vectors.json, from the Trezor
reference implementation, MIT) and the wordlist ship with the source
and run as part of the tests. The embedded wordlist is checked against
the SHA-256 of the SatoshiLabs canonical wordlist at every start.

## Build (offline; needs only a Go toolchain, 1.27 or newer)

    cd tools/src/slip39
    CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false \
      -ldflags "-s -w" -o slip39 .
    go test -mod=vendor ./...   # official vectors, bech32 against age, round trips

- `CGO_ENABLED=0` produces a fully static binary.
- `-buildvcs=false` keeps the build reproducible from a git checkout
  (Go would otherwise stamp the repository's revision and dirty state
  into the binary, so the same sources would build differently from a
  repo than from a plain directory).
- The tests need no network: the vectors and the wordlist are in the
  tree, and all dependencies are vendored.
- With an older Go toolchain and the default `GOTOOLCHAIN=auto`, Go
  would try to download 1.27 and fail offline; use Go 1.27 or newer,
  or set `GOTOOLCHAIN=local`.
- The recovery papers expect a built binary here
  (`tools/src/slip39/slip39`); the `vault` script looks for it there
  when `tools/slip39` cannot run on the machine. Do not overwrite
  `tools/slip39`: the repository's checksums cover the shipped
  binaries, and replacing one makes the tree fail its own check.

Cross builds work the usual Go way, for example ARM64 Linux:

    CGO_ENABLED=0 GOARCH=arm64 go build -mod=vendor -trimpath -ldflags "-s -w" -o slip39 .

Licences: the wrapper is MIT; go-slip39, age and x/crypto carry their
licences inside `vendor/`.
