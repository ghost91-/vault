# Building age

This is the official source of age v1.4.0 (FiloSottile/age): the release
asset `age-v1.4.0-source.tar.gz`, sha256
`402c8a0881b9fa797334e4d3243ea3435885f64ef313c57fcbba962b7625ff3e`,
unpacked. It is byte-identical to that asset apart from this BUILD.md,
and the asset already carries the vendored Go dependencies.

The binaries shipped in `tools/` were built from exactly this tree.

## Build (offline; needs only a Go toolchain, 1.27 or newer)

    cd tools/src/age
    CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false \
      -ldflags "-s -w" -o age ./cmd/age
    CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false \
      -ldflags "-s -w" -o age-keygen ./cmd/age-keygen

- Go 1.27 or newer: go.mod pins `toolchain go1.27.0`. With an older
  toolchain and the default `GOTOOLCHAIN=auto`, Go would try to
  download 1.27 and fail offline; use Go 1.27 or newer, or set
  `GOTOOLCHAIN=local`.
- `CGO_ENABLED=0` produces fully static binaries, matching upstream
  release builds.
- `-buildvcs=false` keeps the build reproducible from a git checkout
  (Go would otherwise stamp the repository's revision and dirty state
  into the binary).
- The version string comes from the upstream `version.go` files; no
  linker flags are needed for it.

Cross builds work the usual Go way, for example ARM64 Linux:

    CGO_ENABLED=0 GOARCH=arm64 go build -mod=vendor -trimpath -buildvcs=false \
      -ldflags "-s -w" -o age ./cmd/age

Licence: BSD-3-Clause (LICENSE in this directory).
