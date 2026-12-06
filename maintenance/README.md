# Maintenance

Operator-side scripts for the escrow vault. They never run during a
recovery: the recovery path uses only the `vault` script and `tools/`,
as printed on the papers. `make-papers.sh` handles the real share
material; the test suites always use dummy key material.
`make-papers.sh` writes the shares in tmpfs and refuses
anything else; `vault add` writes the plaintext editor buffer in
tmpfs and refuses anything else. A recovery run keeps the rebuilt key
in memory and writes no key file of its own; with swap active the
operating system may page memory to disk.

- `make-papers.sh` builds the printable recovery papers from a split
  placed in a tmpfs setup directory and refuses to run unless the set is clean and
  all six share pairs rebuild the key matching `public.key`.
  `VAULT_SETUP` (default `/dev/shm/vault-setup`) is the working
  directory holding `shares.txt`; `VAULT_PUBKEY` (default the repo's
  `public.key`) is the key the shares must match. It refuses a working
  directory that is not tmpfs, and anything but a 700 directory and a
  600 `shares.txt`, before reading a share. The `VAULT_PUBKEY` override
  skips the commit and push checks; it is for dummy renders and
  rehearsals only.
- `test-vault.sh` regression suite for the `vault` script, including
  the real-pty tests in `test-tty.py`. Run it before pushing any change
  to `vault` and at the yearly check.
- `test-papers.sh` regression suite for `make-papers.sh`'s share
  gate. It also renders page 1 with Chromium and measures the wallet
  card, so it needs Chromium, poppler and python3; without them the
  card check fails rather than skipping.

## Key day

Turn swap off first (`swapoff -a`); the key lives in tmpfs and must not be
paged out. Generate in tmpfs; a key file on disk breaks the invariant just as
a share file does:

    ulimit -c 0 \
      && [ "$(stat -f -c %T /dev/shm 2>/dev/null)" = tmpfs ] \
      && test ! -e /dev/shm/vault-setup \
      && mkdir -m 700 /dev/shm/vault-setup \
      && cd /dev/shm/vault-setup \
      && ~/Escrow/tools/age-keygen -o key.txt \
      && ~/Escrow/tools/age-keygen -y key.txt > public.key \
      && grep '^AGE-' key.txt | ~/Escrow/tools/slip39 splitkey > shares.txt \
      && chmod 600 shares.txt \
      && rm key.txt

If the chain stops, stop: do not run the publish block. `rm -rf
/dev/shm/vault-setup` and begin again. A leftover setup directory is live key
material and would otherwise let the publish step copy the wrong key.

Publish the key before printing, so the papers cannot exist without a key the
mirrors serve. In the repository:

    cp /dev/shm/vault-setup/public.key .
    git add public.key
    git ls-files | grep -vx SHA256SUMS | sort | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS
    git add SHA256SUMS
    git commit -m "vault: key"
    git push origin main

Then build with no override, which makes the generator check both mirrors
itself:

    bash maintenance/make-papers.sh

Render into the same 700 directory and delete the browser profile. Set the
core limit in this shell first: the HTML holds all four shares.

    ulimit -c 0
    chromium --headless=new --disable-gpu --no-first-run \
      --user-data-dir=/dev/shm/vault-setup/chromium-profile \
      --no-pdf-header-footer --disable-crash-reporter \
      --print-to-pdf=/dev/shm/vault-setup/papers.pdf \
      file:///dev/shm/vault-setup/papers.html
    rm -rf /dev/shm/vault-setup/chromium-profile

The printer speaks PostScript, not PDF: convert with `pdftops papers.pdf -`
and stream that. Print at A4, 100%, no scaling, at the printer's highest
supported resolution, single-sided, through the operator's direct-socket
path, which stays off this repo. That socket is plaintext and the job holds
all four shares: print on a trusted LAN or over USB, never over a network
you do not trust. Fit-to-page invalidates the
85.6 by 54 mm card, and duplex would back the next share onto the card sheet.
Check the sheets, then `rm -rf /dev/shm/vault-setup`.

## Manual recovery

If the `vault` script will not run, these commands do the same work. They
need bash or zsh and the tools from the repository. First check the
download; if this fails, download it again and do not type a share into
these tools (macOS: `shasum -a 256 -c SHA256SUMS`):

    sha256sum -c SHA256SUMS

Inside the repository folder:

    T=./tools/slip39
    A=./tools/age
    K=./tools/age-keygen

On other systems (age installed, slip39 built as described in step 2 of
the papers):

    T=./tools/src/slip39/slip39
    A=age
    K=age-keygen

Turn swap off first if you can (`swapoff -a`), and run `ulimit -c 0` so a
crash cannot write a core file with the key. With swap on, the rebuilt key
can be written to the swap area. macOS has no `swapoff` and may page memory
to disk: use Linux for this path if that matters.

Check the public key against the paper before typing any share; the first 16
characters must match (macOS: `shasum -a 256`):

    sha256sum public.key

If it does not match, stop: this copy is not the paper's vault. The checksum
file cannot prove identity on its own, because a replaced push can replace it
too.

Run these lines one at a time, not as one pasted block: each read waits for
your share, and a pasted block makes the first read swallow the next prompt.
Type or paste one sheet's 33 words on one line and press Enter; nothing is
echoed while you type. The prompt and the read run as one command, so the
words never reach the command line:

    set +x   # a shell trace would print the shares and the key
    printf 'First share: ' >&2; IFS= read -rs s1
    printf 'Second share: ' >&2; IFS= read -rs s2
    key=$(printf '%s\n%s\n' "$s1" "$s2" | "$T" combinekey)
    printf '%s\n' "$key" | "$K" -y /dev/stdin | sha256sum

The first 16 characters must match the fingerprint on the paper (macOS:
use `shasum -a 256` instead of `sha256sum` in the command above); if not,
run the whole block again from the first read, including the combinekey and
fingerprint lines. Retyping the reads alone re-checks the old key. These commands
write no key file of their own; with swap active the system may page
memory to disk. In this manual path the key and both share lines stay in
the shell until you close it; close the terminal when you are done. The
`vault` script, by contrast, asks for both shares again for every command.

To open an entry, compute its file name (the first 16 characters of the
SHA-256 hash of the account name; macOS: `shasum -a 256` instead of
`sha256sum`), then decrypt:

    n=$(printf '%s' "<account name>" | sha256sum | cut -c1-16)
    "$A" -d -i <(printf '%s\n' "$key") "$n".age

To list every account, print only the first line of each entry; whole
entries should never be printed:

    for f in *.age; do
      h=$("$A" -d -i <(printf '%s\n' "$key") "$f" 2>/dev/null | sed -n '1s/^# account: //p')
      if [ -n "$h" ]; then printf '%s\n' "$h"; else echo "$f did not open" >&2; fi
    done

The output is the account name, one per line: the same spelling `vault
read` takes and the hash step uses. An entry that does not open is named on
stderr, as `vault list` does.

## The checksum file

`SHA256SUMS` at the repo root covers every tracked file except itself
(the ignored and untracked files are not part of the repository, so
they are not covered). The `vault` script verifies every listed file
before doing anything, and refuses if the sums do not cover `vault` or a
tool it may run, so a damaged copy that lost one of those is caught
before a share word is typed. A sums file truncated elsewhere is not
detected. This is a consistency check, not
a signature: it cannot detect a push that replaced files and updated
the sums together (protecting against that would need the tools
anchored on the paper). `vault add` refuses to run on a tree with
uncommitted changes to tracked files, then regenerates and recommits
the sums with the new entry; at a re-key the sums are regenerated as
part of the re-key commit. The recipe (stage the changed files by name
first, so new files are in the index):

    git add public.key            # or every file you changed, by name
    git ls-files | grep -vx SHA256SUMS | sort | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS
    git add SHA256SUMS

Stage by name: `git add -A` would also stage a locally built
`tools/src/slip39/slip39`, which must not enter the repository.

## Yearly check

Gather two papers and run `bash vault list <fingerprint from the paper>`;
confirm every entry opens. Check that both mirrors still serve the paper's
`public.key`, that all four papers exist, and that the wallet copy is legible.
Re-key and reissue if a paper is lost or a mirror is gone.

## Rules that bind all of this

One generation, one print: any change to the papers means a fresh key
generation, and the old paper set is destroyed once the new one is
verified. Key material lives in tmpfs only until the paper exists.
Commit and push `public.key` before printing: the papers point at the
mirrors, and `make-papers.sh` refuses until every push URL serves the
current commit.
Tool output never shows key or share text; share text never appears in
a command line (session transcripts land on disk).

`vault add --replace` does not revoke the old value: the old ciphertext stays
in the public history and opens with the current key. Rotate the secret at
the service and treat the old value as exposed.

Print directly over the network socket, never through CUPS: a CUPS job is
spooled to disk with every share in it. Render the PDF into the setup
directory and stream that file to the printer's socket; a browser print
dialog goes through CUPS and leaves a copy in the browser profile. After
the printed sheets are checked, delete the setup directory (`rm -rf`): it
still holds `shares.txt`, `papers.html` and `papers.pdf`.
