#!/bin/bash
# test-papers.sh: regression test for make-papers.sh. Dummy material only.
set -u
SELF=$(cd "$(dirname "$0")" && pwd)
REPO="$(cd "$SELF/.." && pwd)"
pass=0; fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }

S=$(mktemp -d /dev/shm/papers-test.XXXXXXXX)
trap 'rm -rf "$S"' EXIT
umask 077
mkdir -p "$S/setup"

# run the generator from a copy with the real key removed: the suite's dummy
# keys must not collide with a committed public.key after key day
TREPO="$S/trepo"
cp -a "$REPO" "$TREPO"
if [ -e "$TREPO/public.key" ]; then
  ( cd "$TREPO" && git rm -q --cached public.key && rm -f public.key \
    && { git ls-files | grep -vx SHA256SUMS | sort | while IFS= read -r f; do [ -f "$f" ] && sha256sum "$f"; done; } > SHA256SUMS \
    && git add SHA256SUMS && git commit -q -m "test copy without the real key" )
fi

"$REPO/tools/age-keygen" -o "$S/key" 2>"$S/pub.out"
sed 's/^Public key: //' "$S/pub.out" > "$S/public.key"
"$REPO/tools/slip39" splitkey < "$S/key" > "$S/sharesA"
"$REPO/tools/slip39" splitkey < "$S/key" > "$S/sharesB"
"$REPO/tools/age-keygen" -o "$S/key2" 2>"$S/pub2.out"
sed 's/^Public key: //' "$S/pub2.out" > "$S/public2.key"
"$REPO/tools/slip39" splitkey < "$S/key2" > "$S/shares2"
rm "$S/key" "$S/pub.out" "$S/key2" "$S/pub2.out"

# refused runs get their own setup dir: a refusal now removes papers.html
mkdir -p "$S/fakesetup" "$S/fakesetup2"
cp "$S/sharesA" "$S/fakesetup/shares.txt"
cp "$S/shares2" "$S/fakesetup2/shares.txt"
chmod 700 "$S/fakesetup" "$S/fakesetup2"
chmod 600 "$S/fakesetup/shares.txt" "$S/fakesetup2/shares.txt"

run_gen() { VAULT_SETUP="$S/setup" VAULT_PUBKEY="$S/public.key" bash "$TREPO/maintenance/make-papers.sh"; }

# clean set: accepted
cp "$S/sharesA" "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && ok "clean 2-of-4 split accepted" || bad "clean split refused"
[ "$(grep -c '<section>' "$S/setup/papers.html" 2>/dev/null)" = 4 ] && ok "papers.html built with 4 sections" || bad "papers.html not built with 4 sections"
[ "$(stat -c %a "$S/setup/papers.html" 2>/dev/null)" = 600 ] && ok "papers.html is readable only by its owner" || bad "papers.html mode is $(stat -c %a "$S/setup/papers.html" 2>/dev/null)"

# every full paper must print the real fingerprint, not a placeholder
fp16=$(sha256sum "$S/public.key" | cut -c1-16)
[ "$(grep -c "fpshort\">$fp16<" "$S/setup/papers.html")" = 3 ] \
  && ok "all three full papers print the real fingerprint" || bad "a paper prints a wrong fingerprint"
grep -q "Key <b>$fp16</b>" "$S/setup/papers.html" \
  && ok "the wallet card prints the real fingerprint" || bad "the card fingerprint is missing or wrong"

# a relative VAULT_PUBKEY must survive the generator's cd
( cd "$S" && VAULT_SETUP="$S/setup" VAULT_PUBKEY=./public.key bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 ) \
  && ok "relative VAULT_PUBKEY accepted" || bad "relative VAULT_PUBKEY refused"

# a public.key that is not exactly one line plus a newline is refused
printf '%s' "$(cat "$S/public.key")" > "$S/badkey"
VAULT_SETUP="$S/fakesetup" VAULT_PUBKEY="$S/badkey" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "non-canonical public.key accepted" || ok "non-canonical public.key refused"

# two keys in one file: age would encrypt to both
printf '%s\n%s\n' "$(cat "$S/public.key")" "$(cat "$S/public.key")" > "$S/twokey"
VAULT_SETUP="$S/fakesetup" VAULT_PUBKEY="$S/twokey" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "two-line public.key accepted" || ok "two-line public.key refused"

# a key line with trailing whitespace is not canonical either
printf '%s \n' "$(cat "$S/public.key")" > "$S/spacekey"
VAULT_SETUP="$S/fakesetup" VAULT_PUBKEY="$S/spacekey" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "key line with trailing space accepted" || ok "key line with trailing space refused"

# a tampered tool must be caught by the repo checksum guard
F="$S/fakerepo"
mkdir -p "$F/maintenance" "$F/tools"
cp "$SELF/make-papers.sh" "$F/maintenance/"
cp "$REPO/tools/slip39" "$REPO/tools/age-keygen" "$F/tools/"
( cd "$F" && sha256sum tools/slip39 tools/age-keygen > SHA256SUMS )
printf x >> "$F/tools/slip39"
VAULT_SETUP="$S/fakesetup" VAULT_PUBKEY="$S/public.key" bash "$F/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "tampered tool accepted" || ok "tampered tool refused"
rm -rf "$F"

# a truncated sums file that still verifies must not let a tampered tool run
F="$S/fakerepo2"
mkdir -p "$F/maintenance" "$F/tools"
cp "$SELF/make-papers.sh" "$F/maintenance/"
cp "$REPO/tools/slip39" "$REPO/tools/age-keygen" "$F/tools/"
( cd "$F" && sha256sum maintenance/make-papers.sh > SHA256SUMS )
printf x >> "$F/tools/slip39"
VAULT_SETUP="$S/fakesetup" VAULT_PUBKEY="$S/public.key" bash "$F/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "truncated sums accepted" || ok "truncated sums refused"
rm -rf "$F"

# the default path must refuse until the mirrors serve the committed key
P="$S/pushrepo"
mkdir -p "$P/maintenance" "$P/tools"
cp "$SELF/make-papers.sh" "$P/maintenance/"
cp "$REPO/tools/slip39" "$REPO/tools/age-keygen" "$P/tools/"
cp "$S/public.key" "$P/public.key"
( cd "$P" && git init -q && git config user.email test@example.invalid && git config user.name test \
  && sha256sum maintenance/make-papers.sh public.key tools/slip39 tools/age-keygen > SHA256SUMS \
  && git add -A && git commit -qm base )
git init -q --bare "$S/bare.git"
( cd "$P" && git remote add origin "$S/bare.git" \
  && git push -q origin "HEAD:refs/heads/$(git symbolic-ref --short HEAD)" )
git -C "$S/bare.git" symbolic-ref HEAD "refs/heads/$(git -C "$P" symbolic-ref --short HEAD)"
VAULT_SETUP="$S/fakesetup" bash "$P/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && ok "a pushed key is accepted" || bad "a pushed key is refused"
( cd "$P" && grep -v '  public.key$' SHA256SUMS > "$S/nokey.sums" && cp "$S/nokey.sums" SHA256SUMS )
VAULT_SETUP="$S/fakesetup" bash "$P/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a key missing from the sums accepted" || ok "a key missing from the sums refused"
( cd "$P" && git checkout -- SHA256SUMS )
( cd "$P" && git commit -q --allow-empty -m ahead )
VAULT_SETUP="$S/fakesetup" bash "$P/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "an unpushed commit accepted" || ok "an unpushed commit refused"
( cd "$P" && git reset -q --hard HEAD~1 )

# a different but valid key, with sums regenerated: only the clean-tree guard catches it
( cd "$P" && cp "$S/public2.key" public.key \
  && sha256sum maintenance/make-papers.sh public.key tools/slip39 tools/age-keygen > SHA256SUMS )
VAULT_SETUP="$S/fakesetup2" bash "$P/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a modified public.key accepted" || ok "a modified public.key refused"
( cd "$P" && git checkout -- public.key SHA256SUMS )

# an override for a different key than the committed one: refused before any pair check
VAULT_SETUP="$S/fakesetup2" VAULT_PUBKEY="$S/public2.key" bash "$P/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a mismatched VAULT_PUBKEY accepted" || ok "a mismatched VAULT_PUBKEY refused"

# a key that was never committed: clone the pushed repo, delete it in a pushed commit
cp -a "$P" "$S/pushrepo2"
Q="$S/pushrepo2"
( cd "$Q" && git rm -q --cached public.key && git commit -qm "key removed" && git push -q origin HEAD )
VAULT_SETUP="$S/fakesetup" bash "$Q/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "an uncommitted public.key accepted" || ok "an uncommitted public.key refused"

# no remote at all: nothing would serve the papers
cp -a "$P" "$S/pushrepo3"
R="$S/pushrepo3"
( cd "$R" && git remote remove origin )
VAULT_SETUP="$S/fakesetup" bash "$R/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a repo with no remote accepted" || ok "a repo with no remote refused"

# a symlinked key would be cloned as a link, not the key
cp -a "$P" "$S/pushrepo5"
V="$S/pushrepo5"
rm -f "$V/public.key"
ln -s "$S/public2.key" "$V/public.key"
( cd "$V" && git add -A && git commit -qm "symlink key" )
VAULT_SETUP="$S/fakesetup" bash "$V/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a symlinked public.key accepted" || ok "a symlinked public.key refused"

# every push URL must serve the commit, not just the first
cp -a "$P" "$S/pushrepo7"
W="$S/pushrepo7"
git init -q --bare "$S/empty.git"
( cd "$W" && git remote set-url --add --push origin "$S/empty.git" )
VAULT_SETUP="$S/fakesetup" bash "$W/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a second push URL behind was accepted" || ok "a second push URL behind was refused"

# the key on a side branch is not what the paper URL serves
cp -a "$P" "$S/pushrepo4"
T="$S/pushrepo4"
( cd "$T" && git checkout -q -b rekey && git push -q origin rekey )
VAULT_SETUP="$S/fakesetup" bash "$T/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "a key on a non-default branch accepted" || ok "a key on a non-default branch refused"

# every printed share block must reproduce its share line exactly
if command -v python3 >/dev/null 2>&1; then
  blocks=$(python3 - "$S/setup/papers.html" "$S/sharesA" <<'PY'
import re, sys
html = open(sys.argv[1]).read()
blocks = re.findall(r'<pre class="share">(.*?)</pre>', html, re.S)
want = [l.split() for l in open(sys.argv[2]) if l.strip()]
if len(blocks) != 4 or len(want) != 4:
    print("COUNT")
else:
    for i, b in enumerate(blocks):
        print("OK" if re.sub(r'[0-9]+', ' ', b).split() == want[i] else "DIFF")
PY
)
  [ "$(printf '%s\n' "$blocks" | grep -c '^OK$')" = 4 ] && ok "all printed share blocks match the share lines" || bad "a printed share block differs from its share line"
else
  echo "SKIP: python3 missing; printed blocks not compared"
fi

# the manual path must work in bash and zsh, with prompt and read in one command
for sh in bash zsh; do
  command -v "$sh" >/dev/null 2>&1 || { bad "$sh missing"; continue; }
  fp=$({ sed -n '1p' "$S/sharesA"; sed -n '2p' "$S/sharesA"; } | (cd "$REPO" && "$sh" -c '
    T=./tools/slip39
    K=./tools/age-keygen
    printf "First share: " >&2; IFS= read -rs s1
    printf "Second share: " >&2; IFS= read -rs s2
    key=$(printf "%s\n%s\n" "$s1" "$s2" | "$T" combinekey)
    printf "%s\n" "$key" | "$K" -y /dev/stdin | sha256sum | cut -c1-16
  ' 2>/dev/null))
  [ "$fp" = "$(sha256sum "$S/public.key" | cut -c1-16)" ] && ok "manual path works in $sh" || bad "manual path fails in $sh"
done
# the manual path lives in the README now: prompt and read in one command,
# and the build path named for other systems
grep -q "printf 'First share: ' >&2; IFS= read -rs s1" "$REPO/maintenance/README.md" && ok "README keeps prompt and read in one command" || bad "README prompt and read are separate commands"
grep -q 'T=./tools/src/slip39/slip39' "$REPO/maintenance/README.md" && ok "README points other systems at the build path" || bad "README other-systems path missing"
grep -q 'hash&gt;.age\|hash>.age' "$REPO/maintenance/README.md" && bad "README has a redirection-prone <hash>.age placeholder" || ok "no redirection-prone filename placeholder"
grep -q 'section "Manual recovery"' "$S/setup/papers.html" && ok "paper points to the manual path" || bad "paper lacks the manual-path pointer"
grep -q 'maintenance/README.md' "$S/setup/papers.html" && ok "paper names the manual file" || bad "paper names the wrong file"
grep -q '^## Manual recovery' "$REPO/maintenance/README.md" && ok "named file has the manual section" || bad "named file lacks the manual section"
grep -qF 'sha256sum -c SHA256SUMS' "$REPO/maintenance/README.md" && ok "README verifies the download before typing" || bad "README does not verify the download"
grep -qF '1s/^# account: //p' "$REPO/maintenance/README.md" && ok "README list prints the account name only" || bad "README list prints the marker"
grep -q 'again by every <tt>vault list</tt> and' "$S/setup/papers.html" && ok "paper says the shares are asked again per recovery command" || bad "paper omits the repeated unlock"
grep -q 'cannot turn swap off' "$S/setup/papers.html" && ok "paper warns about macOS swap" || bad "paper omits the macOS swap caveat"

# the committed sums must list every tracked file, not just verify what they list
if [ -d "$REPO/.git" ]; then
  missing=$(comm -23 <(git -C "$REPO" ls-files | grep -vx SHA256SUMS | sort) \
                     <(sed 's/^[0-9a-f]\{64\}  //' "$REPO/SHA256SUMS" | sort))
  extra=$(comm -13 <(git -C "$REPO" ls-files | grep -vx SHA256SUMS | sort) \
                   <(sed 's/^[0-9a-f]\{64\}  //' "$REPO/SHA256SUMS" | sort))
  [ -z "$missing" ] && [ -z "$extra" ] && ok "SHA256SUMS lists every tracked file" || bad "SHA256SUMS does not match git ls-files"
else
  echo "SKIP: no .git; sums completeness not checked"
fi

# a shell trace must not print the shares
VAULT_SETUP="$S/setup" VAULT_PUBKEY="$S/public.key" bash -x "$TREPO/maintenance/make-papers.sh" >/dev/null 2>"$S/xlog"
grep -q 'share=' "$S/xlog" && bad "bash -x traced a share" || ok "bash -x does not trace the shares"

# pty walk: commands typed one at a time; shares never echoed
if command -v python3 >/dev/null 2>&1; then
  ptyres=$(python3 - "$REPO" "$S/sharesA" "$(sha256sum "$S/public.key" | cut -c1-16)" <<'PY'
import os, pty, select, sys, time
repo, shares_path, want = sys.argv[1], sys.argv[2], sys.argv[3]
shares = [l.strip() for l in open(shares_path) if l.strip()][:2]
pid, fd = pty.fork()
if pid == 0:
    os.chdir(repo)
    os.execv("/bin/bash", ["bash", "--norc", "-i"])
buf = ""
def read_until(marker, timeout=15):
    global buf
    end = time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.2)
        if r:
            try:
                chunk = os.read(fd, 4096).decode(errors="replace")
            except OSError:
                return False
            buf += chunk
            if marker in buf:
                return True
    return False
def send(s):
    os.write(fd, (s + "\n").encode())
time.sleep(0.3)
send("T=./tools/slip39; K=./tools/age-keygen")
send("printf 'First share: ' >&2; IFS= read -rs s1")
time.sleep(0.4)
send(shares[0])
send("printf 'Second share: ' >&2; IFS= read -rs s2")
time.sleep(0.4)
send(shares[1])
send('key=$(printf "%s\\n%s\\n" "$s1" "$s2" | "$T" combinekey)')
send('printf "%s\\n" "$key" | "$K" -y /dev/stdin | sha256sum | cut -c1-16')
found = read_until(want, 20)
time.sleep(0.2)
send("exit")
try:
    os.close(fd)
except OSError:
    pass
echoed = any(s in buf for s in shares)
print("MATCH" if found and not echoed else ("ECHO" if echoed else "NOMATCH"))
PY
)
  [ "$ptyres" = MATCH ] && ok "pty walk: step 5 typed one command at a time" || bad "pty walk: step 5 ($ptyres)"
fi

# mixed set (lines 1+2 from split A, lines 3+4 from split B of the same key): refused
{ sed -n '1,2p' "$S/sharesA"; sed -n '3,4p' "$S/sharesB"; } > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "mixed set accepted (gate failed)" || ok "mixed set refused"

# three shares from split A and the fourth from split B of another key:
# refused only if the gate checks pairs involving share 4
{ sed -n '1,3p' "$S/sharesA"; sed -n '4p' "$S/shares2"; } > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "foreign fourth share accepted (gate stopped at share 3)" || ok "gate checks share 4"

# clean split of a different key: every pair combines, but to the wrong key
cp "$S/shares2" "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "wrong-key set accepted (gate failed)" || ok "clean split of a different key refused"

# duplicate lines: refused
sed -n '1p' "$S/sharesA" > "$S/setup/shares.txt"
sed -n '1p' "$S/sharesA" >> "$S/setup/shares.txt"
sed -n '1p' "$S/sharesA" >> "$S/setup/shares.txt"
sed -n '1p' "$S/sharesA" >> "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "duplicate set accepted" || ok "duplicate set refused"

# wrong length (an in-list word duplicated: only the length is wrong): refused
awk 'NR==1 { n=split($0, a, " "); print $0 " " a[n] } NR>1' "$S/sharesA" > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "wrong-length set accepted" || ok "wrong-length set refused"

# a word outside the list: refused
awk 'NR==1 {$5="notaword"; print} NR>1' "$S/sharesA" > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "bad-word set accepted" || ok "bad-word set refused"

# a doubled space inside a line (33 words, wrong shape): refused
sed '1s/ /  /' "$S/sharesA" > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "doubled-space set accepted" || ok "doubled-space set refused"

# CRLF shares would print a stray CR after every last word: refused
sed 's/$/\r/' "$S/sharesA" > "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "CRLF shares accepted" || ok "CRLF shares refused"

# a share file or working directory readable by other users must be refused
mkdir -p "$S/leaky"
cp "$S/sharesA" "$S/leaky/shares.txt"
chmod 644 "$S/leaky/shares.txt"
VAULT_SETUP="$S/leaky" VAULT_PUBKEY="$S/public.key" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "world-readable share file accepted" || ok "world-readable share file refused"
mkdir -p "$S/opendir"
cp "$S/sharesA" "$S/opendir/shares.txt"
chmod 600 "$S/opendir/shares.txt"
chmod 755 "$S/opendir"
VAULT_SETUP="$S/opendir" VAULT_PUBKEY="$S/public.key" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
  && bad "world-readable working directory accepted" || ok "world-readable working directory refused"

# a non-tmpfs working directory is refused before anything is written
DISK=$(for d in /tmp "$HOME"; do [ "$(stat -f -c %T "$d" 2>/dev/null)" != tmpfs ] && { printf '%s' "$d"; break; }; done)
if [ -n "$DISK" ]; then
  D=$(mktemp -d "$DISK/paperdisk.XXXXXXXX")
  VAULT_SETUP="$D" VAULT_PUBKEY="$S/public.key" bash "$TREPO/maintenance/make-papers.sh" >/dev/null 2>&1 \
    && bad "non-tmpfs working directory accepted" || ok "non-tmpfs working directory refused"
  [ -z "$(ls -A "$D")" ] && ok "refused run wrote nothing to disk" || bad "refused run wrote share material to disk"
  rm -rf "$D"
else
  echo "SKIP: no non-tmpfs directory available for the refusal test"
fi

# a refusal before the share gate must also remove an older printable set
cp "$S/sharesA" "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && ok "clean set rebuilt for the stale-file test" || bad "clean rebuild failed"
[ -e "$S/setup/papers.html" ] || bad "rebuild left no papers.html"
touch "$S/setup/papers.pdf"
chmod 644 "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 && bad "world-readable share file accepted again" || ok "bad mode refused again"
[ -e "$S/setup/papers.html" ] && bad "refused run left an older set printable" || ok "refused run removes the older set"
[ -e "$S/setup/papers.pdf" ] && bad "refused run left the older PDF printable" || ok "refused run removes the older PDF"
chmod 600 "$S/setup/shares.txt"

# the wallet card must be ID-1: 85.6 x 54 mm including its border
cp "$S/sharesA" "$S/setup/shares.txt"
run_gen >/dev/null 2>&1 || bad "clean rebuild before the card check failed"
BROWSER=""
for b in chromium chromium-browser google-chrome; do
  command -v "$b" >/dev/null 2>&1 && { BROWSER="$b"; break; }
done
if [ -n "$BROWSER" ] && command -v pdftoppm >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  CH="$S/chromium-card"
  mkdir -p "$CH"
  "$BROWSER" --headless=new --disable-gpu --no-first-run --user-data-dir="$CH" \
    --no-pdf-header-footer --disable-crash-reporter --print-to-pdf="$S/card.pdf" \
    "file://$S/setup/papers.html" >/dev/null 2>&1
  pdftoppm -f 1 -l 1 -r 150 -gray -singlefile "$S/card.pdf" "$S/card" >/dev/null 2>&1
  dims=$(python3 - "$S/card.pgm" <<'PY'
import sys
raw = open(sys.argv[1], 'rb').read()
parts = raw.split(b'\n', 3)
w, h = map(int, parts[1].split())
data = parts[3]
row = len(data) // h
rows = []
for y in range(h):
    best = cur = 0
    for v in data[y*row:(y+1)*row]:
        cur = cur + 1 if v < 80 else 0
        best = max(best, cur)
    if best > 300:
        rows.append(y)
cols = []
for x in range(w):
    best = cur = 0
    for y in range(0, h, 2):
        cur = cur + 2 if data[y*row+x] < 80 else 0
        best = max(best, cur)
    if best > 250:
        cols.append(x)
if not rows or not cols:
    print("NONE")
else:
    mm = 25.4 / 150
    cw = (cols[-1] - cols[0]) * mm
    ch = (rows[-1] - rows[0]) * mm
    print(("OK" if abs(cw - 85.6) <= 0.7 and abs(ch - 54.0) <= 0.7 else "BAD") + " %.1fx%.1f" % (cw, ch))
PY
)
  case "$dims" in
    OK*) ok "card is ID-1 ($dims)" ;;
    *)   bad "card size $dims" ;;
  esac
  pages=$(pdfinfo "$S/card.pdf" 2>/dev/null | awk '/^Pages:/{print $2}')
  [ "$pages" = 4 ] && ok "the set renders to four pages" || bad "the set renders to $pages pages"
else
  bad "card check needs chromium, poppler and python3; install them and rerun"
fi

grep -q '^ulimit -c 0' "$REPO/maintenance/make-papers.sh" && ok "make-papers sets a zero core limit" || bad "make-papers core limit missing"
grep -q "^trap '' TSTP" "$REPO/vault" && ok "vault traps Ctrl-Z" || bad "vault Ctrl-Z trap missing"

echo "== $pass passed, $fail failed"
exit "$fail"
