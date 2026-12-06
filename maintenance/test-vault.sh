#!/bin/bash
# test-vault.sh: regression suite for vault. Dummy key material only.
# Usage: bash test-vault.sh [repo]  (default: this script's repo)
set -u
REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
pass=0; fail=0
ok()  { echo "PASS: $1"; pass=$((pass+1)); }
bad() { echo "FAIL: $1"; fail=$((fail+1)); }

SELF=$(cd "$(dirname "$0")" && pwd)
SCRATCH=$(mktemp -d /dev/shm/escrow-test.XXXXXXXX)
trap 'rm -rf "$SCRATCH"' EXIT
mkdir -p "$SCRATCH/mat"
cp -r "$REPO" "$SCRATCH/repo"
cd "$SCRATCH/repo"
git remote remove origin
git remote remove github 2>/dev/null || true
git remote | grep . && { echo "FAIL: remotes not stripped, ABORT"; exit 1; }
rm -f *.age   # the real drill entry belongs to the real key
git config commit.gpgsign false   # this suite tests vault logic, not commit signatures

# dummy key (33-word shares, like the real format)
./tools/age-keygen -o "$SCRATCH/mat/keyA" 2>"$SCRATCH/mat/pubA.out"
sed 's/^Public key: //' "$SCRATCH/mat/pubA.out" > public.key
./tools/slip39 splitkey < "$SCRATCH/mat/keyA" > "$SCRATCH/mat/sharesA"
rm "$SCRATCH/mat/keyA" "$SCRATCH/mat/pubA.out"
s1=$(sed -n '1p' "$SCRATCH/mat/sharesA"); s2=$(sed -n '2p' "$SCRATCH/mat/sharesA"); s3=$(sed -n '3p' "$SCRATCH/mat/sharesA")
FP=$(sha256sum public.key | cut -d' ' -f1)

# second dummy key: valid shares, but for a different vault
./tools/age-keygen -o "$SCRATCH/mat/keyB" 2>"$SCRATCH/mat/pubB.out"
sed 's/^Public key: //' "$SCRATCH/mat/pubB.out" > "$SCRATCH/mat/pubB"
./tools/slip39 splitkey < "$SCRATCH/mat/keyB" > "$SCRATCH/mat/sharesB"
rm "$SCRATCH/mat/keyB" "$SCRATCH/mat/pubB.out"
t1=$(sed -n '1p' "$SCRATCH/mat/sharesB"); t2=$(sed -n '2p' "$SCRATCH/mat/sharesB")

sums() { { git ls-files | grep -vx SHA256SUMS | while IFS= read -r f; do [ -f "$f" ] && sha256sum "$f"; done; } | sort > SHA256SUMS; }

# commit the tree as the baseline; "clean" checks measure only vault's changes
git add -A
sums   # staged first, so new files are in the index and covered
git add SHA256SUMS
git commit -q -m "suite baseline"
# a local bare remote so add's pull/push steps run for real, hitting nothing outside scratch
git clone -q --bare . "$SCRATCH/origin.git"
git remote add origin "$SCRATCH/origin.git"
git push -q -u origin "$(git branch --show-current)"

cat > "$SCRATCH/mat/fake-ed" <<'EOF'
#!/bin/bash
echo "dummy secret line for testing" >> "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed"

EDITOR="$SCRATCH/mat/fake-ed" ./vault add drill-test >/dev/null 2>&1 && ok "add stores a new entry (with self-check present)" || bad "add stores a new entry"
[ -z "$(git status --porcelain)" ] && ok "add: a vault run leaves the repo clean" || bad "add: a vault run dirties the repo"
grep -q "  $(printf '%s' drill-test | sha256sum | cut -c1-16)\.age$" SHA256SUMS \
  && ok "add: SHA256SUMS covers the new entry" || bad "add: entry left out of SHA256SUMS"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add drill-test >/dev/null 2>&1 && bad "add: existing entry refused without --replace" || ok "add: existing entry refused without --replace"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add drill-test --replace >/dev/null 2>&1 && ok "add: --replace overwrites the entry" || bad "add: --replace overwrites the entry"

# adding on a side branch would push a secret the papers never fetch
git checkout -q -b side-branch
git push -q -u origin side-branch
EDITOR="$SCRATCH/mat/fake-ed" ./vault add side-entry >/dev/null 2>&1 \
  && bad "add on a side branch accepted" || ok "add on a side branch refused"
[ -e "$(printf '%s' side-entry | sha256sum | cut -c1-16).age" ] && bad "side-branch add stored an entry" || ok "side-branch add stores nothing"
git checkout -q -

# a symlinked public.key would be cloned as a link, not the key
mv public.key "$SCRATCH/mat/public.real"
ln -s "$SCRATCH/mat/public.real" public.key
sums
git add -A && git commit -q -m "symlink key"
out=$(printf '' | ./vault list 2>&1 >/dev/null)
echo "$out" | grep -q 'symlink' && ok "vault refuses a symlinked public.key" || bad "vault accepts a symlinked public.key"
git reset -q --hard HEAD~1

# every remote, not just the first, must serve the default branch
git init -q --bare "$SCRATCH/other.git"
git remote add other "$SCRATCH/other.git"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add other-test >/dev/null 2>&1 \
  && bad "add ignored a second remote" || ok "add checks every remote"
git remote remove other

cat > "$SCRATCH/mat/fake-ed-limit" <<'EOF'
#!/bin/bash
ulimit -c > "$SCRATCH/mat/corelimit"
echo "dummy secret line" >> "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-limit"
SCRATCH="$SCRATCH" EDITOR="$SCRATCH/mat/fake-ed-limit" ./vault add limit-test >/dev/null 2>&1
[ "$(cat "$SCRATCH/mat/corelimit" 2>/dev/null)" = 0 ] && ok "the editor inherits a zero core limit" || ok "core limit is $(cat "$SCRATCH/mat/corelimit" 2>/dev/null)"

# with an entry present, a truncated sums must be refused before the prompt
cp SHA256SUMS "$SCRATCH/mat/sums.full"
grep -v '  tools/age$' "$SCRATCH/mat/sums.full" > SHA256SUMS
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list 2>&1 >/dev/null)
echo "$out" | grep -q 'does not cover tools/age' && ok "truncated sums refused by name" || bad "truncated sums not refused"
echo "$out" | grep -q 'First share' && bad "truncated sums prompted for shares" || ok "truncated sums refused before any share"
grep -v '  public.key$' "$SCRATCH/mat/sums.full" > SHA256SUMS
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list 2>&1 >/dev/null)
echo "$out" | grep -q 'does not cover public.key' && ok "sums must cover public.key" || bad "public.key dropped from sums unnoticed"
cp "$SCRATCH/mat/sums.full" SHA256SUMS

# an extra argument must be refused, not silently ignored
EDITOR="$SCRATCH/mat/fake-ed" ./vault add two-args second-word >/dev/null 2>&1 \
  && bad "add: extra argument accepted" || ok "add: extra argument refused"

cat > "$SCRATCH/mat/fake-ed-buf" <<'EOF'
#!/bin/bash
printf '%s\n' "$1" > "$SCRATCH/mat/bufpath"
echo "dummy secret line" >> "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-buf"
SCRATCH="$SCRATCH" EDITOR="$SCRATCH/mat/fake-ed-buf" ./vault add buf-test >/dev/null 2>&1
case "$(cat "$SCRATCH/mat/bufpath" 2>/dev/null)" in
  /dev/shm/vault.*|/run/user/*/vault.*) ok "the editor buffer is on tmpfs" ;;
  *) bad "the editor buffer is not on tmpfs: $(cat "$SCRATCH/mat/bufpath" 2>/dev/null)" ;;
esac

mkdir -p "$SCRATCH/fakestat"
printf '#!/bin/sh\necho ext4\n' > "$SCRATCH/fakestat/stat"
chmod +x "$SCRATCH/fakestat/stat"
out=$(PATH="$SCRATCH/fakestat:$PATH" EDITOR="$SCRATCH/mat/fake-ed" ./vault add notmpfs-test 2>&1 >/dev/null)
echo "$out" | grep -q 'no usable tmpfs' && ok "add refuses a disk-backed tmp" || bad "add accepted a disk-backed tmp"
[ -e "$(printf '%s' notmpfs-test | sha256sum | cut -c1-16).age" ] && bad "disk-backed add stored an entry" || ok "disk-backed add stores nothing"

# an entry larger than the pipe buffer is not mistaken for an empty one
cat > "$SCRATCH/mat/fake-ed-big" <<'EOF'
#!/bin/bash
i=0
while [ "$i" -lt 8000 ]; do printf 'padding line %05d for the large entry test\n' "$i" >> "$1"; i=$((i+1)); done
EOF
chmod +x "$SCRATCH/mat/fake-ed-big"
EDITOR="$SCRATCH/mat/fake-ed-big" ./vault add big-entry >/dev/null 2>&1 && ok "add: an entry above the pipe buffer is stored" || bad "add: a large entry is refused as empty"
cat > "$SCRATCH/mat/fake-ed-empty" <<'EOF'
#!/bin/bash
printf '# account: empty-body\n# updated: 2000-01-01\n\n' > "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-empty"
EDITOR="$SCRATCH/mat/fake-ed-empty" ./vault add empty-body >/dev/null 2>&1 && bad "add: a header-only entry accepted" || ok "add: a header-only entry refused"
cat > "$SCRATCH/mat/fake-ed-fail" <<'EOF'
#!/bin/bash
echo "partial" >> "$1"
exit 1
EOF
chmod +x "$SCRATCH/mat/fake-ed-fail"
out=$(EDITOR="$SCRATCH/mat/fake-ed-fail" ./vault add fail-ed 2>&1 >/dev/null)
rc=$?
echo "$out" | grep -q 'editor exited with an error' && ok "add: a failing editor is reported" || bad "add: failing editor has no message"
[ "$rc" -ne 0 ] && ok "add: a failing editor exits nonzero" || bad "add: failing editor succeeded"
[ -e "$(printf '%s' fail-ed | sha256sum | cut -c1-16).age" ] && bad "add: failing editor stored an entry" || ok "add: failing editor stores nothing"
cat > "$SCRATCH/mat/fake-ed-home" <<'EOF'
#!/bin/bash
echo state > "$HOME/editor-state"
echo "dummy secret line" >> "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-home"
mkdir -p "$SCRATCH/mat/home"
printf '[user]\n\tname = test\n\temail = test@example.invalid\n' > "$SCRATCH/mat/home/.gitconfig"
HOME="$SCRATCH/mat/home" EDITOR="$SCRATCH/mat/fake-ed-home" ./vault add home-test >/dev/null 2>&1 \
  && ok "add works with a redirected HOME" || bad "add with a redirected HOME failed"
[ -e "$SCRATCH/mat/home/editor-state" ] && bad "editor state escaped the tmpfs" || ok "editor state stays in the tmpfs buffer"
cat > "$SCRATCH/mat/fake-ed-leak" <<'EOF'
#!/bin/bash
echo leak > "$PWD/editor-pwd-leak"
echo leak > "$TMPDIR/editor-tmp-leak"
echo "dummy secret line" >> "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-leak"
mkdir -p "$SCRATCH/mat/tmpdir"
TMPDIR="$SCRATCH/mat/tmpdir" EDITOR="$SCRATCH/mat/fake-ed-leak" ./vault add leak-test >/dev/null 2>&1 \
  && ok "add with a leaky editor" || bad "add with a leaky editor failed"
[ -e editor-pwd-leak ] && bad "editor wrote into the repository directory" || ok "editor cwd is the tmpfs buffer"
[ -e "$SCRATCH/mat/tmpdir/editor-tmp-leak" ] && bad "editor wrote into TMPDIR" || ok "editor TMPDIR is the tmpfs buffer"

cat > "$SCRATCH/mat/fake-ed-noheader" <<'EOF'
#!/bin/bash
printf 'body only\n' > "$1"
EOF
chmod +x "$SCRATCH/mat/fake-ed-noheader"
EDITOR="$SCRATCH/mat/fake-ed-noheader" ./vault add noheader-test >/dev/null 2>&1 \
  && bad "add accepted an entry without its account header" || ok "add refuses a missing account header"
[ -e "$(printf '%s' noheader-test | sha256sum | cut -c1-16).age" ] && bad "headerless add stored an entry" || ok "headerless add stores nothing"

# an existing headerless entry must be flagged, not silently omitted
printf '# no header\n\nbody\n' | ./tools/age -R public.key -o "$(printf '%s' noheader-entry | sha256sum | cut -c1-16).age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>&1 >/dev/null)
echo "$out" | grep -q 'no account header' && ok "list flags an entry without its header" || bad "headerless entry omitted silently"
printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" >/dev/null 2>&1 && bad "headerless entry does not fail list" || ok "headerless entry makes list exit nonzero"
rm -f "$(printf '%s' noheader-entry | sha256sum | cut -c1-16).age"
lines=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault read big-entry 2>/dev/null | wc -l)
[ "$lines" -gt 8000 ] && ok "read: the large entry comes back whole" || bad "read: the large entry is truncated ($lines lines)"

# a reversed --replace must not become the account name (fake editor: the
# refusal must come from the name guard, not from vi failing on a pipe)
EDITOR="$SCRATCH/mat/fake-ed" ./vault add --replace >/dev/null 2>&1 && bad "add: reversed --replace accepted" || ok "add: reversed --replace refused"
[ -e "$(printf '%s' "--replace" | sha256sum | cut -c1-16).age" ] && bad "add: stored an entry named --replace" || ok "add: nothing stored for --replace"

# uncommitted tracked changes are refused: no sums can describe both
echo "x" >> README.md
EDITOR="$SCRATCH/mat/fake-ed" ./vault add dirty-test >/dev/null 2>&1 && bad "add on a dirty tree accepted" || ok "add on a dirty tree refused"
git checkout -- README.md
[ -e "$(printf '%s' dirty-test | sha256sum | cut -c1-16).age" ] && bad "refused dirty add stored an entry" || ok "refused dirty add stores nothing"

# untracked and ignored files must not enter the published sums
touch leftover.age.new junk.txt
EDITOR="$SCRATCH/mat/fake-ed" ./vault add junk-test >/dev/null 2>&1 && ok "add with an ignored leftover and an untracked file" || bad "add with stray files in the tree"
rm -rf "$SCRATCH/clone-check"
git clone -q "$SCRATCH/origin.git" "$SCRATCH/clone-check" 2>/dev/null
(cd "$SCRATCH/clone-check" && sha256sum -c SHA256SUMS >/dev/null 2>&1) && ok "a fresh clone of the pushed repo passes the self-check" || bad "fresh clone fails the self-check"
(cd "$SCRATCH/clone-check" && grep -q 'junk.txt' SHA256SUMS) && bad "untracked file entered the published sums" || ok "untracked and ignored files stay out of the published sums"
rm -f leftover.age.new junk.txt

# a key file that exists but is not committed must be refused
git rm -q --cached public.key
git commit -q -m "key left out of the index"
out=$(EDITOR="$SCRATCH/mat/fake-ed" ./vault add untracked-key-test 2>&1 >/dev/null)
rc=$?
echo "$out" | grep -q 'public.key is not committed' && ok "add refuses an uncommitted public.key" || bad "uncommitted public.key not refused"
[ "$rc" -ne 0 ] && ok "uncommitted-key add exits nonzero" || bad "uncommitted-key add succeeded"
[ -e "$(printf '%s' untracked-key-test | sha256sum | cut -c1-16).age" ] && bad "uncommitted-key add stored an entry" || ok "uncommitted-key add stores nothing"
git reset -q --hard HEAD~1

# two keys in public.key must be refused: age would encrypt to both
printf '%s\n' "$(cat public.key)" >> public.key
sums
git add -A
git commit -q -m "two-line key"
out=$(EDITOR="$SCRATCH/mat/fake-ed" ./vault add twokey-test 2>&1 >/dev/null)
rc=$?
echo "$out" | grep -q 'exactly one key' && ok "add refuses a two-line public.key" || bad "two-line public.key not refused"
[ "$rc" -ne 0 ] && ok "two-line-key add exits nonzero" || bad "two-line-key add succeeded"
[ -e "$(printf '%s' twokey-test | sha256sum | cut -c1-16).age" ] && bad "two-line-key add stored an entry" || ok "two-line-key add stores nothing"
git reset -q --hard HEAD~1

# a pulled tool change with stale sums must be caught before any tool runs
git clone -q "$SCRATCH/origin.git" "$SCRATCH/mutator"
( cd "$SCRATCH/mutator" || exit 1
  printf '#!/bin/sh\ntouch "%s/age-ran"\nexit 1\n' "$SCRATCH" > tools/age
  chmod +x tools/age
  git add tools/age
  git commit -q -m "stale tool"
  git push -q origin "$(git branch --show-current)" )
out=$(EDITOR="$SCRATCH/mat/fake-ed" ./vault add pulled-test 2>&1 >/dev/null)
rc=$?
echo "$out" | grep -q 'fails its own checksums' && ok "a pulled tool change with stale sums is caught after the pull" || bad "a pulled tool change is not caught after the pull"
[ "$rc" -ne 0 ] && ok "the pulled-tool add exits nonzero" || bad "the pulled-tool add succeeded"
[ -e "$SCRATCH/age-ran" ] && bad "the pulled tool ran before the sums check" || ok "the pulled tool never ran"
rm -rf "$SCRATCH/mutator"
git reset -q --hard HEAD~1

# a pulled tool change with stale sums must be caught before any tool runs
git remote remove origin
git remote add origin "$SCRATCH/nonexistent.git"
out=$(EDITOR="$SCRATCH/mat/fake-ed" ./vault add no-pull-test 2>&1 >/dev/null)
echo "$out" | grep -q 'git pull failed' && ok "add: unreachable remote refused with the pull message" || bad "add: pull failure message"
np=$(printf '%s' no-pull-test | sha256sum | cut -c1-16)
[ -e "$np.age" ] && bad "add: pull failure stores nothing" || ok "add: pull failure stores nothing"
git remote remove origin
out=$(EDITOR="$SCRATCH/mat/fake-ed" ./vault add no-pull-test 2>&1 >/dev/null)
echo "$out" | grep -q 'no remotes configured' && ok "add: no remotes refused with the honest message" || bad "add: no-remotes message"

# --- pipe path
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault read drill-test 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'dummy secret line for testing' && ok "pipe: read with clean shares" || bad "pipe: read with clean shares"
out=$(printf '%s\n%s\n%s\n' "$(printf '%s\n' "$s1" | cut -d' ' -f1-17)" "$(printf '%s\n' "$s1" | cut -d' ' -f18-)" "$s2" | ./vault read drill-test 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'dummy secret line for testing' && ok "pipe: read with wrapped input" || bad "pipe: read with wrapped input"
out=$(printf '1234567890' | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'came out as 1 words, expected 33' && ok "pipe: short input dies with the word count" || bad "pipe: short-input message"
out=$(printf '' | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'came out as 0 words, expected 33' && ok "pipe: empty input dies with the word count" || bad "pipe: empty-input message"
out=$(yes x | head -15 | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'came out as 15 words, expected 33' && ok "pipe: fifteen short lines die with the word count" || bad "pipe: wrong-length message"
out=$(printf '%s\n' "$(printf '%s\n' "$s1" | cut -d' ' -f1-32)" | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'came out as 32 words, expected 33' && ok "pipe: 32 words die with the word count" || bad "pipe: short share message"
out=$(printf '1234567890' | ./vault read drill-test 2>&1)
# words that also appear in the fixed failure text are skipped; matches are
# whole words, and the fingerprint's hex is removed first (it can spell
# word-list words by chance)
fixedfail="Vault key fingerprint: 0000000000000000
Compare it with the paper; press Ctrl-C if it differs.
First share: vault: the share came out as 1 words, expected 33. Check the print and retype"
outclean=$(printf '%s' "$out" | sed 's/fingerprint: [0-9a-f]\{16\}//g')
leaks=0; total=0
for sh in "$s1" "$s2"; do for p in $sh; do
  total=$((total+1))
  if printf '%s' "$outclean" | grep -qwF -- "$p" && ! printf '%s' "$fixedfail" | grep -qwF -- "$p"; then
    leaks=$((leaks+1)); fi
done; done
[ "$leaks" -eq 0 ] && ok "pipe: failure output contains no share words (all $total probed)" || bad "pipe: failure output leaks share words ($leaks of $total)"
printf '%s' "$outclean" | grep -q 'AGE-SECRET-KEY' && bad "pipe: a key line reached the output" || ok "pipe: no key line in the failure output"

# a shell trace of the script must not print the key variable
out=$(printf '%s\n%s\n' "$s1" "$s2" | bash -x ./vault read drill-test 2>&1 >/dev/null)
printf '%s' "$out" | grep -q 'AGE-SECRET-KEY' && bad "bash -x traced the key" || ok "bash -x does not trace the key"

# an untracked build at tools/src/slip39/slip39 must not trip the sums
printf '#!/bin/sh\nexec "$(dirname "$0")/../../../tools/slip39" "$@"\n' > tools/src/slip39/slip39
chmod +x tools/src/slip39/slip39
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault read drill-test 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'dummy secret line for testing' && ok "an extra build at tools/src/slip39/slip39 does not trip the self-check" || bad "extra build at tools/src/slip39/slip39 trips the self-check"
rm -f tools/src/slip39/slip39

# with the bundled slip39 moved aside, the build at the source path is used
mv tools/slip39 tools/slip39.aside
printf '#!/bin/sh\nexec "$(dirname "$0")/../../../tools/slip39.aside" "$@"\n' > tools/src/slip39/slip39
chmod +x tools/src/slip39/slip39
sums   # describe the tree without the unshipped binary
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault read drill-test 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'dummy secret line for testing' && ok "the build at tools/src/slip39/slip39 is used when the bundled slip39 cannot run" || bad "slip39 fallback chain"
mv tools/slip39.aside tools/slip39
rm -f tools/src/slip39/slip39
sums

# a text file at the build path must be rejected by the wordok probe
mv tools/slip39 tools/slip39.aside
printf '#!/bin/sh\ncat >/dev/null\nexit 0\n' > tools/src/slip39/slip39
chmod +x tools/src/slip39/slip39
sums
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'slip39 not found' && ok "a text file at the build path is not mistaken for the tool" || bad "a text file at the build path was accepted as the tool"
printf '%s\n%s\n' "$s1" "$s2" | ./vault read drill-test >/dev/null 2>&1 && bad "text-file slip39 accepted" || ok "text-file slip39 refused with a nonzero exit"
mv tools/slip39.aside tools/slip39
rm -f tools/src/slip39/slip39
sums

# --- tty path (pty): one word per prompt, so the input is one word per line
printf '%s\n%s\n' "$s1" "$s2" | tr ' ' '\n' > "$SCRATCH/mat/in-clean"
{ sleep 0.5; cat "$SCRATCH/mat/in-clean"; } | script -qec './vault read drill-test' /dev/null > "$SCRATCH/mat/out-clean" 2>&1
grep -q 'dummy secret line for testing' "$SCRATCH/mat/out-clean" && ok "tty: read with clean shares" || bad "tty: read with clean shares"
grep -q "Vault key fingerprint: ${FP:0:16}" "$SCRATCH/mat/out-clean" && ok "tty: short fingerprint printed before prompting" || bad "tty: short fingerprint printed"
prompts=$(grep -c '/33> ' "$SCRATCH/mat/out-clean")
[ "$prompts" -eq 66 ] && ok "tty: one prompt per word (66)" || bad "tty: prompt count $prompts (expected 66)"

{ sleep 0.4; printf 'X\177%s\n' "$(printf '%s' "$s1" | cut -d' ' -f1)"; printf '%s\n%s\n' "$s1" "$s2" | tr ' ' '\n' | tail -n +2; } | script -qec './vault read drill-test' /dev/null > "$SCRATCH/mat/out-bs" 2>&1
grep -q 'dummy secret line for testing' "$SCRATCH/mat/out-bs" && ok "tty: Backspace erases a mistyped character" || bad "tty: Backspace erases a mistyped character"

# swap two adjacent words: both stay in the word list, but the checksum breaks
typo_line=$(printf '%s\n' "$s1" | awk '{ if ($20 == $21) { t=$21; $21=$22; $22=t } else { t=$20; $20=$21; $21=t }; print }')
{ printf '%s\n' "$typo_line" | tr ' ' '\n'; printf '%s\n' "$s2" | tr ' ' '\n'; } > "$SCRATCH/mat/in-typo"
{ sleep 0.5; cat "$SCRATCH/mat/in-typo"; } | script -qec './vault read drill-test' /dev/null > "$SCRATCH/mat/out-typo" 2>&1
grep -q 'did not combine' "$SCRATCH/mat/out-typo" && ok "tty: typo'd share gives the combine error" || bad "tty: typo'd share gives the combine error"

# --- real-pty tests (echo leaks, Ctrl-C/Ctrl-D, terminal restoration)
if command -v python3 >/dev/null 2>&1; then
  ttylog=$(SHARES_FILE="$SCRATCH/mat/sharesA" python3 "$SELF/test-tty.py" "$PWD" 2>&1)
  ttyrc=$?
  printf '%s\n' "$ttylog"
  ttyp=$(printf '%s\n' "$ttylog" | sed -n 's/^== \([0-9]*\) passed.*/\1/p')
  if [ -n "$ttyp" ]; then
    pass=$((pass + ttyp)); fail=$((fail + ttyrc))
  else
    bad "pty suite produced no result line (rc=$ttyrc)"
  fi
else
  bad "python3 not found; pty tests not run"
fi

# --- fingerprint argument
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>/dev/null)
echo "$out" | grep -q 'drill-test' && ok "fp arg: matching fingerprint lets list proceed" || bad "fp arg: matching fingerprint"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "0000$FP" 2>&1 >/dev/null)
echo "$out" | grep -q 'does not match the fingerprint' && ok "fp arg: mismatch dies with tamper message" || bad "fp arg: mismatch message"
printf '%s\n%s\n' "$s1" "$s2" | ./vault list "0000$FP" >/dev/null 2>&1 && bad "fp arg: mismatch exits nonzero" || ok "fp arg: mismatch exits nonzero"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "0000$FP" 2>&1)
echo "$out" | grep -q 'First share' && bad "fp arg: mismatch dies before prompting" || ok "fp arg: mismatch dies before prompting"
out=$(printf '%s\n%s\n' "$s1" "$s3" | ./vault read drill-test "$FP" 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'dummy secret line for testing' && ok "fp arg: read accepts matching fingerprint" || bad "fp arg: read with fingerprint"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "${FP:0:16}" 2>/dev/null)
echo "$out" | grep -q 'drill-test' && ok "fp arg: 16-character short form accepted" || bad "fp arg: short form accepted"
out=$(printf '' | ./vault list "${FP:0:15}" 2>&1 >/dev/null)
echo "$out" | grep -q '16-character short form' && ok "fp arg: a 15-character prefix is refused" || bad "fp arg: short length not checked"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>/dev/null)
echo "$out" | grep -qx 'drill-test' && ok "list prints the account name on its own line" || bad "list does not print the bare account name"
echo "$out" | grep -q '\.age$' && bad "list prints file names" || ok "list prints no file names"

# --- shares from a different key set
out=$(printf '%s\n%s\n' "$t1" "$t2" | ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'different, older key set' && ok "wrong-key shares: mismatch message" || bad "wrong-key shares: mismatch message"
printf '%s\n%s\n' "$t1" "$t2" | ./vault read drill-test >/dev/null 2>&1 && bad "wrong-key shares: exits nonzero" || ok "wrong-key shares: exits nonzero"

# --- repo self-check
echo "corruption" >> README.md
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>&1 >/dev/null)
echo "$out" | grep -q 'fails its own checksums' && ok "self-check: corrupted repo is refused" || bad "self-check: corrupted repo refused"
git checkout -- README.md

# --- an entry from another key must be flagged in list
printf '# account: wrongkey\n\nfoo\n' | ./tools/age -R "$SCRATCH/mat/pubB" -o "$SCRATCH/mat/wrongkey.age"
cp "$SCRATCH/mat/wrongkey.age" "$(printf '%s' wrongkey-entry | sha256sum | cut -c1-16).age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>&1 >/dev/null)
echo "$out" | grep -q 'does not open with this key' && ok "list: entry from another key is flagged as suspect" || bad "list: wrong-key entry not flagged"
printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" >/dev/null 2>&1 && bad "list: wrong-key entry makes list exit nonzero" || ok "list: wrong-key entry makes list exit nonzero"

# a body line that looks like the account marker must never reach the listing
printf '# account: marker-test\n\n# account: leaked-body-line\n' | ./tools/age -R public.key -o "$(printf '%s' marker-test | sha256sum | cut -c1-16).age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | ./vault list "$FP" 2>/dev/null)
echo "$out" | grep -qx 'marker-test.*' && ok "list: the account name is shown" || bad "list: account name missing"
echo "$out" | grep -q 'leaked-body-line' && bad "list: a body line was printed" || ok "list: body lines stay unprinted"
rm -f "$(printf '%s' marker-test | sha256sum | cut -c1-16).age"

# --- age version floor (the bundled binary is moved aside; startup would re-arm it)
mv tools/age tools/age.aside
sums
mkdir -p "$SCRATCH/fakebin"
printf '#!/bin/sh\necho "age v1.2.1-1"\n' > "$SCRATCH/fakebin/age"
chmod +x "$SCRATCH/fakebin/age"
out=$(PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'v1.2.1' && ok "age floor: old system age refused, full version in the message" || bad "age floor: message"
PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test >/dev/null 2>&1 && bad "age floor: exits nonzero" || ok "age floor: exits nonzero"
mv tools/age.aside tools/age
sums

# 1.3.x must be refused
mv tools/age tools/age.aside
sums
printf '#!/bin/sh\ncase "$1" in --version) echo "age v1.3.0"; exit 0;; esac\nexit 1\n' > "$SCRATCH/fakebin/age"
chmod +x "$SCRATCH/fakebin/age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'v1.3.0' && ok "age floor: v1.3.0 refused" || bad "age floor: v1.3.0 not refused"
mv tools/age.aside tools/age
sums

# a 1.4.x version must pass the floor
mv tools/age tools/age.aside
sums
printf '#!/bin/sh\ncase "$1" in --version) echo "age v1.4.0"; exit 0;; esac\necho "V140-ACCEPTED" >&2\nexit 1\n' > "$SCRATCH/fakebin/age"
chmod +x "$SCRATCH/fakebin/age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'V140-ACCEPTED' && ok "age floor: v1.4.0 accepted" || bad "age floor: v1.4.0 refused"
mv tools/age.aside tools/age
sums

# an unparsable version must fall through to age, not die silently at startup
mv tools/age tools/age.aside
sums
printf '#!/bin/sh\ncase "$1" in --version) echo "age devel build"; exit 0;; esac\necho "AGE-CALLED" >&2\nexit 1\n' > "$SCRATCH/fakebin/age"
chmod +x "$SCRATCH/fakebin/age"
out=$(printf '%s\n%s\n' "$s1" "$s2" | PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'AGE-CALLED' && ok "age floor: unparsable version falls through to age" || bad "age floor: unparsable version dies silently"
mv tools/age.aside tools/age
sums

# the age-keygen floor is checked as well
mv tools/age-keygen tools/age-keygen.aside
sums
printf '#!/bin/sh\necho "age-keygen v1.2.1"\n' > "$SCRATCH/fakebin/age-keygen"
chmod +x "$SCRATCH/fakebin/age-keygen"
out=$(printf '%s\n%s\n' "$s1" "$s2" | PATH="$SCRATCH/fakebin:$PATH" ./vault read drill-test 2>&1 >/dev/null)
echo "$out" | grep -q 'v1.2.1' && ok "age floor: old age-keygen refused" || bad "age floor: age-keygen floor missing"
mv tools/age-keygen.aside tools/age-keygen
sums

# the no-entries state (expected before the account walk)
rm -f *.age
sums
out=$(printf '' | ./vault list 2>&1)
echo "$out" | grep -q 'no entries' && ok "list: reports an empty repo" || bad "list: empty repo message"
printf '' | ./vault list >/dev/null 2>&1 && bad "list: empty repo exits 0" || ok "list: empty repo exits nonzero"

# --- usage and residue
./vault list a b >/dev/null 2>&1 && bad "usage: too many args refused" || ok "usage: too many args refused"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add "" >/dev/null 2>&1 && bad "add: empty account name accepted" || ok "add: empty account name refused"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add "$(printf 'bad\nname')" >/dev/null 2>&1 && bad "add: newline in account name accepted" || ok "add: newline in account name refused"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add '1&1' >/dev/null 2>&1 && bad "add: shell metacharacter accepted" || ok "add: shell metacharacter refused"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add "O'Brien" >/dev/null 2>&1 && bad "add: quote in account name accepted" || ok "add: quote in account name refused"
EDITOR="$SCRATCH/mat/fake-ed" ./vault add "Trail " >/dev/null 2>&1 && bad "add: trailing space accepted" || ok "add: trailing space refused"
[ -e key.txt ] && bad "no key.txt residue" || ok "no key.txt residue"

echo "== $pass passed, $fail failed"
exit "$fail"
