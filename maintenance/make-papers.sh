#!/bin/bash
# Builds the recovery papers as one printable HTML file: a wallet card and
# three full pages. Linux only; see maintenance/README.md.
set -eu
set +x   # a shell trace would print the shares
umask 077   # papers.html is readable only by you; write any PDF inside this 700 directory too
ulimit -c 0  # this process holds all four shares; no core dumps
if [ -r /proc/swaps ] && awk 'NR>1 && $3+0>0 {f=1} END{exit f?0:1}' /proc/swaps 2>/dev/null; then
  echo "warning: swap is enabled; share material could reach the disk. swapoff -a if you can" >&2
fi
SETUP="${VAULT_SETUP:-/dev/shm/vault-setup}"
case "$SETUP" in /*) ;; *) SETUP="$PWD/$SETUP" ;; esac   # keep it valid after the cd below
[ -d "$SETUP" ] || { echo "FAIL: the working directory $SETUP does not exist" >&2; exit 1; }
[ "$(stat -f -c %T "$SETUP" 2>/dev/null)" = tmpfs ] \
  || { echo "FAIL: $SETUP is not tmpfs; refusing to write share material to disk" >&2; exit 1; }
[ "$(stat -c %a "$SETUP")" = 700 ] \
  || { echo "FAIL: $SETUP must be mode 700 (chmod 700 \"$SETUP\")" >&2; exit 1; }
rm -f "$SETUP/papers.html" "$SETUP/papers.html.new" "$SETUP/papers.pdf" "$SETUP/papers.ps"   # no older set survives a refusal
[ -f "$SETUP/shares.txt" ] || { echo "FAIL: $SETUP/shares.txt is missing" >&2; exit 1; }
[ "$(stat -c %a "$SETUP/shares.txt")" = 600 ] \
  || { echo "FAIL: $SETUP/shares.txt must be mode 600 (chmod 600 \"$SETUP/shares.txt\")" >&2; exit 1; }
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PUBKEY="${VAULT_PUBKEY:-$REPO/public.key}"
case "$PUBKEY" in /*) ;; *) PUBKEY="$PWD/$PUBKEY" ;; esac   # keep it valid after the cd below
[ -f "$PUBKEY" ] || { echo "FAIL: $PUBKEY is missing" >&2; exit 1; }
[ ! -L "$PUBKEY" ] || { echo "FAIL: $PUBKEY is a symlink; a clone would get the link, not the key" >&2; exit 1; }
if [ -z "${VAULT_PUBKEY:-}" ]; then
  git -C "$REPO" ls-files --error-unmatch public.key >/dev/null 2>&1 \
    || { echo "FAIL: public.key is not committed. Copy it in, commit, push, then print" >&2; exit 1; }
  git -C "$REPO" diff --quiet HEAD -- public.key \
    || { echo "FAIL: public.key has uncommitted changes" >&2; exit 1; }
  git -C "$REPO" diff --quiet HEAD \
    || { echo "FAIL: the repo has uncommitted changes; commit or discard them before printing" >&2; exit 1; }
  # the papers are useless unless the mirrors already serve this key
  [ -n "$(git -C "$REPO" remote)" ] \
    || { echo "FAIL: no git remote; push public.key before printing" >&2; exit 1; }
  branch=$(git -C "$REPO" symbolic-ref --short HEAD) \
    || { echo "FAIL: cannot read the current branch" >&2; exit 1; }
  for r in $(git -C "$REPO" remote); do
    urls=$( { git -C "$REPO" remote get-url --all "$r"; git -C "$REPO" remote get-url --push --all "$r"; } | sort -u )
    for u in $urls; do
      def=$(git -C "$REPO" ls-remote --symref "$u" HEAD 2>/dev/null | awk '/^ref:/{print $2}')
      [ "$def" = "refs/heads/$branch" ] \
        || { echo "FAIL: $u does not serve $branch as its default branch; the papers link to the default" >&2; exit 1; }
      ref=$(git -C "$REPO" ls-remote "$u" "refs/heads/$branch" 2>/dev/null | cut -f1)
      [ "$ref" = "$(git -C "$REPO" rev-parse HEAD)" ] \
        || { echo "FAIL: $u does not serve this commit; push public.key before printing" >&2; exit 1; }
    done
  done
fi
PUB=$(cat "$PUBKEY")
[ "$(wc -l < "$PUBKEY")" = 1 ] && [ "$(wc -w < "$PUBKEY")" = 1 ] \
  || { echo "FAIL: $PUBKEY must be one age public key on one line ending in a newline" >&2; exit 1; }
case "$PUB" in age1*) ;; *) echo "FAIL: $PUBKEY is not an age public key" >&2; exit 1 ;; esac
case "$PUB" in *[[:space:]]*) echo "FAIL: $PUBKEY has whitespace in the key line" >&2; exit 1 ;; esac
if [ -n "${VAULT_PUBKEY:-}" ] && git -C "$REPO" ls-files --error-unmatch public.key >/dev/null 2>&1; then
  [ "$PUB" = "$(git -C "$REPO" show HEAD:public.key)" ] \
    || { echo "FAIL: VAULT_PUBKEY differs from the committed public.key" >&2; exit 1; }
fi
SLIP39="$REPO/tools/slip39"
KEYGEN="$REPO/tools/age-keygen"
[ -x "$SLIP39" ] || { echo "FAIL: $SLIP39 is missing or not executable" >&2; exit 1; }
[ -x "$KEYGEN" ] || { echo "FAIL: $KEYGEN is missing or not executable" >&2; exit 1; }
( cd "$REPO" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ) \
  || { echo "FAIL: the repo fails its own checksums. Commit or discard changes, or fetch a clean copy" >&2; exit 1; }
# a truncated sums file still passes sha256sum -c; the tools this run uses must be covered
for f in vault public.key tools/slip39 tools/age tools/age-keygen; do
  [ -f "$REPO/$f" ] || continue
  grep -q "^[0-9a-f]\{64\}  $f\$" "$REPO/SHA256SUMS" \
    || { echo "FAIL: SHA256SUMS does not cover $f; regenerate the sums or fetch a complete copy" >&2; exit 1; }
done
cd "$SETUP"
FP=$(sha256sum "$PUBKEY" | cut -d' ' -f1)
TODAY=$(date +%F)
OUT=papers.html
TMPOUT="$OUT.new"

# refuse to print papers whose shares do not match the public key
[ "$(wc -l < shares.txt)" = 4 ] || { echo "FAIL: shares.txt must hold 4 lines" >&2; exit 1; }
awk 'NF != 33 {bad=1} END{exit bad?1:0}' shares.txt || { echo "FAIL: every share line must hold exactly 33 words" >&2; exit 1; }
# canonical form only: these lines are printed exactly as they are, so stray
# spacing would waste the one print run this key gets
cmp -s <(awk '{ $1 = $1 } 1' shares.txt) shares.txt \
  || { echo "FAIL: share lines must be 33 words joined by single spaces" >&2; exit 1; }
grep -q $'\r' shares.txt && { echo "FAIL: shares.txt has CR line endings" >&2; exit 1; }
[ "$(sort -u shares.txt | wc -l)" = 4 ] || { echo "FAIL: duplicate share lines" >&2; exit 1; }
while IFS= read -r w; do
  printf '%s' "$w" | "$SLIP39" wordok || { echo "FAIL: shares.txt contains a word outside the SLIP-39 word list" >&2; exit 1; }
done < <(tr ' ' '\n' < shares.txt | grep -v '^$')
# scratch dir for the pair checks; the EXIT trap removes the rebuilt key
VERIFY=$(mktemp -d "$SETUP/verify.XXXXXXXX")
trap 'rm -rf "$VERIFY"; rm -f "$TMPOUT"' EXIT
check_pair() {
  local a="$1" b="$2"
  { sed -n "${a}p" shares.txt; sed -n "${b}p" shares.txt; } \
    | "$SLIP39" combinekey >"$VERIFY/key" 2>"$VERIFY/err" \
    || { echo "FAIL: shares $a+$b do not combine" >&2; exit 1; }
  [ "$("$KEYGEN" -y "$VERIFY/key" 2>/dev/null)" = "$PUB" ] \
    || { echo "FAIL: shares $a+$b rebuild a key that does not match public.key" >&2; exit 1; }
}
for a in 1 2 3; do
  for ((b = a + 1; b <= 4; b++)); do
    check_pair "$a" "$b"
  done
done
echo "verified: all six share pairs rebuild the key in $PUBKEY"

# numbered 3-per-line layout; the numbers are typing aids, not part of the share
shareblock() {
  local share=$1 cols=3 n=1
  while [ "$n" -le 33 ]; do
    local line="" i
    for ((i = 0; i < cols && n <= 33; i++, n++)); do
      line+=$(printf '%3d  %-10s' "$n" "$(printf '%s' "$share" | cut -d' ' -f"$n")")
    done
    printf '%s\n' "${line%% }"
  done
}

gen() {
  n=$1
  share=$(sed -n "${n}p" shares.txt)
  cat <<EOF
<section>
<h1>Secret vault: recovery paper $n of 4</h1>
<p class="dest">Generated $TODAY.</p>

<h2>What this is</h2>
<p>One of four papers that unlock a secret vault: account recovery
codes and similar secrets, kept as encrypted files in a public git
repository. Each paper holds one share of the decryption key: <b>33
words</b>. Any <b>two</b> papers rebuild the key; one alone reveals
nothing.</p>

<p class="warn">Do not photograph or scan this paper: a photo of the share is
the share. Never keep two papers in the same place.</p>

<h2>Share $n of 4 (2-of-4)</h2>
<p>33 words from the SLIP-0039 word list. The numbers are typing aids;
type the words only.</p>
<pre class="share">$(shareblock "$share")</pre>

<h2>Key fingerprint</h2>
<p>The vault script prints this fingerprint before asking for anything.
If it differs, stop and do not type the share words:</p>
<pre class="fpshort">${FP:0:16}</pre>
<p class="small">All four papers of a set carry the same date. The fingerprint
above identifies the key: papers from another set will not match it.</p>

<h2>How to recover an entry</h2>
<ol>
<li><b>Get the vault</b> (no login needed): download it, or use the
"Download ZIP" button on the same page and extract it; open a terminal
in the folder:
<pre>https://git.f3l.de/saluu/vault
https://github.com/ghost91-/vault</pre></li>
<li><b>The tools</b>: <tt>tools/</tt> has the needed binaries for x86-64
Linux (Windows: use WSL, the Windows Subsystem for Linux); the script
checks the repository's checksums itself. A ZIP download loses the
executable flag: after extracting, run
<tt>chmod +x tools/age tools/age-keygen tools/slip39</tt> once. The
tools' sources and build instructions are included. Other systems:
install <tt>age</tt> (1.4 or newer; older versions cannot open these
files) from https://age-encryption.org and build the <tt>slip39</tt>
tool from <tt>tools/src/slip39</tt> with a Go toolchain (one command;
see <tt>BUILD.md</tt> there); the script finds the built binary there.
Do not replace <tt>tools/slip39</tt>: the checksums cover it. On macOS:
<tt>brew install go age</tt>; note that macOS may page memory to disk and
cannot turn swap off, so use Linux if that matters.</li>
<li><b>List the accounts</b>: check the printed fingerprint against this
paper, then type the share words when asked: <b>First share</b> = the
33 words of one paper, <b>Second share</b> = the 33 words of another
one. One word per prompt, then Enter; a word that is not in the list
is asked for again:
<pre>bash vault list</pre>
The two shares are asked for again by every <tt>vault list</tt> and
<tt>vault read</tt>; nothing stays unlocked between them.</li>
<li><b>Open an entry</b>, replacing <tt>&lt;account name&gt;</tt> with
the exact spelling from the list, in quotes if it contains spaces:
<pre>bash vault read &lt;account name&gt;</pre>
A mistyped share is caught when the key is rebuilt: the script compares
the rebuilt key with <tt>public.key</tt>. If an entry will not open, it
is damaged or locked to another key: download the repository again, or
use the other mirror.</li>
<li><b>If the script will not run</b>: the manual commands are in
<tt>maintenance/README.md</tt>, section "Manual recovery". They need bash
or zsh and the same tools.</li>
</ol>
</section>
EOF
}

gencard() {
  share=$(sed -n '1p' shares.txt)
  cat <<EOF
<section>
<p class="cutnote">Wallet copy: cut out the card and keep it in the wallet.
Laminate it or put it in a card sleeve; bare paper will not survive a year there.</p>
<div class="card">
<h3>Secret vault: share 1 of 4 (2-of-4)</h3>
<pre class="share">$(shareblock "$share")</pre>
<p>33 words. Any two of the four rebuild the key. Key <b>${FP:0:16}</b>.</p>
<p class="small">Vault: git.f3l.de/saluu/vault or github.com/ghost91-/vault.
Do not photograph. Generated $TODAY.</p>
</div>
</section>
EOF
}

{
cat <<'EOF'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Secret vault: recovery papers</title>
<style>
@page { size: A4; margin: 0; }
body { font-family: "Atkinson Hyperlegible Next", "Liberation Sans", "DejaVu Sans", sans-serif; margin: 0; font-size: 9.5pt; color: #000; }
section { page-break-after: always; break-after: page; padding: 7mm; }
section:last-child { page-break-after: auto; break-after: auto; }
h1 { font-size: 14pt; margin: 0 0 2pt; }
h2 { font-size: 11pt; margin: 6pt 0 2pt; border-bottom: 0.5pt solid #000; }
.dest { color: #444; margin: 0 0 4pt; }
.warn { border: 1pt solid #000; padding: 3pt 5pt; }
pre { font-family: "Atkinson Hyperlegible Mono", "Liberation Mono", "DejaVu Sans Mono", monospace; font-size: 8.5pt; white-space: pre-wrap; word-break: break-all;
      background: #f2f2f2; padding: 3pt 5pt; margin: 2pt 0; }
pre.share { font-size: 12pt; font-weight: bold; background: #fff; border: 1pt solid #000; }
pre.fpshort { font-size: 12pt; font-weight: bold; background: #fff; border: 1pt solid #000; }
.small { font-size: 8pt; color: #333; }
tt { font-family: "Atkinson Hyperlegible Mono", "Liberation Mono", "DejaVu Sans Mono", monospace; }
ol li { margin-bottom: 2pt; }
.cutnote { font-size: 9pt; color: #444; margin: 0 0 5mm; }
.card { width: 85.6mm; min-height: 54mm; box-sizing: border-box; border: 0.8pt solid #000; padding: 2.5mm; font-size: 6.5pt; }
.card h3 { font-size: 7.5pt; margin: 0 0 1mm; }
.card p { margin: 1mm 0 0; }
.card .share { font-size: 7pt; border: none; background: #fff; padding: 0; margin: 1mm 0; line-height: 1.2; white-space: pre; }
.card .small { font-size: 6pt; color: #333; }
</style></head><body>
EOF
gencard
gen 2
gen 3
gen 4
echo '</body></html>'
} > "$TMPOUT"

mv "$TMPOUT" "$OUT"
echo "built $OUT ($(wc -c < "$OUT") bytes, $(grep -c '<section>' "$OUT") sections)"
echo "print it directly over the socket, never through CUPS: CUPS spools the job to disk"
echo "after the print is checked, delete the share files: rm -rf \"$SETUP\""
