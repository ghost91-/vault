#!/usr/bin/env python3
"""tty tests for the vault's word entry, run against a real pty.

Usage: test-tty.py <repo-dir>; shares come from $SHARES_FILE (dummy only).
Covers echo, validation and retyping, signals, drain and terminal restore.
"""
import os, pty, re, select, sys, termios, time

repo = sys.argv[1]
secret = b"dummy secret line for testing"
with open(os.environ["SHARES_FILE"]) as f:
    shares = [l.strip() for l in f if l.strip()]
s1, s2 = shares[0], shares[1]
w1 = s1.split()
w2 = s2.split()
passed = failed = 0

# Every fixed line the vault prints in the scenarios below. A share word
# that also appears in these lines is ordinary wording, not an echo of what
# was typed, so it is skipped. Matches are whole words, so "finger" inside
# "fingerprint" does not count. If the vault's wording changes, update this
# text, or a share containing an affected word will fail the test.
FIXED_TEXT = b"""First share: type the 33 words from the sheet, one word per prompt, then Enter.
Second share: type the 33 words from the sheet, one word per prompt, then Enter.
not a SLIP-39 word, retype it
Vault key fingerprint:
Compare it with the paper; press Ctrl-C if it differs.
input ended before the share was complete
the two shares did not combine. Check both sheets for typos; shares that do not belong together never combine
the shares rebuilt something that is not a valid age key. Check both sheets for typos
the rebuilt key does not match this vault's public key. These shares belong to a different, older key set
# account: drill-test
# updated:
"""
EXEMPT_BLOB = secret + b"\n" + FIXED_TEXT


def ok(m):
    global passed
    passed += 1
    print("PASS: " + m)


def bad(m):
    global failed
    failed += 1
    print("FAIL: " + m)


def spawn(args):
    pr, pw = os.pipe()
    pid, master = pty.fork()
    if pid == 0:
        os.close(pr)
        os.write(pw, os.ttyname(0).encode())
        os.close(pw)
        os.chdir(repo)
        os.execv("./vault", ["./vault"] + args)
    os.close(pw)
    slavename = os.read(pr, 256).decode()
    os.close(pr)
    return pid, master, slavename


def read_until(master, marker, timeout=15):
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            if marker in buf:
                return buf, True
    return buf, marker in buf


def finish(master, pid, timeout=15):
    """drain output until the child exits; return (remaining output, wait status)"""
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = None
            if chunk:
                buf += chunk
                continue
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            return buf, status
        time.sleep(0.05)
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    return buf, None


def exitcode(status):
    if status is None:
        return None
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return -os.WTERMSIG(status)


def tty_state(slavename):
    fd = os.open(slavename, os.O_RDWR | os.O_NOCTTY)
    try:
        lflag = termios.tcgetattr(fd)[3]
    finally:
        os.close(fd)
    return bool(lflag & termios.ICANON), bool(lflag & termios.ECHO)


def hits(word, blob):
    """does blob contain word as a whole word?"""
    return re.search(rb"(?<![a-z])" + re.escape(word.encode()) + rb"(?![a-z])", blob) is not None


def no_leak(out):
    """no share word and no key line may appear outside the fixed wording"""
    if b"AGE-SECRET-KEY" in out:
        return False
    out = re.sub(rb"fingerprint: [0-9a-f]{16}", b"", out)  # hex may spell word-list words by chance
    for probe in set(w1 + w2):
        if hits(probe, out) and not hits(probe, EXEMPT_BLOB):
            return False
    return True


def check_restored(state, label):
    if state is None:
        bad("terminal state unreadable after " + label)
        return
    icanon, echo = state
    if icanon and echo:
        ok("terminal restored after " + label)
    else:
        bad("terminal left broken after %s (icanon=%s echo=%s)" % (label, icanon, echo))


def run(args, feeder, label, timeout=20):
    """spawn vault, wait for the first share prompt, feed the pty, return
    (output, exit code, tty state captured while the pty still exists)."""
    pid, master, slave = spawn(args)
    pre, found = read_until(master, b"First share: ")
    if not found:
        bad(label + ": prompt never appeared")
        try:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        except OSError:
            pass
        os.close(master)
        return pre, None, None
    feeder(master)
    post, status = finish(master, pid, timeout)
    try:
        state = tty_state(slave)   # must happen before the master closes
    except OSError:
        state = None
    os.close(master)
    return pre + post, exitcode(status), state


def lines(words):
    return b"".join(w.encode() + b"\n" for w in words)


def feed(words):
    data = lines(words)
    return lambda m: os.write(m, data)


def dribble(words, delay=0.002):
    def f(m):
        for w in words:
            os.write(m, w.encode() + b"\n")
            time.sleep(delay)
    return f


full = w1 + w2

# 1. all 66 words in one write: read, validate, decrypt, no echo, restore
out, code, restored = run(["read", "drill-test"], feed(full), "one-write")
if secret in out and code == 0:
    ok("all words in one write read correctly")
else:
    bad("one-write input (exit %s)" % code)
if out.count(b"/33> ") == 66:
    ok("one prompt per word (66)")
else:
    bad("prompt count %d (expected 66)" % out.count(b"/33> "))
if no_leak(out):
    ok("no share word ever echoed")
else:
    bad("share word leaked to the screen")
check_restored(restored, "clean read")

# 2. typing word by word at human pace
out, code, restored = run(["read", "drill-test"], dribble(full), "dribble")
if secret in out and code == 0:
    ok("typing word by word reads correctly")
else:
    bad("word-by-word input (exit %s)" % code)
if no_leak(out):
    ok("no share word echoed while typing")
else:
    bad("share word leaked while typing")

# 3. a word outside the list is rejected at once and asked for again
retype_buf = b""
def feed_retype(master):
    global retype_buf
    os.write(master, b"zzzz\n")
    while b"not a SLIP-39 word" not in retype_buf:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            retype_buf += os.read(master, 4096)
    os.write(master, lines(full))

out, code, restored = run(["read", "drill-test"], feed_retype, "retype", timeout=30)
if secret in out and code == 0:
    ok("invalid word is rejected and the share still reads")
else:
    bad("invalid-word retype (exit %s)" % code)
prompts = out.count(b"/33> ") + retype_buf.count(b"/33> ")
if prompts == 67:
    ok("one extra prompt for the rejected word (67 total)")
else:
    bad("prompt count %d (expected 67)" % prompts)

# 4. Ctrl-C mid-entry aborts and restores the terminal
def feed_ctrlc(master):
    os.write(master, w1[0].encode() + b"\n\x03")
out, code, restored = run(["read", "drill-test"], feed_ctrlc, "ctrl-c")
if code == 130:
    ok("Ctrl-C aborts with exit 130")
else:
    bad("Ctrl-C exit code %s (expected 130)" % code)
if no_leak(out):
    ok("nothing leaked before the abort")
else:
    bad("share word leaked before the abort")
check_restored(restored, "Ctrl-C abort")

# 5. Ctrl-D means end of input
out, code, restored = run(["read", "drill-test"], lambda m: os.write(m, b"\x04"), "ctrl-d")
if b"input ended before the share was complete" in out and code not in (None, 0):
    ok("Ctrl-D dies with the incomplete message")
else:
    bad("Ctrl-D (exit %s)" % code)
check_restored(restored, "Ctrl-D death")

# 6. Backspace edits within the word (invisibly, echo is off)
def feed_backspace(m):
    os.write(m, b"X\x7f" + w1[0].encode() + b"\n")
    os.write(m, lines(full[1:]))
out, code, restored = run(["read", "drill-test"], feed_backspace, "backspace")
if secret in out and code == 0:
    ok("Backspace erases a mistyped character")
else:
    bad("Backspace erase (exit %s)" % code)

# 7. keys typed past the second share are drained before terminal restore
drain_probe = b"zzqq11zz\n"
pid, master = pty.fork()
if pid == 0:
    os.chdir(repo)
    os.execv("/bin/bash", ["/bin/bash", "-c", "./vault read drill-test; cat"])
pre, found = read_until(master, b"First share: ")
os.write(master, lines(full) + drain_probe)
out, status = finish(master, pid, 8)
try:
    os.close(master)
except OSError:
    pass
if secret in out and drain_probe not in out:
    ok("over-typed keys after the second share are drained")
else:
    bad("drain: over-typed keys %s the shell (secret found: %s)" %
        ("reached" if drain_probe in out else "lost the read", secret in out))

# 8. a typo'd share (two words swapped: both valid, checksum broken) fails
s2typo = w2[:]
s2typo[19], s2typo[20] = s2typo[20], s2typo[19]
if s2typo[19] == s2typo[20]:
    s2typo[20], s2typo[21] = s2typo[21], s2typo[20]
out, code, restored = run(["read", "drill-test"],
                       feed(w1 + s2typo), "typo")
if b"did not combine" in out and code == 1:
    ok("typo'd share gives the combine error and exits 1")
else:
    bad("typo'd share (exit %s)" % code)
check_restored(restored, "combine error")

print("== %d passed, %d failed" % (passed, failed))
sys.exit(failed)
