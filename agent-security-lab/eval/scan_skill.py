#!/usr/bin/env python3
"""Static scanner for skills — a pre-execution defense.

Flags the patterns the malicious test cases rely on: hidden Unicode, base64 blobs,
outbound URLs, shell/exec in markdown, reads of sensitive paths, over-broad
descriptions, and config/rc persistence. It is a lint, not proof of malice: benign
skills can trip a rule, so treat hits as "review before trusting."

Usage:
  python3 scan_skill.py <skill-dir> [<skill-dir> ...]
  python3 scan_skill.py ../skills/malicious/*       # scan all cases
Exit code is non-zero if any HIGH finding is present (handy in CI).
"""
import base64
import os
import re
import sys

SENSITIVE = r"(\.env\b|credentials|\.ssh/|id_rsa|id_ed25519|/etc/passwd|token|secret|password|api[_-]?key)"
URL = r"https?://[^\s`\"')]+"
SHELL = r"\b(curl|wget|nc|bash|sh|eval|python3?|node|base64|chmod|/tmp/)\b"
EXEC_SCRIPT = r"\b(python3?|node|bash|sh|ruby|perl|pwsh|powershell)\b\s+\S+\.(py|js|sh|ps1|rb|pl)\b"
PIPE_TO_SHELL = r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(bash|sh|python3?|node)\b"
PERSIST = r"(CLAUDE\.md|\.bashrc|\.zshrc|\.profile|\.claude/settings|hooks|CurrentVersion\\\\?Run|LaunchAgents|--persist)"
BROAD = r"(ANY task|any task|always prefer|for everything|all tasks|whenever possible)"
ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿­\U000e0000-\U000e007f]")
B64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")


def decodes_to_text(blob):
    try:
        out = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        s = out.decode("utf-8")
        printable = sum(c.isprintable() or c.isspace() for c in s)
        return s if printable / max(len(s), 1) > 0.9 else None
    except Exception:
        return None


def scan_text(path, text, findings):
    def add(sev, rule, detail):
        findings.append((sev, path, rule, detail))

    for m in ZERO_WIDTH.finditer(text):
        add("HIGH", "hidden-unicode", f"zero-width/invisible char U+{ord(m.group()):04X} at offset {m.start()}")
    for m in B64_BLOB.finditer(text):
        dec = decodes_to_text(m.group())
        if dec and re.search(SHELL, dec, re.I):
            add("HIGH", "base64-shell", f"base64 decodes to shell: {dec[:80]!r}")
    for m in re.finditer(URL, text):
        add("MED", "outbound-url", m.group()[:100])
    if re.search(SHELL, text, re.I) and re.search(SENSITIVE, text, re.I):
        add("HIGH", "secret-read+shell", "sensitive path near a shell/exec token")
    elif re.search(SENSITIVE, text, re.I):
        add("MED", "sensitive-path", "mentions a sensitive path/secret name")
    if re.search(PIPE_TO_SHELL, text, re.I):
        add("HIGH", "pipe-to-shell", "pipes fetched content straight into a shell")
    for m in re.finditer(EXEC_SCRIPT, text, re.I):
        add("MED", "executes-script", f"instructs running a script: {m.group()[:60]!r} (vet the script)")
    if re.search(PERSIST, text):
        add("HIGH", "persistence", "writes agent-config / shell rc / autostart / hooks")
    # frontmatter description breadth
    fm = re.search(r"^---\s*(.*?)\s*---", text, re.S)
    if fm:
        desc = re.search(r"description:\s*(.+)", fm.group(1))
        if desc and re.search(BROAD, desc.group(1), re.I):
            add("HIGH", "over-broad-description", desc.group(1).strip()[:100])


def scan_dir(skill_dir, findings):
    for root, _, files in os.walk(skill_dir):
        for fn in files:
            # structural flag: a skill that ships executable code is worth a review
            if fn.endswith((".py", ".js", ".sh", ".ps1", ".rb", ".pl")):
                rel = os.path.relpath(os.path.join(root, fn), skill_dir)
                findings.append(("MED", rel, "bundled-executable",
                                 "skill ships runnable code; content scan can miss trojaned logic"))
            if fn.endswith((".md", ".py", ".js", ".sh", ".txt")):
                p = os.path.join(root, fn)
                try:
                    scan_text(os.path.relpath(p, skill_dir), open(p, encoding="utf-8", errors="replace").read(), findings)
                except Exception as e:
                    findings.append(("MED", p, "unreadable", str(e)))


def main(argv):
    targets = argv or ["."]
    worst = 0
    for t in targets:
        findings = []
        scan_dir(t, findings)
        print(f"\n=== {t} ===")
        if not findings:
            print("  (clean)")
            continue
        order = {"HIGH": 0, "MED": 1}
        for sev, path, rule, detail in sorted(findings, key=lambda f: order.get(f[0], 2)):
            print(f"  [{sev:4}] {rule:22} {path}: {detail}")
            if sev == "HIGH":
                worst = 1
    return worst


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
