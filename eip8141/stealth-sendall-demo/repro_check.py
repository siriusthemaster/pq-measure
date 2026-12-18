"""Compare a fresh local dry run with the committed runs/local_dryrun.jsonl (C-140 reproducibility pass).

geth --dev seals blocks on the wall clock (--dev.period 1), so block timestamps, and with them block hashes,
change on every run. Everything else in the log (derivation, tx hashes, gas, fees, balances, checks)
must be equal. This script ignores exactly the keys in VOLATILE and fails on any other difference.

Usage: python3 -I repro_check.py FRESH.jsonl [COMMITTED.jsonl]
COMMITTED defaults to the version in git HEAD (git show HEAD:<path>).
"""
import json, os, subprocess, sys

VOLATILE = {"blockHash", "blockTimestamp"}
HERE = os.path.dirname(os.path.abspath(__file__))
REL = "eip8141/stealth-sendall-demo/runs/local_dryrun.jsonl"


def load(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def walk(x, y, path, out):
    if isinstance(x, dict) and isinstance(y, dict):
        for k in sorted(set(x) | set(y)):
            if k in VOLATILE:
                continue
            if k not in x or k not in y:
                out.append(f"{path}.{k}: present on one side only")
            else:
                walk(x[k], y[k], f"{path}.{k}", out)
    elif isinstance(x, list) and isinstance(y, list):
        if len(x) != len(y):
            out.append(f"{path}: length {len(x)} != {len(y)}")
        for i, (u, v) in enumerate(zip(x, y)):
            walk(u, v, f"{path}[{i}]", out)
    elif x != y:
        out.append(f"{path}: {str(x)[:60]} != {str(y)[:60]}")


def main():
    fresh = load(open(sys.argv[1]).read())
    if len(sys.argv) > 2:
        committed = load(open(sys.argv[2]).read())
    else:
        top = subprocess.run(["git", "-C", HERE, "rev-parse", "--show-toplevel"], check=True, capture_output=True, text=True).stdout.strip()
        committed = load(subprocess.run(["git", "-C", top, "show", f"HEAD:{REL}"], check=True, capture_output=True, text=True).stdout)
    diffs = []
    if len(fresh) != len(committed):
        diffs.append(f"line count {len(fresh)} != {len(committed)}")
    for i, (a, b) in enumerate(zip(fresh, committed)):
        walk(a, b, f"line {i + 1} ({a.get('kind', '?')})", diffs)
    if diffs:
        print("local dry run differs from the committed log beyond block hash and timestamp:")
        print("\n".join(diffs[:40]))
        sys.exit(1)
    print(f"local dry run reproduced: {len(fresh)} lines equal to the committed log except {sorted(VOLATILE)} (wall clock)")


if __name__ == "__main__":
    main()
