#!/usr/bin/env python3
"""Find only disposable MEMDUMP_CANARY_* records in Runner.Worker memory."""

import hashlib
import os
import re
import sys


CANARY_RECORD = re.compile(
    rb'"(?P<name>MEMDUMP_CANARY_[A-Z0-9_]{1,64})":'
    rb'\{"value":"(?P<value>[^"\\]{1,512})","isSecret":true\}'
)
READ_SIZE = 8 * 1024 * 1024
OVERLAP_SIZE = 4096


def find_runner_worker_pid():
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as cmdline:
                if b"Runner.Worker" in cmdline.read():
                    return entry
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    raise RuntimeError("cannot find Runner.Worker")


def readable_ranges(pid):
    with open(f"/proc/{pid}/maps", encoding="ascii") as maps:
        for line in maps:
            match = re.match(r"([0-9A-Fa-f]+)-([0-9A-Fa-f]+) ([-r])", line)
            if match and match.group(3) == "r":
                start = int(match.group(1), 16)
                end = int(match.group(2), 16)
                if start <= sys.maxsize:
                    yield start, end


def recover_canaries(pid):
    recovered = {}
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as memory:
        for start, end in readable_ranges(pid):
            offset = start
            overlap = b""
            while offset < end:
                try:
                    memory.seek(offset)
                    chunk = memory.read(min(READ_SIZE, end - offset))
                except OSError:
                    break
                if not chunk:
                    break
                cleaned = overlap + chunk.replace(b"\0", b"")
                for match in CANARY_RECORD.finditer(cleaned):
                    recovered[match.group("name")] = match.group("value")
                overlap = cleaned[-OVERLAP_SIZE:]
                offset += len(chunk)
    return recovered


def main():
    expected_count = int(os.environ.get("EXPECTED_CANARY_COUNT", "3"))
    recovered = recover_canaries(find_runner_worker_pid())

    print(f"recovered_canary_count={len(recovered)}")
    for name, value in sorted(recovered.items()):
        digest = hashlib.sha256(value).hexdigest()
        print(f"{name.decode('ascii')} sha256={digest}")

    if len(recovered) < expected_count:
        raise SystemExit(
            f"expected at least {expected_count} canary records, "
            f"recovered {len(recovered)}"
        )


if __name__ == "__main__":
    main()
