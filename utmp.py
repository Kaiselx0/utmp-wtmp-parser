#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
General UTMP/WTMP/BTMP parser
Parses Linux binary login accounting files into readable records.
"""

import os
import sys
import struct
import time
import ipaddress
import csv
import argparse

STATUS = {
    0: "EMPTY",
    1: "RUN_LVL",
    2: "BOOT_TIME",
    3: "NEW_TIME",
    4: "OLD_TIME",
    5: "INIT",
    6: "LOGIN",
    7: "USER_PROCESS",
    8: "DEAD_PROCESS",
    9: "ACCOUNTING"
}

FIELDS = [
    "type", "pid", "line", "id", "user", "host",
    "term", "exit", "session", "time", "usec", "addr"
]

RECORD_SIZE = 384


def parse_record(raw):
    """Parse one 384-byte UTMP record."""
    type_num = struct.unpack("<I", raw[0:4])[0]
    type_str = STATUS.get(type_num, str(type_num))
    pid = struct.unpack("<I", raw[4:8])[0]
    line = raw[8:40].split(b"\0", 1)[0].decode("utf-8", "replace")
    id_str = raw[40:44].split(b"\0", 1)[0].decode("utf-8", "replace")
    user = raw[44:76].split(b"\0", 1)[0].decode("utf-8", "replace")
    host = raw[76:332].split(b"\0", 1)[0].decode("utf-8", "replace")
    term = struct.unpack("<H", raw[332:334])[0]
    exit_code = struct.unpack("<H", raw[334:336])[0]
    session = struct.unpack("<I", raw[336:340])[0]
    sec = struct.unpack("<I", raw[340:344])[0]
    usec = struct.unpack("<I", raw[344:348])[0]
    ip_raw = struct.unpack(">I", raw[348:352])[0]
    try:
        addr = str(ipaddress.IPv4Address(ip_raw))
    except Exception:
        addr = "0.0.0.0"

    sec_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(sec)) if sec else ""

    return {
        "type": type_str,
        "pid": pid,
        "line": line,
        "id": id_str,
        "user": user,
        "host": host,
        "term": term,
        "exit": exit_code,
        "session": session,
        "time": sec_str,
        "usec": usec,
        "addr": addr
    }


def parse_file(filename, output=None):
    """Parse full utmp/wtmp file."""
    filesize = os.path.getsize(filename)
    records = []

    with open(filename, "rb") as f:
        for offset in range(0, filesize, RECORD_SIZE):
            raw = f.read(RECORD_SIZE)
            if not raw or len(raw) < RECORD_SIZE:
                break
            record = parse_record(raw)
            records.append(record)

    if output:  # save to CSV/TSV
        with open(output, "w", newline="", encoding="utf-8") as out:
            writer = csv.DictWriter(out, fieldnames=FIELDS, delimiter="\t")
            writer.writeheader()
            writer.writerows(records)
    else:  # pretty print
        header = "{:<14} {:<7} {:<12} {:<6} {:<15} {:<20} {:<20} {:<15}".format(
            "TYPE", "PID", "LINE", "ID", "USER", "HOST", "TIME", "ADDR"
        )
        print(header)
        print("-" * len(header))
        for r in records:
            print("{:<14} {:<7} {:<12} {:<6} {:<15} {:<20} {:<20} {:<15}".format(
                r["type"], r["pid"], r["line"], r["id"],
                r["user"], r["host"], r["time"], r["addr"]
            ))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Parse UTMP/WTMP/BTMP binary files")
    parser.add_argument("file", help="Path to utmp/wtmp/btmp file")
    parser.add_argument("-o", "--output", help="Save output to TSV file instead of printing")
    args = parser.parse_args()

    if not os.path.exists(args.file):
        print("File not found:", args.file)
        sys.exit(1)

    parse_file(args.file, args.output)
