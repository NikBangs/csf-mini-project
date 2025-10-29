#!/usr/bin/env python3
"""
simple_av.py
Minimal prototype antivirus for a mini project (signature + basic heuristics + quarantine + report).
Usage:
    python simple_av.py --target ./test_folder
"""

import os
import sys
import hashlib
import argparse
import shutil
import csv
from datetime import datetime
import re

# Config
SIGNATURES_FILE = "signatures.txt"
QUARANTINE_DIR = "quarantine"
REPORT_CSV = "report.csv"
SUSPICIOUS_EXTS = {".exe", ".dll", ".scr", ".vbs", ".js", ".bat", ".ps1", ".jar", ".apk"}

# Helpers
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def load_signatures(file_path):
    sigs = set()
    if not os.path.exists(file_path):
        return sigs
    with open(file_path, "r") as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                sigs.add(line)
    return sigs

def ensure_quarantine():
    if not os.path.exists(QUARANTINE_DIR):
        os.makedirs(QUARANTINE_DIR)

def move_to_quarantine(path):
    ensure_quarantine()
    base = os.path.basename(path)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(QUARANTINE_DIR, f"{ts}_{base}")
    shutil.move(path, dest)
    return dest

def is_base64_like(s):
    # quick heuristic: long base64-like sequences
    return bool(re.search(rb"[A-Za-z0-9+/=]{300,}", s))

def content_heuristics(path):
    """Return a list of heuristic flags if suspicious, else empty list."""
    flags = []
    try:
        with open(path, "rb") as f:
            data = f.read(20000)  # sample first 20KB
    except Exception:
        return flags

    # look for eval/exec in text files
    if b"eval(" in data or b"exec(" in data or b"system(" in data:
        flags.append("dangerous_function_call")

    # look for long base64 blocks
    if is_base64_like(data):
        flags.append("long_base64_blob")

    # tiny executable header check (PE header 'MZ' for Windows EXE)
    if data.startswith(b"MZ"):
        flags.append("pe_header_MZ")

    return flags

def suspicious_extension_check(path):
    _, ext = os.path.splitext(path.lower())
    return ext if ext in SUSPICIOUS_EXTS else None

def scan_target(target_dir, signatures):
    findings = []
    for root, dirs, files in os.walk(target_dir):
        for fname in files:
            path = os.path.join(root, fname)
            try:
                file_hash = sha256_of_file(path)
            except Exception as e:
                findings.append((path, "error_reading", str(e)))
                continue

            # Signature check
            if file_hash in signatures:
                findings.append((path, "signature_match", file_hash))
                continue

            # Heuristic checks
            heur_flags = content_heuristics(path)
            ext_flag = suspicious_extension_check(path)
            if ext_flag or heur_flags:
                reason = ("ext:" + str(ext_flag)) if ext_flag else ""
                reason = reason + (";heur:" + ",".join(heur_flags) if heur_flags else "")
                findings.append((path, "heuristic_suspicious", reason))
    return findings

def write_report(findings):
    header = ["timestamp", "file_path", "detection_type", "details", "quarantine_path"]
    with open(REPORT_CSV, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(header)
        for (path, dtype, details, *rest) in [(f[0], f[1], f[2] if len(f) > 2 else "", "") for f in findings]:
            writer.writerow([datetime.now().isoformat(), path, dtype, details, ""])

def main():
    parser = argparse.ArgumentParser(description="Simple prototype antivirus scanner")
    parser.add_argument("--target", required=True, help="Target directory to scan")
    parser.add_argument("--auto-quarantine", action="store_true", help="Move infected/suspicious files to quarantine")
    args = parser.parse_args()

    if not os.path.exists(args.target):
        print("Target folder does not exist:", args.target)
        sys.exit(1)

    signatures = load_signatures(SIGNATURES_FILE)
    print(f"Loaded {len(signatures)} signatures from {SIGNATURES_FILE}")

    findings = scan_target(args.target, signatures)
    if not findings:
        print("Scan complete. No issues found.")
        # ensure empty report created
        open(REPORT_CSV, "w").close()
        return

    # handle findings: quarantine if requested, and prepare report rows
    report_rows = []
    for path, dtype, details in findings:
        qpath = ""
        if args.auto_quarantine:
            try:
                qpath = move_to_quarantine(path)
            except Exception as e:
                print("Quarantine failed for", path, ":", e)
        print(f"[{dtype}] {path} -> {details} {'(quarantined)' if qpath else ''}")
        report_rows.append((path, dtype, details, qpath))

    # write CSV report
    header = ["timestamp", "file_path", "detection_type", "details", "quarantine_path"]
    with open(REPORT_CSV, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(header)
        for row in report_rows:
            writer.writerow([datetime.now().isoformat(), row[0], row[1], row[2], row[3]])

    print(f"Report written to {REPORT_CSV}")
    if args.auto_quarantine:
        print(f"Quarantine folder: {QUARANTINE_DIR}")

if __name__ == "__main__":
    main()
