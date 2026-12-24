#!/usr/bin/env python3
"""Нормализация отчётов сканеров (Semgrep, gitleaks, OSV-Scanner) в единый CSV."""
import json
import csv
import sys
from pathlib import Path


def load_json(path):
    p = Path(path)
    if not p.exists():
        print(f"[!] {path} not found, skipping")
        return None
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError:
        print(f"[!] {path} is not valid JSON, skipping")
        return None


def parse_semgrep(data):
    if not data:
        return []
    findings = []
    for item in data.get("results", []):
        findings.append({
            "tool": "semgrep",
            "severity": item.get("extra", {}).get("severity", "unknown"),
            "rule": item.get("check_id", ""),
            "file": item.get("path", ""),
            "line": item.get("start", {}).get("line", ""),
            "message": item.get("extra", {}).get("message", ""),
        })
    return findings


def parse_gitleaks(data):
    if not data:
        return []
    findings = []
    for item in data:
        findings.append({
            "tool": "gitleaks",
            "severity": "high",
            "rule": item.get("RuleID", ""),
            "file": item.get("File", ""),
            "line": item.get("StartLine", ""),
            "message": item.get("Description", ""),
        })
    return findings


def parse_osv(data):
    if not data:
        return []
    findings = []
    for item in data.get("results", []):
        for pkg in item.get("packages", []):
            for vuln in pkg.get("vulnerabilities", []):
                sev = "unknown"
                if vuln.get("severity"):
                    sev = vuln["severity"][0].get("score", "unknown")
                findings.append({
                    "tool": "osv-scanner",
                    "severity": sev,
                    "rule": vuln.get("id", ""),
                    "file": pkg.get("package", {}).get("name", ""),
                    "line": "",
                    "message": vuln.get("summary", ""),
                })
    return findings


def main():
    all_findings = []
    all_findings += parse_semgrep(load_json("semgrep.json"))
    all_findings += parse_gitleaks(load_json("gitleaks.json"))
    all_findings += parse_osv(load_json("osv.json"))

    out = Path("reports/normalized.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["tool", "severity", "rule", "file", "line", "message"]
        )
        writer.writeheader()
        writer.writerows(all_findings)

    print(f"Saved {len(all_findings)} findings to {out}")


if __name__ == "__main__":
    sys.exit(main())