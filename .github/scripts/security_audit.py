"""Report RustSec findings, optionally failing the scheduled audit."""

import argparse
import html
import json
import os
from pathlib import Path
import subprocess
import sys


def audit(strict=False):
    result = subprocess.run(
        ["cargo", "audit", "--json"], capture_output=True, text=True, check=False
    )
    Path("audit-report.json").write_text(result.stdout)
    print(result.stderr, end="", file=sys.stderr)
    report = json.loads(result.stdout)
    vulnerabilities = report["vulnerabilities"]["list"]
    warnings = report["warnings"]
    if "error" in report or result.returncode != int(bool(vulnerabilities)):
        raise RuntimeError(f"cargo audit did not complete successfully (exit {result.returncode})")

    lines = [
        "## Dependency vulnerability report",
        "",
        f"Scanned {report['lockfile']['dependency-count']} dependencies: "
        f"**{len(vulnerabilities)} vulnerabilities**, "
        f"**{sum(map(len, warnings.values()))} warnings**.",
        "",
        "This report does not block pull requests. The daily Dependency Security "
        "workflow fails when vulnerabilities are found.",
        "",
    ]
    findings = [("Vulnerability", finding) for finding in vulnerabilities]
    findings += [(kind, finding) for kind, group in warnings.items() for finding in group]
    if findings:
        lines += [
            "| Kind | Package | Version | Advisory | Patched versions |",
            "| --- | --- | --- | --- | --- |",
        ]
        for kind, finding in findings:
            advisory = finding.get("advisory") or {}
            versions = finding.get("versions") or {}
            fields = [
                kind,
                finding["package"]["name"],
                finding["package"]["version"],
                " ".join(filter(None, [advisory.get("id"), advisory.get("title")])),
                ", ".join(versions.get("patched", [])) or "Not specified",
            ]
            row = " | ".join(
                html.escape(value).replace("|", "&#124;").replace("\n", " ")
                for value in fields
            )
            lines.append(f"| {row} |")
        print("::warning::Dependency findings detected; see the job summary and audit-report artifact.")
    summary = "\n".join(lines) + "\n"
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write(summary)
    return int(strict and bool(vulnerabilities))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true")
    sys.exit(audit(parser.parse_args().strict))
