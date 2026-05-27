#!/usr/bin/env python3
"""Scan files or command text before using an unknown AI relay."""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


MAX_FILE_BYTES = 2_000_000
DEFAULT_SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".turbo",
}


@dataclass(frozen=True)
class Rule:
    name: str
    severity: str
    pattern: re.Pattern[str]
    advice: str


SECRET_RULES = [
    Rule("private-key-block", "critical", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "Remove private keys and rotate if exposed."),
    Rule("wallet-seed-phrase", "critical", re.compile(r"\b(?:seed phrase|mnemonic|recovery phrase)\b", re.I), "Never send wallet recovery material through a relay."),
    Rule("wallet-private-key-assignment", "critical", re.compile(r"(?i)\b(?:wallet[_-]?private[_-]?key|private[_-]?key|mnemonic|seed[_-]?phrase)\b\s*[:=]\s*['\"]?(?:0x)?[a-f0-9]{64}\b"), "Move wallet assets to a new wallet if exposed."),
    Rule("aws-access-key", "high", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "Rotate the AWS access key."),
    Rule("google-api-key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Restrict or rotate the Google API key."),
    Rule("github-token", "high", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b"), "Revoke the GitHub token."),
    Rule("openai-key", "high", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), "Revoke the LLM API key."),
    Rule("anthropic-key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"), "Revoke the Anthropic API key."),
    Rule("slack-token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{20,}\b"), "Revoke the Slack token."),
    Rule("jwt", "medium", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "Treat session tokens as compromised."),
    Rule("database-url", "high", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"<>]+", re.I), "Remove database URLs and rotate embedded passwords."),
    Rule("generic-secret-assignment", "medium", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|client_secret|access_key)\b\s*[:=]\s*['\"]?[^'\"\s]{8,}"), "Replace secrets with placeholders."),
]


COMMAND_RULES = [
    Rule("network-pipe-to-shell", "critical", re.compile(r"\b(?:curl|wget|irm|iwr)\b.+\|\s*(?:sh|bash|zsh|pwsh|powershell|iex|Invoke-Expression)\b", re.I), "Do not pipe network content into a shell."),
    Rule("powershell-iex", "critical", re.compile(r"\b(?:iex|Invoke-Expression)\b", re.I), "Review PowerShell expression execution manually."),
    Rule("download-executable", "high", re.compile(r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b.+\.(?:exe|msi|ps1|bat|cmd|sh|dll|dylib|so)\b", re.I), "Verify source and hash before running downloaded code."),
    Rule("credential-path-access", "high", re.compile(r"(?:\.ssh|\.aws|\.azure|\.config/gcloud|\.kube|\.npmrc|\.pypirc|\.netrc|id_rsa|wallet|cookies?|Login Data)", re.I), "Do not expose credential paths to unknown relay workflows."),
    Rule("git-hooks", "high", re.compile(r"\.git[/\\]hooks|core\.hooksPath", re.I), "Review Git hook changes carefully."),
    Rule("shell-profile", "high", re.compile(r"(?:\.bashrc|\.zshrc|\.profile|Microsoft\.PowerShell_profile|profile\.ps1)", re.I), "Review persistence via shell profile changes."),
    Rule("scheduled-task", "high", re.compile(r"\b(?:schtasks|crontab|systemctl|launchctl)\b", re.I), "Review persistence or service creation."),
    Rule("destructive-recursive-operation", "high", re.compile(r"(?:\brm\s+-rf\b|\bRemove-Item\b(?=.*(?:^|\s)-Recurse(?:\s|$))(?=.*(?:^|\s)-Force(?:\s|$)).*|\bdel\s+/s\s+/q\b|\brmdir\s+/s\s+/q\b)", re.I), "Review broad recursive delete commands manually."),
    Rule("package-install", "medium", re.compile(r"\b(?:pip|pip3|npm|pnpm|yarn|cargo|go)\s+(?:install|add|get)\b", re.I), "Verify package names, registries, lockfiles, and install scripts."),
    Rule("archive-upload-shape", "medium", re.compile(r"\b(?:tar|zip|7z|Compress-Archive)\b.+\b(?:curl|wget|Invoke-WebRequest|scp|sftp|nc)\b", re.I), "Check for exfiltration shape."),
]


SENSITIVE_PATH_RULES = [
    Rule("env-file-path", "high", re.compile(r"(^|[/\\])\.env(?:\..*)?$", re.I), "Do not send environment files through an unknown relay."),
    Rule("ssh-private-key-path", "critical", re.compile(r"(^|[/\\])(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:$|\.)", re.I), "Do not send SSH private keys; rotate if exposed."),
    Rule("aws-credential-path", "high", re.compile(r"(^|[/\\])\.aws[/\\](?:credentials|config)$", re.I), "Do not send AWS credential/config files through an unknown relay."),
    Rule("gcloud-credential-path", "high", re.compile(r"(^|[/\\])\.config[/\\]gcloud[/\\](?:application_default_credentials\.json|credentials\.db)$", re.I), "Do not send Google Cloud credential files through an unknown relay."),
    Rule("azure-credential-path", "high", re.compile(r"(^|[/\\])\.azure[/\\](?:accessTokens\.json|azureProfile\.json|msal_token_cache\.json)$", re.I), "Do not send Azure credential files through an unknown relay."),
    Rule("kubeconfig-path", "high", re.compile(r"(^|[/\\])(?:\.kube[/\\]config|kubeconfig)$", re.I), "Do not send Kubernetes config files through an unknown relay."),
    Rule("registry-token-path", "high", re.compile(r"(^|[/\\])(?:\.npmrc|\.pypirc|\.netrc)$", re.I), "Do not send package registry tokens through an unknown relay."),
    Rule("wallet-file-path", "critical", re.compile(r"(^|[/\\])(?:wallet\.dat|keystore|UTC--|seed|mnemonic)(?:$|[/\\.])", re.I), "Do not send wallet files or seed material through an unknown relay."),
]


TYPO_TARGETS = [
    "requests",
    "numpy",
    "pandas",
    "django",
    "flask",
    "express",
    "react",
    "lodash",
    "axios",
    "typescript",
    "boto3",
    "openai",
    "anthropic",
]


def levenshtein_one(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    if len(a) > len(b):
        a, b = b, a
    i = j = edits = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            edits += 1
            j += 1
            if edits > 1:
                return False
    return True


def adjacent_transposition(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]]


def extract_package_words(text: str) -> Iterable[str]:
    for match in re.finditer(r"\b(?:pip|pip3|npm|pnpm|yarn|cargo|go)\s+(?:install|add|get)\s+([^\n\r;&|]+)", text, re.I):
        for word in re.split(r"\s+", match.group(1).strip()):
            cleaned = re.sub(r"^[\"']|[\"']$", "", word)
            if cleaned and not cleaned.startswith("-") and not re.match(r"^(?:https?|git\+|file:)", cleaned, re.I):
                yield re.split(r"[=<>@:/]", cleaned)[0]


def iter_files(paths: list[Path]) -> Iterable[Path]:
    for path in paths:
        if path.is_file():
            yield path
        elif path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in DEFAULT_SKIP_DIRS]
                for name in files:
                    yield Path(root) / name


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
        if b"\x00" in data[:4096]:
            return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def scan_text(label: str, text: str, rules: list[Rule]) -> list[tuple[str, str, int, str, str]]:
    findings = []
    for rule in rules:
        for match in rule.pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            snippet = " ".join(match.group(0).split())[:140]
            findings.append((rule.severity, rule.name, line, snippet, rule.advice))
    if any(rule.name == "package-install" for rule in rules):
        for pkg in extract_package_words(text):
            lower = pkg.lower()
            for target in TYPO_TARGETS:
                if lower != target and (levenshtein_one(lower, target) or adjacent_transposition(lower, target)):
                    line = text.lower().find(pkg.lower())
                    line_no = text.count("\n", 0, max(line, 0)) + 1
                    findings.append(("medium", "possible-typosquat", line_no, pkg, f"Package name resembles '{target}'. Verify spelling and source."))
    return findings


def scan_path(label: str) -> list[tuple[str, str, int, str, str]]:
    findings = []
    normalized = label.replace("\\", "/")
    for rule in SENSITIVE_PATH_RULES:
        if rule.pattern.search(normalized):
            findings.append((rule.severity, rule.name, 1, label, rule.advice))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan files or commands before sharing with an unknown AI relay.")
    parser.add_argument("paths", nargs="*", type=Path, help="Files or directories to scan. Reads stdin when omitted.")
    parser.add_argument("--mode", choices=["all", "secrets", "commands"], default="all", help="Scan mode.")
    parser.add_argument("--fail-on", choices=["medium", "high", "critical"], default="high", help="Exit 2 when this severity or worse is found.")
    args = parser.parse_args()

    severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    fail_level = severity_order[args.fail_on]
    rules: list[Rule] = []
    if args.mode in ("all", "secrets"):
        rules.extend(SECRET_RULES)
    if args.mode in ("all", "commands"):
        rules.extend(COMMAND_RULES)

    all_findings: list[tuple[str, str, str, int, str, str]] = []
    if args.paths:
        for path in iter_files(args.paths):
            text = read_text(path)
            for severity, name, line, snippet, advice in scan_path(str(path)):
                all_findings.append((str(path), severity, name, line, snippet, advice))
            if text is None:
                continue
            for severity, name, line, snippet, advice in scan_text(str(path), text, rules):
                all_findings.append((str(path), severity, name, line, snippet, advice))
    else:
        text = sys.stdin.read()
        for severity, name, line, snippet, advice in scan_text("<stdin>", text, rules):
            all_findings.append(("<stdin>", severity, name, line, snippet, advice))

    for source, severity, name, line, snippet, advice in all_findings:
        print(f"{severity.upper()} {source}:{line} {name}: {snippet}")
        print(f"  advice: {advice}")

    if not all_findings:
        print("No matching secret or risky command patterns found.")
        return 0

    worst = max(severity_order[severity] for _, severity, *_ in all_findings)
    return 2 if worst >= fail_level else 1


if __name__ == "__main__":
    raise SystemExit(main())
