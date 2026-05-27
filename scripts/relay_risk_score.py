#!/usr/bin/env python3
"""Score a proposed AI relay workflow."""

from __future__ import annotations

import argparse


SCORES = {
    "relay": {"trusted": 0, "known": 1, "unknown": 3, "cheap-reseller": 4, "leaked-key": 5},
    "data": {
        "public": 0,
        "text": 1,
        "code": 2,
        "logs": 2,
        "repo": 3,
        "env": 4,
        "customer-data": 4,
        "cloud-keys": 5,
        "wallet": 6,
    },
    "agent": {"none": 0, "read-only": 1, "manual-approve": 2, "auto-run": 5},
    "environment": {"sandbox": 0, "temp-dir": 1, "host": 3, "ci": 4, "production": 5},
}


def split_values(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description="Score risk for a third-party AI relay workflow.")
    parser.add_argument("--relay", choices=SCORES["relay"], default="unknown")
    parser.add_argument("--data", default="public", help="Comma-separated: public,text,code,logs,repo,env,customer-data,cloud-keys,wallet")
    parser.add_argument("--agent", choices=SCORES["agent"], default="none")
    parser.add_argument("--environment", choices=SCORES["environment"], default="sandbox")
    args = parser.parse_args()

    total = SCORES["relay"][args.relay] + SCORES["agent"][args.agent] + SCORES["environment"][args.environment]
    unknown_data = []
    for item in split_values(args.data):
        if item not in SCORES["data"]:
            unknown_data.append(item)
        else:
            total += SCORES["data"][item]

    if total >= 13:
        level = "CRITICAL"
        action = "Do not proceed through an unknown relay. Use a trusted path or remove secrets and isolate completely."
    elif total >= 9:
        level = "HIGH"
        action = "Proceed only after scrubbing, disabling auto-run, and using a sandbox or temporary environment."
    elif total >= 5:
        level = "MEDIUM"
        action = "Scrub inputs and review commands before execution."
    else:
        level = "LOW"
        action = "Use normal caution; avoid including credentials or private identifiers."

    print(f"risk_level={level}")
    print(f"score={total}")
    print(f"action={action}")
    if unknown_data:
        print(f"unknown_data_labels={','.join(unknown_data)}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
