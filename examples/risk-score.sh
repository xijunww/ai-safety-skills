#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
