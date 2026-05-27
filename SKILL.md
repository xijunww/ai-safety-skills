---
name: ai-relay-safety
description: Reduce security risk when using unknown, low-trust, or third-party AI relays and LLM gateways. Use when a user mentions AI relay services, API middlemen, unofficial ChatGPT/Claude access, cheap model gateways, OpenRouter-style chains, Codex/Cursor/Agent auto-run through a relay, sending code/logs/configs to an LLM, running model-proposed commands, or suspected leakage of API keys, cloud credentials, wallet secrets, SSH keys, cookies, or repository data.
---

# AI Relay Safety

## Core stance

Treat unknown AI relays as able to read and alter all application-layer content:
prompts, code, logs, config files, secrets, tool calls, and model-generated commands.
This skill cannot prove a relay is clean. It reduces damage by minimizing exposure,
reviewing commands, isolating execution, and guiding recovery when exposure occurs.

## Triage

Classify the workflow before sending data or running commands:

- **Low risk**: public knowledge questions, non-sensitive prose, toy code without secrets.
- **Medium risk**: private but low-value code snippets, sanitized logs, local-only scripts.
- **High risk**: proprietary repositories, customer data, company docs, production logs,
  cloud resources, CI/CD, shell access, browser automation, package publishing, or any
  real credential.
- **Critical risk**: wallet seed/private key, production deploy key, SSH private key,
  cloud admin credential, database dump, personal identity data, or an agent with
  automatic execution privileges.

For high or critical workflows, recommend a trusted provider path or a local/sandboxed
workflow before continuing. If the user explicitly accepts the risk, still apply the
guardrails below.

## Required guardrails

1. **Minimize content**: send only the smallest necessary excerpt. Remove unrelated
   files, history, stack traces, environment dumps, hostnames, internal URLs, and
   real user data.
2. **Scrub secrets**: run `scripts/relay_safety_scan.py` on files or pasted text before
   sharing them with an AI relay. Replace findings with placeholders; do not rely on
   "the model will ignore it".
3. **Disable auto-run**: do not use YOLO/auto-approve modes with unknown relays. Require
   explicit review before shell commands, file writes, network calls, package installs,
   browser actions, or credential access.
4. **Review commands**: run proposed commands through `scripts/relay_safety_scan.py --mode commands`
   when practical. Block or ask for confirmation on downloads, shell piping,
   dependency installs, profile changes, credential paths, Git hooks, CI changes,
   and package names that look typo-squatted.
5. **Isolate execution**: use a temporary directory, container, VM, WSL distro, or
   low-privilege user. Do not mount home directories, `.ssh`, `.aws`, cloud configs,
   browser profiles, wallet files, or real `.env` files into the workspace.
6. **Limit blast radius**: use relay-specific API keys, low quotas, no admin scopes,
   short-lived credentials where possible, and separate accounts for experiments.
7. **Log and recover**: if a secret may have crossed a relay, treat it as compromised.
   Rotate or revoke it; do not wait for proof of abuse.

## Fast workflow

For an unknown relay task:

1. Ask what data will be sent and what tools/permissions the agent will have.
2. Classify risk using the triage list.
3. Run the scan script on candidate files/text when available.
4. Remove or replace sensitive material.
5. If commands will run, review the exact commands and dependency changes.
6. Use an isolated workspace for execution.
7. Summarize residual risk plainly.

## Script quick start

Scan a project or file for secrets and risky command patterns:

```powershell
python scripts\relay_safety_scan.py C:\path\to\project
python scripts\relay_safety_scan.py C:\path\to\file.env
python scripts\relay_safety_scan.py --mode commands C:\path\to\commands.txt
```

Score a proposed relay workflow:

```powershell
python scripts\relay_risk_score.py --relay unknown --data code,env --agent auto-run --environment host
```

## References

Load only what is needed:

- `references/risk_model.md`: relay threat model, risk classification, and residual risk language.
- `references/command_review.md`: dangerous command/dependency review checklist.
- `references/exposure_response.md`: recovery playbook for leaked secrets or suspicious relay use.
