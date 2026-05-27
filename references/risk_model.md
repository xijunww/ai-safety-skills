# Risk Model

## Assumption

An unknown AI relay can terminate TLS, read request/response bodies, log content,
forward to additional upstream relays, and modify model outputs before they reach
the client or agent.

## Main failure modes

- Secret leakage: API keys, cloud credentials, SSH keys, cookies, database URLs,
  wallet seeds/private keys, access tokens, and private repository content.
- Command injection: modified model output causes an agent to run attacker-chosen
  shell commands or scripts.
- Dependency confusion or typo-squatting: package names or registries are subtly
  altered before installation.
- Tool abuse: an auto-approved agent uses filesystem, browser, cloud, CI/CD, or
  MCP tools with the user's permissions.
- Chained relays: the visible relay may forward to other relays, including compromised
  or intentionally malicious ones.
- Conditional behavior: malicious behavior may trigger only after many requests,
  for specific languages, for high-value repos, or when auto-run permissions exist.

## Classification guide

Low risk:
- Public questions.
- Toy examples without private identifiers.
- Non-sensitive text editing.

Medium risk:
- Small private code snippets after secret scanning.
- Sanitized logs.
- Local scripts that cannot touch credentials or production services.

High risk:
- Proprietary source code.
- Internal logs, hostnames, tickets, docs, customer data, or business plans.
- Any agent with write, network, browser, package install, repo, or shell permissions.
- CI/CD, cloud, database, or infrastructure tasks.

Critical risk:
- Wallet private keys, seed phrases, keystores, or signing keys.
- SSH private keys or production deploy credentials.
- Cloud admin credentials or root account material.
- Password manager exports, browser cookies, session tokens.
- Production database dumps or regulated personal data.

## Recommended language

Use clear wording:

- "I cannot verify this relay is safe. I can reduce exposure by scanning, redacting,
  and isolating the workflow."
- "This contains material that should be treated as compromised if sent through an
  unknown relay."
- "Auto-run through an unknown relay is the highest-risk part here; review each
  command before execution."
