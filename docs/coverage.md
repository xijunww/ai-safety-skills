# Coverage Review

This project is designed to mitigate the most common personal-user risks from
unknown AI relays. It does not certify relays as safe.

## Covered well

- **Secret leakage before sending**: `relay_safety_scan.py` detects common API
  keys, cloud keys, private-key blocks, database URLs, JWTs, wallet-related
  assignments, and sensitive filenames such as `.env`, SSH keys, cloud credential
  files, package registry tokens, kubeconfig, and wallet files.
- **Model-output command injection**: command scanning and `references/command_review.md`
  cover network-pipe-to-shell, PowerShell expression execution, download-and-run,
  credential path access, persistence hooks, scheduled tasks, recursive deletion,
  package installs, and exfiltration-shaped commands.
- **Dependency typo-squatting**: package install commands are flagged; common
  package names are checked for one-character edits and adjacent transpositions.
- **Auto-run agent abuse**: `SKILL.md` treats auto-run through unknown relays as
  critical risk and requires manual command review.
- **Chained relays and conditional attacks**: the threat model assumes hidden
  upstream relays and delayed/conditional malicious behavior, so it avoids relying
  on short black-box safety tests.
- **Post-exposure recovery**: `references/exposure_response.md` gives rotation,
  revocation, audit-log, clean-checkout, and wallet migration guidance.

## Partially covered

- **Secret detection**: regex rules catch many common patterns but cannot match
  every provider, custom token format, encrypted secret, screenshot, or binary file.
- **Command safety**: heuristics catch common dangerous shapes but cannot understand
  every script, build system, or obfuscated command.
- **Dependency safety**: typo checks cover common packages only; they do not replace
  lockfile review, package provenance checks, or registry policy.
- **Sandboxing**: the skill recommends isolation, but it does not create a VM,
  container, or OS policy by itself.

## Not covered

- Proving that a relay or reseller is honest.
- Preventing leakage after data has already crossed a relay.
- Detecting malicious behavior that occurs only on the relay side and leaves no
  local artifact.
- Making unknown-relay auto-run safe.
- Enterprise-wide traffic discovery or network monitoring.

## Practical conclusion

For personal users, this skill meaningfully reduces the biggest risks from unknown
relays: accidental secret sharing, approving malicious commands, dependency
typo-squatting, and unsafe auto-run. It should be presented as a mitigation layer,
not a complete security product.
