# Exposure Response

## If a secret may have crossed an unknown relay

Assume compromise and rotate. Do not wait for evidence.

1. Identify exactly what was sent: pasted prompt, files, logs, screenshots, repo
   content, agent transcript, terminal output.
2. Revoke or rotate exposed credentials:
   - LLM API keys.
   - GitHub/GitLab tokens and deploy keys.
   - Cloud access keys and service account keys.
   - SSH private keys.
   - Database passwords and connection strings.
   - npm/PyPI/container registry tokens.
   - Web session tokens and cookies.
3. Check audit logs for use after the exposure time.
4. Lower quotas and scopes on replacement keys.
5. Search repository history and local files for remaining copies.
6. If wallet secrets or seed phrases were exposed, move funds/assets to a new wallet;
   changing a password is not enough.

## If an agent may have executed modified commands

1. Preserve command logs and changed files.
2. Stop the agent and network access for the workspace if practical.
3. Inspect recent downloads, shell history, Git hooks, CI files, shell profiles,
   scheduled tasks, package lockfiles, and new binaries.
4. Rebuild from a clean checkout if there is any doubt.
5. Rotate credentials accessible from that environment.
