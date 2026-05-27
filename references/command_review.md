# Command Review

## Block or escalate

Treat these as high-risk when proposed by an AI relay or agent:

- Shell piping from network: `curl ... | sh`, `wget ... | bash`, PowerShell
  `Invoke-Expression`, `iex`, `irm ... | iex`.
- Download and execute: `chmod +x` followed by execution, `.exe`/`.msi`/`.pkg`
  downloads, arbitrary scripts from paste sites or raw file hosts.
- Credential access: `.ssh`, `.aws`, `.azure`, `.config/gcloud`, `.kube`,
  `.npmrc`, `.pypirc`, `.netrc`, `id_rsa`, `known_hosts`, `.env`, wallet files,
  browser profiles, cookies, keychains.
- Persistence: shell profiles, startup folders, cron, launch agents, systemd units,
  scheduled tasks, registry run keys, Git hooks.
- Destructive or broad filesystem operations: recursive delete/move, chmod/chown on
  broad paths, changing ACLs, wiping caches that may contain state.
- Exfiltration shape: compressing directories then uploading, `nc`, reverse shells,
  webhooks, paste services, unknown endpoints.
- CI/CD and supply chain: modifying workflows, release scripts, lockfiles,
  package publishing config, Dockerfiles, install scripts, pre/postinstall hooks.

## Dependency checks

Before approving package installs:

- Compare package names against the user's intent and known spelling.
- Review lockfile diffs for unexpected packages, registries, tarball URLs, and scripts.
- Prefer official registries and pinned versions.
- Be suspicious of one-character swaps, pluralization changes, hyphen/underscore
  swaps, and package names close to famous libraries.
- For Python, inspect `setup.py`, `pyproject.toml`, and wheels from unknown packages.
- For npm, inspect `scripts`, `bin`, `postinstall`, and package provenance when available.
- For Go/Rust, inspect new modules/crates and build scripts.

## Safer execution pattern

- Run in a disposable workspace.
- Use a package cache that contains no credentials.
- Disable access to the user's home directory and cloud config.
- Avoid admin/root.
- Capture the exact command, diff, and output for review.
