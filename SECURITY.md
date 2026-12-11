# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems. Contact the maintainer
through the GitHub profile linked in `pyproject.toml` and include:

- A short description and impact
- Reproduction steps or a proof of concept
- Affected version and platform

You should receive an acknowledgement within 72 hours.

## Scope and intended use

ARGUS is a reconnaissance and OSINT console. Use it only against systems you own
or have explicit written permission to test. The maintainers do not support or
condone unauthorized scanning, credential attacks, or privacy violations.

## Credential storage

API keys and proxy credentials are stored locally in `~/.argus/settings.json` and
`~/.argus/proxies.json`. ARGUS applies owner-only permissions on POSIX systems
and redacts credentials from logs and reports, but it does not encrypt these
files at rest. Use full-disk encryption and a dedicated OS account for sensitive
keys, or leave the key fields empty and supply credentials per run.
