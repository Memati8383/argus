# Contributing to ARGUS

## Development setup

```bash
git clone https://github.com/Memati8383/argus.git
cd argus
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e ".[dev]"
```

Optional phone intelligence:

```bash
python -m pip install -e ".[phone]"
```

## Quality gates

Every pull request must pass the same gates as CI:

```bash
python -m ruff check arguskit tests test_argus.py
python -m mypy
python -m pytest -q
python -m bandit -q -r arguskit -ll
python -m build
```

Core coverage must stay at or above 85%:

```bash
python -m coverage run -m pytest -q
python -m coverage report --fail-under=85 \
  --include="arguskit/net.py,arguskit/config.py,arguskit/store.py,arguskit/runtime.py,arguskit/workspace.py,arguskit/logging_setup.py,arguskit/concurrent_ops.py,arguskit/data.py,arguskit/i18n.py"
```

## Layout

| Path | Purpose |
| --- | --- |
| `arguskit/__main__.py` | CLI parsing, interactive menu, non-interactive `--scan` mode |
| `arguskit/net.py` | HTTP, SOCKS, DNS, TLS, whois, rate limiting and stats |
| `arguskit/store.py` | Settings, reports, logs and CSV export |
| `arguskit/runtime.py` | Scoped `AppContext` for isolated profiles |
| `arguskit/modules/` | OSINT, accounts, webscan, proxies, utilities, sysrecon |
| `tests/` | Topic-split pytest suite |

## Code style

- Python 3.10+, type hints on public functions.
- No new bare `except:` blocks. Catch the narrowest type and log through
  `logging_setup` or `store.log_exc`.
- Network access goes through `arguskit.net` so proxies, timeouts and dry-run
  mode keep working.
- Tests must not touch the real `~/.argus`; use `tests.support.TempHomeMixin` or
  `arguskit.runtime.activate`.
- Add a regression test for every bug fix.

## Commit messages

Use imperative, scoped messages, for example:

```text
net: fail closed when the proxy pool is empty
tests: cover SOCKS5 handshake without a real socket
docs: document non-interactive JSON output
```
