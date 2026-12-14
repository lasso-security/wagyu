<p align="center">
  <img src="assets/icon.png" alt="wagyu logo" width="180">
</p>

<h1 align="center">wagyu</h1>

<p align="center"><strong>Find the OAuth bugs hiding in your WAG authorization server.</strong></p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#check-catalog">Checks</a> ·
  <a href="#playground-wagyu-lab">Playground</a> ·
  <a href="#responsible-use">Responsible use</a>
</p>

[Workload Authorization Grant (WAG)](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/)
gives every AI agent its own short-lived credential instead of a shared API key.
It's built on OAuth, so the classic OAuth and JWT mistakes still apply. They
now live in one place: the authorization server that accepts the grant.

wagyu tests that server.

- **Passive mode** reads public metadata only. Safe to run against anything.
- **Active mode** sends 28 hostile grants and reports every one that gets through.
- **wagyu-lab** is a deliberately vulnerable server to practice on.

<p align="center">
  <img src="assets/demo.gif" alt="wagyu catching a scope escalation and weak metadata in wagyu-lab">
</p>

> [!IMPORTANT]
> Use active mode only on systems you own or are authorized to test.

## How it works

wagyu plays the agent and checks how the authorization server handles a bad grant.

<p align="center">
  <img src="wagyu/graph.png" alt="WAG auth flow: the platform signs a grant, the agent trades it at the authorization server for a scoped access token and calls the MCP server; wagyu sends hostile grants to the same token endpoint">
</p>

## Installation

Requires Python 3.9+. Pick one:

**Option 1: install with pipx** (recommended). You get the `wagyu` and `wagyu-lab` commands everywhere, in their own isolated environment:

```bash
pipx install git+https://github.com/lasso-security/wagyu
wagyu --version              # wagyu 0.1.0
```

**Option 2: clone and run.** Nothing to install except `cryptography`:

```bash
git clone https://github.com/lasso-security/wagyu
cd wagyu
pip install cryptography     # needed for active mode and the lab; passive mode runs without it
bin/wagyu --version          # wagyu 0.1.0
```

With option 2, use `bin/wagyu` and `bin/wagyu-lab` wherever this README says
`wagyu` and `wagyu-lab`.

The lab keeps its key and flags in `.lab/` under the folder you start it from,
so run the lab and your scans from the same folder.

## Quickstart

Watch wagyu catch a real bug on your own machine.

**1. Start the lab** in its own terminal:

```bash
wagyu-lab
# READY http://127.0.0.1:8765
```

**2. Scan the `scope-echo` lab**, which hands out more scope than the grant allows:

```bash
wagyu active http://127.0.0.1:8765/lab/scope-echo/token \
  --key .lab/platform.pem \
  --audience http://127.0.0.1:8765/lab/scope-echo \
  --only C11
```

```
ran 7 cases: 4 BUG, 2 ok, 1 observe, 0 inconclusive
  BUG       C11 C11-disjoint: grant asserted ['read:reports'], AS granted ['admin:all', 'write:billing', 'delete:everything'] ...
```

A grant for `read:reports` just came back as `admin:all`.

**3. Try passive mode** on the `weak-metadata` lab:

```bash
wagyu passive http://127.0.0.1:8765/lab/weak-metadata/mcp --allow-private
```

This reads the server's public metadata and signing keys, scores them against the checklist, and sends no grants. Point it at any WAG issuer or MCP server URL the same way.

## Usage

| Command | What it does | Sends grants? |
|---|---|---|
| `passive` | Scores a target from its public metadata and keys | No |
| `active` | Sends the hostile grants and reports verdicts | Yes (gated) |
| `keygen` | Creates an ES256 signing key for active testing | No |
| `forge` | Prints the hostile grants as JSON | No |
| `checklist` | Prints the check catalog | No |

Run `wagyu` or `wagyu -h` for help and examples, and `wagyu <command> -h` for one command's options. Scans show the banner
only in a terminal, never in piped or `--json` output. Hide it with
`--no-banner` or `WAGYU_NO_BANNER=1`.

### Passive scan

```bash
wagyu passive <url> [--role auto|issuer|as] [--allow-private] [--json]
```

Give it an MCP server, an issuer or a `.well-known` URL. wagyu follows the
discovery documents, fetches the keys and scores what it finds. It never sends a
grant. Treat its findings as leads, not proof.

| Option | Meaning |
|---|---|
| `--role` | Treat the target as an `issuer` or an authorization server (`as`). Default: `auto`. |
| `--allow-private` | Allow private and loopback addresses. Needed for internal servers. Optional for the lab: without it, passive mode still scans `127.0.0.1` but also reports the lab's http issuer and authorization server as FAILs. |
| `--json` | JSON output. |

### Active scan

```bash
wagyu keygen --out .keys/wagyu-key.pem   # 1. register the public key at your target
wagyu forge --key .keys/wagyu-key.pem    # 2. optional: preview the grants
wagyu active <token-endpoint> \
  --key .keys/wagyu-key.pem --issuer <iss> --audience <aud>   # 3. scan
```

| Option | Meaning |
|---|---|
| `--key` | Signing key the target trusts. Default: a throwaway key. |
| `--issuer` | Issuer to sign as. Must be registered at the target. |
| `--audience` | The authorization server under test. |
| `--subject` | Agent identity to sign as. |
| `--lifetime` | Grant lifetime in seconds. Default: 45. |
| `--only` | Run only some checks, for example `C11`. |
| `--peer-key`, `--peer-issuer`, `--victim-subject` | A second platform the target also trusts, and a privileged agent id of the first. Adds the cross-platform C4 test. `--peer-kid` sets its key id. |
| `--authorize` | `<host>=I-HAVE-AUTHORIZATION`. Required for any host that isn't loopback. |
| `--json` | JSON output. |

wagyu always starts with one valid grant. If the server rejects it, wagyu stops:
you're probably not talking to the server you think you are.

| Verdict | Meaning |
|---|---|
| `BUG` | Accepted what it must reject, or granted more than the grant allows |
| `ok` | Behaved correctly |
| `observe` | The draft says nothing here. Logged, not a bug |
| `inconclusive` | Can't tell from outside, for example an opaque token |
| `CONTROL-FAIL` | The valid grant was rejected. Run stopped |

**Exit codes:** `0` clean, `1` at least one `BUG`, `CONTROL-FAIL`, passive
`fail` or scanner error, or an interrupted run, `2` refused before scanning.

## Check catalog

| ID | What breaks | Severity | Mode |
|---|---|---|---|
| C1 | A token with the wrong `typ` is accepted as a grant | high | active |
| C2 | The server trusts a key, or a key URL, from inside the grant | critical | passive + active |
| C3 | Tenants sharing an issuer can be confused with each other | high | passive + active |
| C4 | Agents are identified by `sub` alone, not issuer plus `sub` | high | passive + active |
| C5 | The same grant can be replayed until it expires | medium | passive + active |
| C6 | A stolen grant works for anyone (no proof of possession) | medium | passive |
| C7 | The access token isn't bound to one resource | high | passive + active |
| C8 | Error messages reveal which issuers the server trusts | low | active |
| C9 | Decisions are made before the signature is checked | high | active |
| C10 | Weak algorithms, http issuer, or keys that can't be fetched | high | passive |
| C11 | The server grants scopes the grant never asked for | high | passive + active |

C11 targets a gap in the draft itself: it says the server "MAY grant a subset"
of the asserted scopes, but never says it MUST NOT grant more.

## Playground: wagyu-lab

Eleven labs on one local server: one secure baseline and ten broken ones. Each
hides a flag you only get by pulling off the attack.

```bash
wagyu-lab                       # start on 127.0.0.1:8765
wagyu-lab check <lab> <flag>    # submit a flag
```

| Lab | What's broken | Check | wagyu finds it |
|---|---|---|---|
| `secure` | Nothing. The reference implementation | | Yes (no findings) |
| `scope-echo` | Grants whatever scope you ask for | C11 | Yes |
| `scope-split` | A TAB-smuggled scope slips through | C11 | Yes |
| `no-aud` | Tokens work at any resource | C7 | Yes |
| `replay` | Grants can be reused | C5 | Yes |
| `alg-confusion` | Accepts unsigned and HS256 grants | C2 | Yes |
| `header-key` | Trusts a key embedded in the grant | C2 | Yes |
| `lenient-typ` | Accepts any `typ` | C1 | Yes |
| `weak-metadata` | Advertises weak algorithms and a shared-secret key | C2 | Yes (passive) |
| `sub-alone` | One platform can act as another's agent | C4 | Yes (with `--peer-key`) |
| `error-oracle` | An error message leaks a hidden issuer | C8 | Yes |

Scan any lab with:

```bash
wagyu passive http://127.0.0.1:8765/lab/<name>/mcp --allow-private
wagyu active  http://127.0.0.1:8765/lab/<name>/token \
  --key .lab/platform.pem --audience http://127.0.0.1:8765/lab/<name>
```

For `sub-alone`, add the lab's second platform to run the C4 test:
`--peer-key .lab/evil-platform.pem --peer-issuer https://evil-platform.example --victim-subject wimse://platform.example/org/acme/agent/admin-bot`.

Use `127.0.0.1`, not `localhost`, so resource URLs match. The lab only listens
on loopback. Never deploy it. Hints and fixes for every lab are in
[`labs/README.md`](labs/README.md).

## Network safety

A scanner fetches URLs its target hands it, which makes the scanner an SSRF
target. wagyu checks every one:

- `http` and `https` only.
- Private, loopback, link-local and cloud metadata addresses are blocked,
  including IPv6 forms that hide them.
- Every redirect is checked. Active mode doesn't follow redirects at all.
- A hostname that resolves to a private address needs `--allow-private`.
- Proxy environment variables are ignored, since a proxy would hide the real
  destination.

Not covered: DNS rebinding between the check and the connection.

## Responsible use

- Passive mode reads only public metadata.
- Active mode sends forged grants. It only targets loopback unless you pass
  `--authorize` for a specific host. Do that only with written permission or
  under a bug bounty safe harbor.
- `--authorize` is a speed bump, not a lock. Test your own tenant and your own
  identities. Never touch other customers' data.

Found something? Report it to the vendor's security program.

## Development

```bash
python3 -m pytest -q                                  # all tests
python3 -m pytest tests/test_lab_calibration.py -v    # wagyu against every lab
```

The calibration test runs wagyu against all eleven labs and fails if any result
changes.

| Path | Role |
|---|---|
| `bin/` | Launchers for clone-and-run: `bin/wagyu` and `bin/wagyu-lab` |
| `pyproject.toml` | Packaging for `pipx install` (package `wagyu-scanner`) |
| `wagyu/` | The scanner: checks, passive scan, SSRF guard, grant forging, verdicts, CLI |
| `wagyu_lab/` | The vulnerable playground |
| `labs/` | Lab write-ups |
| `tests/` | Tests |
