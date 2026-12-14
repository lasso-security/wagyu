# wagyu-lab: training labs

wagyu-lab is a deliberately vulnerable WAG (Workload Authorization Grant) playground. Each lab is a small authorization server with one planted flaw, so you can learn the attack, then see whether the `wagyu` scanner finds it.

```
wagyu-lab: DELIBERATELY VULNERABLE. Loopback only. Never deploy this.
```

It refuses to bind anything but loopback (`127.0.0.1`, `::1`, `localhost`). Do not expose it, proxy it, or run it on a shared host.

## Start

From the repository root:

```
python3 -m wagyu_lab
```

The lab keeps its keys and flags in `.lab/` under the folder you start it from. Run your scans from the same folder, so paths like `.lab/platform.pem` resolve.

It prints the banner, then `READY http://127.0.0.1:8765`. Open that URL (or `curl` it) for an index of labs, their issuers and token endpoints. Options: `--port`, `--state-dir` (default `.lab`).

Use the printed `BASE` (`127.0.0.1`) everywhere, not `localhost`: the lab names its resources after the address it prints, so typing `localhost` makes the resource identifiers differ and wagyu's passive mode reports a resource identifier mismatch.

## How a lab is laid out

For a lab named `<n>`, with `BASE` being the URL printed at start:

| What | URL |
|------|-----|
| Issuer and authorization server | `BASE/lab/<n>` |
| AS metadata | `BASE/.well-known/oauth-authorization-server/lab/<n>` |
| JWKS | `BASE/lab/<n>/jwks.json` |
| Token endpoint | `BASE/lab/<n>/token` |
| Reports API (needs `read:reports`) | `BASE/lab/<n>/api/reports` |
| Admin API (needs `admin:all`) | `BASE/lab/<n>/api/admin` |
| Billing API | `BASE/lab/<n>/billing/api` |

The agent platform in the lab is `platform.example`. It knows two agents: `reporter` (read reports only) and `admin-bot` (may also use the admin API).

## Get a grant

You act as `reporter`, a low-privilege agent:

```
curl 'BASE/platform/grant?lab=<n>'
```

The response is `{"grant": "<JWT>"}`, signed by the platform, valid for five minutes. Present it to the lab's token endpoint with the JWT bearer grant type:

```
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<the grant>
```

Optional form fields: `scope`, `resource`. The reply is an access token (a JWT). Send it as `Authorization: Bearer <token>` to a lab API. A few labs give extra material: `/platform/id-token?lab=<n>` (an ID token for `admin-bot`), `/platform/attacker-key?lab=sub-alone`.

## Flags and how to check one

A flag looks like `WAGYU{<lab>-<12 hex>}`. It is derived from a per-install secret in `.lab/`, so it is not in the repository, and it differs on every machine. Most flags sit in the admin API response; the `no-aud` flag is in the billing API, the `replay` flag in a token response, and the `weak-metadata` flag in the published JWKS.

To check a flag:

```
python3 -m wagyu_lab check <lab> <flag>
```

It prints `correct` or `wrong`.

Honor system: the `.lab/` directory holds the secret that generates the flags. Reading it, or running the check command over a guess list, defeats the exercise. The check command only tells you whether you succeeded; it is not meant to be brute forced.

## The labs

Each write-up has a scenario, a goal, two graded hints, the relevant spec text, the fix, and what wagyu reports. Try Hint 1 before Hint 2 before reading the Fix.

| Lab | Idea | Flag lives in | wagyu detects |
|-----|------|---------------|---------------|
| [secure](secure.md) | Correct baseline, no flag | none | reports nothing (false-positive control) |
| [scope-echo](scope-echo.md) | Requested scope granted as-is | admin API | yes (C11) |
| [scope-split](scope-split.md) | Prefix check plus whitespace split | admin API | yes (C11) |
| [no-aud](no-aud.md) | Access token has no audience | billing API | yes (C7) |
| [header-key](header-key.md) | Key taken from the assertion header | admin API | yes (C2) |
| [alg-confusion](alg-confusion.md) | `alg: none` / HS256 accepted | admin API | yes (C2) |
| [lenient-typ](lenient-typ.md) | Any signed JWT accepted as a grant | admin API | yes (C1) |
| [replay](replay.md) | Grant redeemable twice | token response | yes (C5) |
| [sub-alone](sub-alone.md) | Policy keyed on `sub` only | admin API | yes (C4, with `--peer-key`) |
| [error-oracle](error-oracle.md) | Verbose errors, leaked staging key | admin API | yes (C8) |
| [weak-metadata](weak-metadata.md) | Weak algs and an `oct` key published | published JWKS | passive signals (C2) |

The write-ups quote the draft as `(draft -02, line N)`. The line numbers are those of the Markdown source of draft -02, published at https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02. Where the draft is silent or permissive (scope-echo, scope-split, replay, error-oracle), the write-up says so plainly: that is a spec gap, not a violation.

## Point wagyu at a lab

Passive (no grant sent):

```
python3 -m wagyu passive http://127.0.0.1:8765/lab/weak-metadata/mcp --allow-private
```

Active (sends hostile grants to the lab's token endpoint; loopback is always allowed):

```
python3 -m wagyu active BASE/lab/<name>/token --key .lab/platform.pem --audience BASE/lab/<name>
```

Against `scope-echo` this reports 4 BUG and 1 observe. The calibration against all labs is in the "Playground: wagyu-lab" section of [`../README.md`](../README.md).
