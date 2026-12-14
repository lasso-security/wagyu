"""wagyu command line.

    python -m wagyu passive  <url> [--json] [--role auto|issuer|as] [--allow-private]
    python -m wagyu keygen   --out KEY.pem
    python -m wagyu forge    [--key KEY.pem]                      (prints corpus JSON)
    python -m wagyu active   <token_endpoint> --key KEY.pem [--only C11] [--authorize host=PHRASE]
    python -m wagyu checklist

Passive mode sends no grant. Active mode sends forged grants and is gated:
loopback targets only, unless --authorize names the exact remote host.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, banner, checks
from . import passive as passive_mod
from . import report as report_mod

DEFAULT_ISSUER = "https://platform.example"
DEFAULT_AUDIENCE = "https://as.example"
DEFAULT_SUBJECT = "wimse://platform.example/org/acme/agent/low-priv"


def _cmd_passive(args: argparse.Namespace) -> int:
    from .netguard import Blocked
    try:
        res = passive_mod.scan(args.url, role=args.role, allow_private=args.allow_private)
    except Blocked as e:
        print(f"wagyu: refused: {e}", file=sys.stderr)
        return 2
    print(report_mod.to_json(res) if args.json else report_mod.to_text(res))
    # Exit non-zero on a hard failure or a scanner error (an incomplete scan is
    # not a clean one), so it is usable in a pipeline.
    return 1 if any(f.status in ("fail", "error") for f in res.findings) else 0


def _signer(args: argparse.Namespace):
    from . import forge as forge_mod
    from cryptography.exceptions import UnsupportedAlgorithm
    if getattr(args, "key", None):
        try:
            return forge_mod.Signer.load(args.key)
        except FileNotFoundError:
            hint = ""
            if Path(args.key).parts[:1] == (".lab",):
                hint = (" (the lab writes its keys to .lab/ in the folder you start "
                        "wagyu-lab from: run wagyu from that folder, or pass the full path)")
            raise _BadOnly(f"--key: {args.key} not found{hint}") from None
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as e:
            raise _BadOnly(f"--key: cannot load {args.key}: {e}") from None
    return None


def _peer(args: argparse.Namespace):
    """The second platform for the cross-platform C4 test, or (None, None, None)."""
    from . import forge as forge_mod
    names = ("peer_key", "peer_issuer", "victim_subject")
    given = [getattr(args, n, None) for n in names]
    if not any(given):
        return None, None, None
    if not all(given):
        raise _BadOnly("--peer-key, --peer-issuer and --victim-subject go together "
                       "(the second platform's key, its issuer, and the agent id to claim)")
    from cryptography.exceptions import UnsupportedAlgorithm
    try:
        peer = forge_mod.Signer.load(args.peer_key, args.peer_kid)
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise _BadOnly(f"--peer-key: cannot load {args.peer_key}: {e}") from None
    if args.peer_issuer == args.issuer:
        raise _BadOnly("--peer-issuer must differ from --issuer: the test needs two platforms")
    return peer, args.peer_issuer, args.victim_subject


def _corpus(args: argparse.Namespace):
    from . import forge as forge_mod
    peer, peer_issuer, victim = _peer(args)
    signer, cases = forge_mod.build_corpus(
        args.issuer, args.audience, subject=args.subject, signer=_signer(args),
        lifetime=args.lifetime, peer=peer, peer_issuer=peer_issuer, victim_subject=victim)
    if getattr(args, "only", None) is not None:
        wanted = {x.strip().upper() for x in args.only.split(",") if x.strip()}
        available = {c.check_id for c in cases} - {"CTRL"}
        unknown = sorted(wanted - available)
        if not wanted or unknown:
            # Otherwise only the control would run and the scan would look clean.
            raise _BadOnly(f"--only: no active cases for {unknown or args.only!r}. "
                           f"Active mode covers: {', '.join(sorted(available, key=_check_order))}")
        # The control always runs: without it no verdict can be trusted.
        cases = [c for c in cases if c.check_id in wanted or c.check_id == "CTRL"]
    return signer, cases


class _BadOnly(ValueError):
    pass


def _check_order(cid: str):
    return (len(cid), cid)


def _cmd_keygen(args: argparse.Namespace) -> int:
    from . import forge as forge_mod
    try:
        # The README's .keys/ folder usually does not exist yet. 0700: it holds a private key.
        Path(args.out).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        jwk_path = forge_mod.Signer.generate().save(args.out)
    except OSError as e:
        print(f"wagyu: cannot write {args.out}: {e.strerror or e}", file=sys.stderr)
        return 2
    print(f"private key: {args.out} (mode 600, keep it out of git)")
    print(f"public JWK:  {jwk_path}  <- register this as the issuer key at the target")
    return 0


def _cmd_forge(args: argparse.Namespace) -> int:
    from . import forge as forge_mod
    try:
        signer, cases = _corpus(args)
    except _BadOnly as e:
        print(f"wagyu: {e}", file=sys.stderr)
        return 2
    print(forge_mod.corpus_to_json(signer, cases))
    return 0


def _cmd_active(args: argparse.Namespace) -> int:
    from . import runner
    grants = {}
    for a in args.authorize or []:
        host, _, phrase = a.partition("=")
        grants[host.strip().lower()] = phrase.strip()
    try:
        submit = runner.http_submitter(args.token_endpoint, authorize_grants=grants)
    except runner.NotAuthorized as e:
        print(f"wagyu: {e}", file=sys.stderr)
        return 2
    try:
        _, cases = _corpus(args)
    except _BadOnly as e:
        print(f"wagyu: {e}", file=sys.stderr)
        return 2
    outcomes = runner.run_corpus(cases, submit)
    print(runner.to_json(outcomes) if args.json else runner.summarize(outcomes))
    bad = any(o.verdict in ("BUG", "CONTROL-FAIL") for o in outcomes)
    # A run cut short by a transport error is not a clean result.
    return 1 if bad or runner.stopped_early(outcomes) else 0


def _cmd_checklist(_args: argparse.Namespace) -> int:
    print("WAG authorization-server check catalog:\n")
    for c in checks.CATALOG:
        tags = [t for t, on in (("passive", c.passive), ("active", c.active)) if on]
        print(f"  {c.id:>3}  {c.name}  ({c.severity}; {'+'.join(tags)})")
        print(f"       {c.what}")
    return 0


def _grant_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--key", help="wagyu private key (from `wagyu keygen`); default: a throwaway key")
    p.add_argument("--issuer", default=DEFAULT_ISSUER, help="iss to mint under (must be registered at the target)")
    p.add_argument("--audience", default=DEFAULT_AUDIENCE, help="aud: the AS under test")
    p.add_argument("--subject", default=DEFAULT_SUBJECT, help="sub to mint under")
    p.add_argument("--lifetime", type=int, default=45, help="grant lifetime in seconds (default 45)")
    p.add_argument("--only", help="comma-separated check ids to run, e.g. C11 (the control always runs)")
    g = p.add_argument_group("second platform (cross-platform C4 test)")
    g.add_argument("--peer-key", metavar="PEM", help="private key of a second platform the target also trusts")
    g.add_argument("--peer-issuer", metavar="URL", help="that platform's issuer")
    g.add_argument("--peer-kid", metavar="KID", default="wagyu-1", help="kid for its grants (default wagyu-1)")
    g.add_argument("--victim-subject", metavar="SUB",
                   help="a privileged agent id of the first platform, to claim from the second")


_LAB = "http://127.0.0.1:8765/lab"

_MAIN_EPILOG = f"""\
examples:
  wagyu checklist                                   list the 11 checks
  wagyu passive https://mcp.example.com/mcp         score a server from its public metadata
  wagyu keygen --out .keys/wagyu-key.pem            make a key for active testing
  wagyu active {_LAB}/scope-echo/token \\
      --key .lab/platform.pem --audience {_LAB}/scope-echo
                                                    attack a local wagyu-lab server

practice first:
  wagyu-lab                                         start the vulnerable lab on 127.0.0.1:8765

exit codes:
  0  clean    1  a BUG, CONTROL-FAIL, passive fail or error, or interrupted run    2  refused before scanning

Run 'wagyu <command> -h' for the options of one command.
Use active mode only on systems you own or are authorized to test.
"""

_PASSIVE_EPILOG = f"""\
examples:
  wagyu passive https://mcp.example.com/mcp
  wagyu passive https://issuer.example.com --role issuer
  wagyu passive {_LAB}/weak-metadata/mcp --allow-private
  wagyu passive https://mcp.example.com/mcp --json > report.json

Passive mode sends no grants. Treat its findings as leads, not proof.
"""

_ACTIVE_EPILOG = f"""\
examples:
  wagyu active {_LAB}/scope-echo/token \\
      --key .lab/platform.pem --audience {_LAB}/scope-echo --only C11
  wagyu active https://as.example.com/token \\
      --key .keys/wagyu-key.pem --issuer https://platform.example \\
      --audience https://as.example.com \\
      --authorize as.example.com=I-HAVE-AUTHORIZATION
  wagyu active {_LAB}/sub-alone/token \\
      --key .lab/platform.pem --audience {_LAB}/sub-alone \\
      --peer-key .lab/evil-platform.pem --peer-issuer https://evil-platform.example \\
      --victim-subject wimse://platform.example/org/acme/agent/admin-bot --only C4

Loopback targets only, unless --authorize names the host. wagyu sends one valid
grant first and stops (CONTROL-FAIL) if the server rejects it.

With a second platform the target also trusts (--peer-*), wagyu claims a
privileged agent id from that platform and reports a BUG if the grant picks up
permissions the second platform's own agents do not get (C4).
"""

_KEYGEN_EPILOG = """\
example:
  wagyu keygen --out .keys/wagyu-key.pem

Writes the private key (mode 600) and a public JWK next to it. Register the
public JWK as the issuer key at the server you are testing.
"""

_FORGE_EPILOG = """\
example:
  wagyu forge --key .keys/wagyu-key.pem --only C11 > grants.json

Prints the hostile grants as JSON. Sends nothing.
"""


class _Formatter(argparse.RawDescriptionHelpFormatter):
    """Keeps examples as written and drops argparse's empty '<command>' line above the command list."""

    def _format_action(self, action):
        text = super()._format_action(action)
        if isinstance(action, argparse._SubParsersAction):
            text = text.split("\n", 1)[1]
        return text


class _HelpWithBanner(argparse.Action):
    """-h/--help at the top level: the same screen as running wagyu with no command."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        _print_main_help(parser, show_banner=not getattr(namespace, "no_banner", False))
        parser.exit()


def _print_main_help(parser: argparse.ArgumentParser, *, show_banner: bool) -> None:
    if show_banner and not os.environ.get("WAGYU_NO_BANNER"):
        print(banner.render(__version__))
    parser.print_help()


def build_parser() -> argparse.ArgumentParser:
    fmt = _Formatter
    p = argparse.ArgumentParser(
        prog="wagyu", add_help=False, formatter_class=fmt, epilog=_MAIN_EPILOG,
        usage="wagyu <command> [options]",
        description="Find the OAuth bugs hiding in your WAG authorization server.")
    sub = p.add_subparsers(dest="cmd", title="commands", metavar="<command>")
    # Options come after the command list in the help screen.
    opts = p.add_argument_group("options")
    opts.add_argument("--no-banner", action="store_true",
                      help="do not print the start-up banner (also: WAGYU_NO_BANNER=1)")
    opts.add_argument("-h", "--help", action=_HelpWithBanner, help="show this help and exit")
    opts.add_argument("--version", action="version", version=f"wagyu {__version__}",
                      help="show the version and exit")
    # Accept --no-banner after the command too (wagyu passive URL --no-banner). SUPPRESS keeps
    # the top-level value when the flag is not repeated here.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS,
                        help="do not print the start-up banner")

    pp = sub.add_parser("passive", prog="wagyu passive", parents=[common], formatter_class=fmt, epilog=_PASSIVE_EPILOG,
                        help="score a target from its public metadata (sends no grants)",
                        description="Score a WAG issuer or authorization server from its public "
                                    "metadata and signing keys.")
    pp.add_argument("url", help="MCP resource URL, issuer/AS URL, or a full .well-known URL")
    pp.add_argument("--json", action="store_true", help="emit JSON instead of text")
    pp.add_argument("--role", choices=["auto", "issuer", "as"], default="auto",
                    help="what the target is: a WAG issuer, or an authorization server "
                         "that accepts WAGs (auto: AS if it publishes RFC 9728 metadata)")
    pp.add_argument("--allow-private", action="store_true",
                    help="allow fetching target-supplied URLs on private/loopback/link-local "
                         "addresses (labs, your own internal servers)")
    pp.set_defaults(func=_cmd_passive)

    pa = sub.add_parser("active", prog="wagyu active", parents=[common], formatter_class=fmt, epilog=_ACTIVE_EPILOG,
                        help="send hostile grants and report what gets through (gated)",
                        description="Send 28 hostile grants to a token endpoint and report every "
                                    "one the server wrongly accepts.")
    pa.add_argument("token_endpoint", help="the AS token endpoint URL")
    _grant_args(pa)
    pa.add_argument("--authorize", action="append", metavar="HOST=PHRASE",
                    help="attest you are authorized to test HOST (bounty scope / safe harbor / "
                         "written permission). PHRASE must be I-HAVE-AUTHORIZATION.")
    pa.add_argument("--json", action="store_true", help="emit JSON outcomes")
    pa.set_defaults(func=_cmd_active)

    pk = sub.add_parser("keygen", prog="wagyu keygen", parents=[common], formatter_class=fmt, epilog=_KEYGEN_EPILOG,
                        help="create an ES256 signing key for active testing",
                        description="Create a persistent ES256 issuer key for active testing.")
    pk.add_argument("--out", required=True, help="path for the private key PEM")
    pk.set_defaults(func=_cmd_keygen)

    pf = sub.add_parser("forge", prog="wagyu forge", parents=[common], formatter_class=fmt, epilog=_FORGE_EPILOG,
                        help="print the hostile grants as JSON (sends nothing)",
                        description="Print the hostile-grant corpus as JSON without sending it.")
    _grant_args(pf)
    pf.set_defaults(func=_cmd_forge)

    pc = sub.add_parser("checklist", prog="wagyu checklist", parents=[common],
                        help="list the 11 checks wagyu runs",
                        description="Print the WAG authorization-server check catalog.")
    pc.set_defaults(func=_cmd_checklist)
    return p


# Commands whose human-readable output opens with the banner.
_BANNER_CMDS = {"passive", "active", "checklist"}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd is None:
        # Bare `wagyu`: the same screen as `wagyu -h`.
        _print_main_help(parser, show_banner=not args.no_banner)
        return 0
    # The banner goes to stderr and only to a terminal, so piped and JSON output stay clean.
    if args.cmd in _BANNER_CMDS and banner.wanted(
            sys.stderr, json_output=getattr(args, "json", False), disabled=args.no_banner):
        banner.show(__version__, sys.stderr)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
