"""python3 -m wagyu_lab [--host H] [--port P] [--state-dir D]
python3 -m wagyu_lab check <lab> <flag> [--state-dir D]"""

from __future__ import annotations

import argparse
import errno
import sys
from pathlib import Path

from .flags import check
from .server import NotLoopback, base_url, make_server
from .state import LabState, StateError, read_secret

BANNER = "wagyu-lab: DELIBERATELY VULNERABLE. Loopback only. Never deploy this."


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wagyu-lab")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--state-dir", default=".lab")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("check")
    c.add_argument("lab")
    c.add_argument("flag")
    c.add_argument("--state-dir", dest="check_state_dir", default=None)
    args = ap.parse_args(argv)
    state_dir = Path(getattr(args, "check_state_dir", None) or args.state_dir)

    if args.cmd == "check":
        # Never create state here: a fresh secret would make every flag "wrong".
        try:
            secret = read_secret(state_dir)
        except StateError as e:
            print(f"wagyu_lab: {e}", file=sys.stderr)
            return 2
        ok = check(secret, args.lab, args.flag)
        print("correct" if ok else "wrong")
        return 0 if ok else 1

    print(BANNER)
    try:
        state = LabState(state_dir)
    except StateError as e:
        print(f"wagyu_lab: {e}", file=sys.stderr)
        return 2
    try:
        server = make_server(args.host, args.port, state)
    except NotLoopback as e:
        print(str(e), file=sys.stderr)
        return 2
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            print(f"port {args.port} is in use ({e})", file=sys.stderr)
        else:
            print(f"cannot bind {args.host}:{args.port}: {e}", file=sys.stderr)
        return 2
    print(f"READY {base_url(server)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
