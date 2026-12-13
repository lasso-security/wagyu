"""The wagyu start-up banner: the sheriff and the WAGYU wordmark, in plain ASCII."""

from __future__ import annotations

import os
import sys
from typing import TextIO

SHERIFF = r"""
                    _.-~~~~~~~-._
                  .'   \     /   '.
                  |     '._.'     |
                  |===============|
          ___..---'---------------'---..___
        '--..___________________________..--'
                |  _______ _______  |
                | |#######|#######| |
                |  '-----'  '-----' |
                |          <        |
                 \        ___      /
                  '._           _.'
                 ____'--.....--'____
             _.-'    \ \     / /    '-._
           .'   ___   \ \   / /   __/\__ '.
          /    |   |   \ \ / /    \    /   \
         |     |  ||    \ V /     /_/\_\    |
         |     |__||     ()                 |
         |               ||                 |
         |               |=                 |
         |_______________|=_________________|
""".strip("\n")

WORDMARK = r"""
__        ___    ______   ___   _
\ \      / / \  / ___\ \ / / | | |
 \ \ /\ / / _ \| |  _ \ V /| | | |
  \ V  V / ___ \ |_| | | | | |_| |
   \_/\_/_/   \_\____| |_|  \___/
""".strip("\n")

SUBTITLE = "A WAG Scanner"


def render(version: str | None = None) -> str:
    """Return the full banner: sheriff, wordmark and subtitle on one center line."""
    art = [line.rstrip() for line in SHERIFF.splitlines()]
    word = [line.rstrip() for line in WORDMARK.splitlines()]
    sub = SUBTITLE if not version else f"{SUBTITLE}  v{version}"
    # The sheriff's widest line (the hat brim) sets the axis everything is centered on.
    brim = max(art, key=len)
    axis = (len(brim) - len(brim.lstrip()) + len(brim)) // 2
    word_w = max(len(line) for line in word)
    word_lines = [" " * max(0, axis - word_w // 2) + line for line in word]
    sub_line = " " * max(0, axis - len(sub) // 2) + sub
    return "\n".join(art + [""] + word_lines + ["", sub_line, ""])


def wanted(stream: TextIO, *, json_output: bool = False, disabled: bool = False) -> bool:
    """Show the banner only to a person at a terminal, never in JSON or piped output."""
    if disabled or json_output or os.environ.get("WAGYU_NO_BANNER"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def show(version: str | None = None, stream: TextIO | None = None) -> None:
    out = stream or sys.stderr
    print(render(version), file=out)
