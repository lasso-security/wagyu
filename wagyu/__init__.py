"""wagyu: a WAG (Workload Authorization Grant) posture scanner.

Passive by default: fetches only public, unauthenticated metadata and scores
it against the WAG authorization-server checklist. Active forgery testing is a
separate, authorization-gated mode (see forge.py / runner.py).
"""

__version__ = "0.1.0"
